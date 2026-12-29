// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/engine"
	"github.com/AbdullahZeynel/mqttweaver/internal/platform"
)

// parse reads a command as typed in the terminal or written in a scenario:
//
//	set pump-1 every=20ms for=10s
//	run pump-1 example-shift strength=5 for=6m as=normal
//	run geo false-value strength=50 field=art_sbp,art_dbp,art_map for=10s
//	cut pump-1 for=30s
func parse(text string) (device string, c agent.Command, err error) {
	words := strings.Fields(text)
	c = agent.Command{Text: strings.Join(words, " "), Args: map[string]string{}, Strength: 1}
	if len(words) < 2 {
		return "", c, errors.New("incomplete command. Example: set pump-1 every=20ms for=10s")
	}
	c.Do, device = words[0], words[1]
	class, ok := map[string]string{
		"set": "normal", "pause": "fault", "cut": "fault",
		"run": "attack", "resume": "normal", "stop": "normal",
	}[c.Do]
	if !ok {
		return "", c, fmt.Errorf("unknown command: %q (set, pause, resume, cut, run, stop)", c.Do)
	}
	c.As = class
	for _, w := range words[2:] {
		k, v, pair := strings.Cut(w, "=")
		switch {
		case !pair && c.Name == "" && (c.Do == "run" || c.Do == "stop"):
			c.Name = w
		case !pair:
			return "", c, fmt.Errorf("not understood: %q", w)
		case k == "for":
			d, err := config.ParseDuration(v)
			if err != nil {
				return "", c, err
			}
			if c.ForUS = d.Microseconds(); c.ForUS <= 0 {
				return "", c, fmt.Errorf("for= must be above zero: %q", v)
			}
		case k == "as":
			if v != "attack" && v != "fault" && v != "normal" {
				return "", c, fmt.Errorf("as: unknown class %q (attack, fault, normal)", v)
			}
			c.As = v
		case k == "strength" && c.Do == "run":
			if c.Strength, err = strconv.ParseFloat(v, 64); err != nil || math.IsNaN(c.Strength) || math.IsInf(c.Strength, 0) {
				return "", c, fmt.Errorf("strength must be a number: %q", v)
			}
		case k == "every" && c.Do == "set":
			c.Args[k] = v
		case k == "field" && c.Do == "run":
			fields := strings.Split(v, ",")
			for i, name := range fields {
				fields[i] = strings.TrimSpace(name)
				if fields[i] == "" {
					return "", c, fmt.Errorf("field= needs a comma-separated list of field names: %q", v)
				}
			}
			c.Args[k] = strings.Join(fields, ",")
		default:
			return "", c, fmt.Errorf("%s has no setting %q", c.Do, k)
		}
	}
	switch {
	case c.Do == "run" && c.Name == "":
		return "", c, errors.New("run needs a module name. Example: run pump-1 example-shift strength=5")
	case c.Do == "set" && c.Args["every"] == "":
		return "", c, errors.New("set needs every=. Example: set pump-1 every=20ms for=10s")
	case c.Do == "cut" && c.ForUS == 0:
		return "", c, errors.New("cut needs for=. Example: cut pump-1 for=30s")
	}
	return device, c, nil
}

// Live is the content of live.json, which lets other processes find a running network.
type Live struct {
	Run string `json:"run"`
	Dir string `json:"dir"` // run folder
	PID int    `json:"pid"`

	Capture int `json:"capture"` // process group of tcpdump
}

// ask and answer are exchanged over the manager's socket.
type ask struct {
	Do   string `json:"do"` // command, ps
	Text string `json:"text"`
}

type answer struct {
	Error string `json:"error,omitempty"`
	Text  string `json:"text,omitempty"`
	Rows  []Row  `json:"rows,omitempty"`
	Since int64  `json:"since_us,omitempty"`
	Until int64  `json:"until_us,omitempty"`
}

// Row is one line of `mqttweaver ps`.
type Row struct {
	Name, IP, Role string
	State          agent.State
}

func runtimeRoot() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "mqttweaver")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("mqttweaver-%d", os.Getuid()))
}

// lockDir locks a socket folder for this process. It returns a nil file if a
// running process holds the lock. The kernel releases the lock when the process
// exits.
func lockDir(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if !platform.Lock(f) {
		f.Close()
		return nil, nil
	}
	return f, nil
}

// Down removes what a killed or crashed run left behind. Running and starting
// runs are not touched.
func Down(say func(string, ...any)) error {
	runs, err := engine.Leftovers() // listed first: a run writes live.json before it creates its network
	if err != nil {
		return err
	}
	alive := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(runtimeRoot(), "*", "live.json"))
	for _, f := range files {
		l := &Live{}
		if b, err := os.ReadFile(f); err != nil || json.Unmarshal(b, l) != nil {
			continue
		}
		lock, err := lockDir(filepath.Dir(f))
		if err != nil {
			return err
		}
		if lock == nil {
			alive[l.Run] = true
			say("– %s is running, left alone", l.Run)
			continue
		}
		defer lock.Close()
		// The PID may have been reused, so check the command line before signalling.
		args, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", l.Capture))
		if err == nil && l.Capture > 1 && l.Dir != "" && strings.Contains(string(args), l.Dir) {
			platform.Kill(-l.Capture, syscall.SIGINT)
		}
		if l.Dir != "" {
			saveBrokerLogs(filepath.Dir(f), l.Dir)
		}
		os.RemoveAll(filepath.Dir(f))
	}
	n := 0
	for _, r := range runs {
		if alive[r] {
			continue
		}
		if err := (&engine.Engine{Run: r}).Clean(); err != nil {
			return err
		}
		say("✓ %s removed", r)
		n++
	}
	if n == 0 {
		say("nothing to remove")
	}
	return nil
}

// find returns the socket folder of a running network. run is a prefix of its
// name and may be empty when only one is running.
func find(run string) (string, *Live, error) {
	files, _ := filepath.Glob(filepath.Join(runtimeRoot(), "*", "live.json"))
	var dirs []string
	var names []string
	var last *Live
	starting := false
	for _, f := range files {
		l := &Live{}
		b, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(b, l) != nil {
			continue
		}
		c, err := net.DialTimeout("unix", filepath.Join(filepath.Dir(f), "manager.sock"), time.Second)
		if err != nil {
			if lock, _ := lockDir(filepath.Dir(f)); lock == nil {
				starting = true
			} else {
				lock.Close()
			}
			continue
		}
		c.Close()
		if run == "" || strings.HasPrefix(l.Run, run) {
			dirs, names, last = append(dirs, filepath.Dir(f)), append(names, l.Run), l
		}
	}
	switch len(dirs) {
	case 0:
		if starting {
			return "", nil, errors.New("the network is still starting; try again when the other terminal says \"recording\"")
		}
		return "", nil, errors.New("no network is running. First: mqttweaver up <project>")
	case 1:
		return dirs[0], last, nil
	}
	return "", nil, fmt.Errorf("several networks are running, choose one with --run: %s", strings.Join(names, ", "))
}

func call(run string, a ask) (answer, error) {
	var r answer
	dir, _, err := find(run)
	if err != nil {
		return r, err
	}
	c, err := net.Dial("unix", filepath.Join(dir, "manager.sock"))
	if err != nil {
		return r, err
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(a); err != nil {
		return r, err
	}
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return r, err
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// Tell sends a typed command to the running network.
func Tell(run, text string) (string, error) {
	r, err := call(run, ask{Do: "command", Text: text})
	return r.Text, err
}

// List returns the state of the devices and external machines of the running network.
func List(run string) ([]Row, time.Duration, time.Duration, error) {
	r, err := call(run, ask{Do: "ps"})
	now := time.Now().UnixMicro()
	return r.Rows, time.Duration(now-r.Since) * time.Microsecond, time.Duration(r.Until-r.Since) * time.Microsecond, err
}

// Shell opens a shell inside a device of the running network.
func Shell(run, name string) error {
	_, l, err := find(run)
	if err != nil {
		return err
	}
	return (&engine.Engine{Run: l.Run}).Shell(name)
}
