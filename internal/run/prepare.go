// SPDX-License-Identifier: AGPL-3.0-or-later

// Package run executes a project: it prepares the run folder, starts the
// containers and the capture, forwards commands and cleans up.
package run

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Version of the tool, written into every run.json.
const Version = "0.2.0"

type Options struct {
	Project  string
	Home     string        // source folder of the tool: library, modules, Dockerfile
	Runs     string        // where run folders go; default <project>/runs
	For      time.Duration // real time to run; 0 = until the data ends
	From, To string        // window, overrides the project
	Speed    float64
	Record   string
	Scenario string // file; default <project>/scenario.yaml if it is there
	Replay   string // run folder: the same data, templates, addresses and commands again
	Trace    bool   // print the external commands
	Summary  bool   // plan only: omit addresses, templates and payload samples
	Out      io.Writer
}

func (o Options) say(format string, a ...any) { fmt.Fprintf(o.Out, format+"\n", a...) }

// Prepare reads the project and its data. It starts nothing.
func Prepare(o Options) (*config.Project, *config.Spec, map[string]*source.Stream, error) {
	fail := func(err error) (*config.Project, *config.Spec, map[string]*source.Stream, error) {
		return nil, nil, nil, err
	}
	p, err := config.Load(o.Project, filepath.Join(o.Home, "library"))
	if err != nil {
		return fail(err)
	}
	var old *config.Spec
	if o.Replay != "" {
		if old, err = readSpec(o.Replay); err != nil {
			return fail(err)
		}
		p.Name, p.Data.Dir, p.Speed, p.Record = old.Project, old.Data.Dir, old.Speed, old.Record
	}
	if o.From != "" {
		p.Data.From = o.From
	}
	if o.To != "" {
		p.Data.To = o.To
	}
	if o.Speed > 0 {
		p.Speed = o.Speed
	}
	if o.Record != "" {
		if o.Record != "plain" && o.Record != "encrypted" && o.Record != "both" {
			return fail(fmt.Errorf("--record: unknown value %q (plain, encrypted, both)", o.Record))
		}
		p.Record = o.Record
	}
	set, err := source.Open(p.Data)
	if err != nil {
		return fail(err)
	}
	spec, err := p.Resolve(set)
	if err != nil {
		return fail(err)
	}
	if old != nil {
		spec.Window = old.Window
	}
	streams, err := source.Load(spec, time.Duration(float64(o.For)*spec.Speed))
	if err != nil {
		return fail(err)
	}
	for _, d := range spec.Devices {
		if n := streams[d.Name].Late; n > 0 {
			o.say("! %s: %d rows were out of order and have been sorted by time", d.Name, n)
		}
		if d.Warning != "" {
			o.say("! %s: %s", d.Name, d.Warning)
		}
		if len(d.Absent) > 0 {
			o.say("! %s: fields missing from this data: %s", d.Name, strings.Join(d.Absent, ", "))
		}
	}
	return p, spec, streams, nil
}

// length is the wall-clock time from the start to just after the last reading of the window.
func (o Options) length(s *config.Spec) time.Duration {
	return time.Duration(math.Round(float64(s.Window.ToUS-s.Window.FromUS-1)/s.Speed)+1) * time.Microsecond
}

// preview counts what a device would send, without a network.
type preview struct {
	sent  int
	first []string
}

func (v *preview) Send(o agent.Outgoing) {
	v.sent++
	if len(v.first) < 3 {
		v.first = append(v.first, fmt.Sprintf("%8.3f s  %s  %s", float64(o.Line.DueUS)/1e6, o.Topic, o.Payload))
	}
}
func (v *preview) Log(agent.Line) {}

func simulate(d *config.DeviceSpec, s *source.Stream, speed float64, length time.Duration) (*preview, error) {
	v := &preview{}
	if err := simulateTo(d, s, speed, length, v); err != nil {
		return nil, err
	}
	return v, nil
}

// simulateTo drives the player of a device against a clock of its own.
func simulateTo(d *config.DeviceSpec, s *source.Stream, speed float64, length time.Duration, sink agent.Sink) error {
	next, stop := iter.Pull(s.Readings)
	defer stop()
	p, err := agent.NewPlayer(d, speed, 0, func() (*source.Reading, error) {
		r, ok := next()
		if !ok {
			return nil, nil
		}
		return &r, nil
	}, sink)
	if err != nil {
		return err
	}
	p.SetOnline(true)
	for p.Next() < length.Microseconds() {
		if err := p.Step(); err != nil {
			return err
		}
	}
	return nil
}

// Plan shows what would happen, without opening a network.
func Plan(o Options) error {
	_, spec, streams, err := Prepare(o)
	if err != nil {
		return err
	}
	length := o.length(spec)
	o.say("%s: %s, %s, will take %s", spec.Project, plural(len(spec.Devices), "device"), plural(len(spec.Listeners), "listener"), Clock(length))
	w := tabwriter.NewWriter(o.Out, 0, 0, 2, ' ', 0)
	fmt.Fprint(w, "\nDEVICE\t")
	if !o.Summary {
		fmt.Fprint(w, "KIND\tVIA\tADDRESS\t")
	}
	fmt.Fprintln(w, "READINGS\tSKIPPED\tMESSAGES\tPER MINUTE")
	var first strings.Builder
	total := 0
	for i := range spec.Devices {
		d := &spec.Devices[i]
		s := streams[d.Name]
		v, err := simulate(d, s, spec.Speed, length)
		if err != nil {
			return err
		}
		skipped := 0
		for _, k := range s.Skipped {
			skipped += k.Missing + k.NoValue
		}
		fmt.Fprintf(w, "%s\t", d.Name)
		if !o.Summary {
			via := d.Via
			if via == "" {
				via = "itself"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t", d.Kind, via, d.IP)
			fmt.Fprintf(&first, "\n%s, first messages:\n  %s\n", d.Name, strings.Join(v.first, "\n  "))
		}
		fmt.Fprintf(w, "%d\t%d\t%d\t%.0f\n", s.Len(), skipped, v.sent, float64(v.sent)/length.Minutes())
		total += v.sent
	}
	w.Flush()
	o.say("%s\n%d messages in all.", first.String(), total)
	return nil
}

// writeRunFolder creates the run folder with everything needed to repeat and
// check the run.
func writeRunFolder(o Options, p *config.Project, s *config.Spec, streams map[string]*source.Stream) (string, error) {
	root := o.Runs
	if root == "" {
		root = filepath.Join(p.Dir, "runs")
	}
	dir, err := filepath.Abs(filepath.Join(root, s.Run))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(dir); err == nil {
		return "", fmt.Errorf("folder already exists: %s", dir)
	}
	path := o.Project
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, "project.yaml")
	}
	if err := copyFile(path, filepath.Join(dir, "project.yaml")); err != nil {
		return "", err
	}
	for _, d := range s.Devices {
		if err := copyFile(p.TemplatePath("devices", d.Kind), filepath.Join(dir, "library", "devices", d.Kind+".yaml")); err != nil {
			return "", err
		}
		if d.Via != "" {
			if err := copyFile(p.TemplatePath("gateways", d.Via), filepath.Join(dir, "library", "gateways", d.Via+".yaml")); err != nil {
				return "", err
			}
		}
		at := filepath.Join(dir, "devices", d.Name)
		if err := os.MkdirAll(at, 0o755); err != nil {
			return "", err
		}
		if err := writeJSON(filepath.Join(at, "skipped.json"), streams[d.Name].Skipped); err != nil {
			return "", err
		}
		f, err := os.Create(filepath.Join(at, "source.jsonl"))
		if err != nil {
			return "", err
		}
		b := bufio.NewWriter(f)
		e := json.NewEncoder(b)
		for r := range streams[d.Name].Readings {
			if err := e.Encode(r); err != nil {
				return "", err
			}
		}
		if err := errors.Join(b.Flush(), f.Close()); err != nil {
			return "", err
		}
	}
	// Keep a copy of the user's modules.
	code, _ := filepath.Glob(filepath.Join(o.Home, "modules", "*.go"))
	for _, f := range code {
		if err := copyFile(f, filepath.Join(dir, "modules", filepath.Base(f))); err != nil {
			return "", err
		}
	}
	if len(code) > 0 { // a separate go.mod keeps `go test ./...` out of the copies
		if err := os.WriteFile(filepath.Join(dir, "modules", "go.mod"), []byte("module recorded\n"), 0o644); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "commands.jsonl"), nil, 0o644); err != nil {
		return "", err
	}
	return dir, nil
}

// changedModules lists the modules of an earlier run that are now changed or gone.
func (o Options) changedModules(old string) (names []string) {
	then, _ := filepath.Glob(filepath.Join(old, "modules", "*.go"))
	for _, f := range then {
		a, _ := os.ReadFile(f)
		b, err := os.ReadFile(filepath.Join(o.Home, "modules", filepath.Base(f)))
		if err != nil || !bytes.Equal(a, b) {
			names = append(names, filepath.Base(f))
		}
	}
	return names
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o644)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// plural formats a count with its noun: 1 device, 2 devices.
func plural(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// Clock writes a duration as hh:mm:ss.
func Clock(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
}
