// SPDX-License-Identifier: AGPL-3.0-or-later

package run

// Live tests: each opens a small network of its own (10.90.x.0/24) and removes
// it again. MQTTWEAVER_LIVE=1 go test ./internal/run -run Live -v

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/check"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

type screen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func liveProject(t *testing.T, number int, scenario string) Options {
	t.Helper()
	if os.Getenv("MQTTWEAVER_LIVE") == "" {
		t.Skip("MQTTWEAVER_LIVE not set: this test opens a network")
	}
	t.Parallel()
	csv := "t,temp\n"
	for i := range 120 {
		csv += fmt.Sprintf("%.1f,%d\n", 1700000000+float64(i)/2, 20+i%7)
	}
	broker := "" // MQTTWEAVER_BROKER overrides the default image
	if image := os.Getenv("MQTTWEAVER_BROKER"); image != "" {
		broker = "broker: { image: \"" + image + "\" }\n"
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "library", "devices"), 0o755)
	for name, text := range map[string]string{
		"d.csv":                      csv,
		"library/devices/store.yaml": "device: Store\nsensors: { temp: { decimals: 0 } }\nqos: { value: 1 }\n",
		"scenario.yaml":              scenario,
		"project.yaml": fmt.Sprintf("name: live%d\ndata: { file: d.csv, time: { column: t } }\nnetwork: { subnet: 10.90.%d.0/24 }\nstart: { spread: 500ms }\n"+
			broker+"devices:\n  - { name: d1, kind: store, topic: d/1, from: { temp: temp } }\n  - { name: d2, kind: store, topic: d/2, from: { temp: temp } }\n", number, number),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Options{Project: dir, Home: "../..", Runs: t.TempDir(), For: 14 * time.Second, Out: &screen{}}
}

// record runs a project and exports the recording.
func record(o Options) (dir string, err error) {
	if dir, err = Up(context.Background(), o); err == nil {
		err = Evaluate(dir, o.Out)
	}
	return dir, err
}

// A 3 s cut is followed one second later by a 6 s cut. The link must stay down
// until both have ended.
func TestLiveOverlappingCuts(t *testing.T) {
	o := liveProject(t, 1, "- { at: 3s, do: \"cut d1 for=3s\" }\n- { at: 4s, do: \"cut d1 for=6s\" }\n")
	dir, err := record(o)
	if err != nil {
		t.Fatalf("%v\n%s", err, o.Out)
	}
	f, _ := os.Open(filepath.Join(dir, "messages.csv"))
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	n, first := 0, 0.0
	for _, r := range rows[1:] {
		var at float64
		fmt.Sscan(r[col["time"]], &at)
		if r[col["name"]] == "d1" && r[col["dir"]] == "up" && at > 5 && at < 9.9 {
			if n++; n == 1 {
				first = at
			}
		}
	}
	if n > 0 {
		t.Errorf("d1 is cut until 10 s, but the capture has %d packets from it before that, the first at %.1f s", n, first)
	}
}

// With steps and readings on the same whole second, a command affects the reading
// at its start but not the one at its end, also in a replay.
func TestLiveReplay(t *testing.T) {
	o := liveProject(t, 4, "- { at: 0s, do: \"run d1 example-shift strength=5 for=2s\" }\n- { at: 4s, do: \"run d2 example-shift strength=3 for=1s\" }\n")
	o.For = 7 * time.Second
	first, err := record(o)
	if err != nil {
		t.Fatalf("%v\n%s", err, o.Out)
	}
	replay := Options{Project: first, Replay: first, Home: o.Home, Runs: t.TempDir(), Out: &screen{}}
	second, err := record(replay)
	if err != nil {
		t.Fatalf("%v\n%s", err, replay.Out)
	}
	for _, dir := range []string{first, second} {
		f, err := os.Open(filepath.Join(dir, "messages.csv"))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		col := map[string]int{}
		for i, h := range rows[0] {
			col[h] = i
		}
		touched := map[string][]string{}
		for _, r := range rows[1:] {
			if r[col["dir"]] == "up" && r[col["original"]] != "" {
				touched[r[col["name"]]] = append(touched[r[col["name"]]], r[col["row"]])
			}
		}
		if got := fmt.Sprint(touched); got != "map[d1:[0 1 2 3] d2:[8 9]]" {
			t.Errorf("%s: changed readings %s", filepath.Base(dir), got)
		}
	}
}

// A recording passes the check with every layout of the data.
func TestLiveLayouts(t *testing.T) {
	rows, long := "t,north,south\n", "t,sensor,value\n"
	var files [2]string
	for i := range 40 {
		at := 1700000000 + float64(i)/2
		north, south := 20+i%7, 30-i%5
		rows += fmt.Sprintf("%.1f,%d,%d\n", at, north, south)
		long += fmt.Sprintf("%.1f,north,%d\n%.1f,south,%d\n", at, north, at, south)
		files[0] += fmt.Sprintf("%.1f,%d\n", at, north)
		files[1] += fmt.Sprintf("%.1f,%d\n", at, south)
	}
	for i, c := range []struct {
		layout, data, suffix string
		files                map[string]string
	}{
		{"rows", "file: d.csv, time: { column: t }", "", map[string]string{"d.csv": rows}},
		{"long", "file: d.csv, time: { column: t }, sensor: sensor, value: value", "", map[string]string{"d.csv": long}},
		{"files", "time: { unit: s }", ".csv", map[string]string{"north.csv": "t,v\n" + files[0], "south.csv": "t,v\n" + files[1]}},
	} {
		t.Run(c.layout, func(t *testing.T) {
			o := liveProject(t, 5+i, "- { at: 2s, do: \"run d1 example-shift strength=5 for=1s\" }\n")
			o.For = 5 * time.Second
			project := filepath.Join(o.Project, "project.yaml")
			text, err := os.ReadFile(project)
			if err != nil {
				t.Fatal(err)
			}
			edited := strings.NewReplacer(
				"file: d.csv, time: { column: t }", "layout: "+c.layout+", "+c.data,
				"topic: d/1, from: { temp: temp }", "topic: d/1, from: { temp: north"+c.suffix+" }",
				"topic: d/2, from: { temp: temp }", "topic: d/2, from: { temp: south"+c.suffix+" }",
			).Replace(string(text)) + "listeners: [ { name: panel, topics: [\"d/#\"] } ]\n"
			c.files["project.yaml"] = edited
			for name, text := range c.files {
				if err := os.WriteFile(filepath.Join(o.Project, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := record(o)
			if err != nil {
				t.Fatalf("%v\n%s", err, o.Out)
			}
			report, err := check.Run(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !report.Passed {
				var out bytes.Buffer
				report.Print(&out)
				t.Errorf("the recording failed the check:\n%s", out.String())
			}
		})
	}
}

// A device that dies during the run is reported right away.
func TestLiveDeadDevice(t *testing.T) {
	o := liveProject(t, 2, "")
	done := make(chan error, 1)
	go func() { _, err := record(o); done <- err }()
	for !strings.Contains(fmt.Sprint(o.Out), "recording") {
		select {
		case err := <-done:
			t.Fatalf("%v\n%s", err, o.Out)
		case <-time.After(50 * time.Millisecond):
		}
	}
	time.Sleep(4 * time.Second)
	names, _ := exec.Command("podman", "ps", "--filter", "label=mqttweaver.run", "--format", "{{.Names}}").Output()
	for _, n := range strings.Fields(string(names)) {
		if strings.HasPrefix(n, "mqttweaver-live2-") && strings.HasSuffix(n, "-d1") {
			exec.Command("podman", "kill", n).Run()
		}
	}
	time.Sleep(6 * time.Second)
	during := fmt.Sprint(o.Out)
	<-done
	if !strings.Contains(during[strings.Index(during, "recording"):], "d1") {
		t.Errorf("no output about d1 six seconds after it was killed:\n%s", during)
	}
}

// Two runs of one project that start in the same second must not share a name,
// or the cleanup of one removes the other.
func TestLiveRunsInSameSecond(t *testing.T) {
	a := liveProject(t, 3, "")
	b := a
	a.For, b.For = 5*time.Second, 5*time.Second
	b.Runs, b.Out = t.TempDir(), &screen{}
	errs := make([]error, 2)
	for time.Now().Nanosecond() > 50_000_000 {
		time.Sleep(5 * time.Millisecond)
	}
	var wg sync.WaitGroup
	for i, o := range []Options{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); _, errs[i] = record(o) }()
	}
	wg.Wait()
	if errs[0] != nil && errs[1] != nil {
		t.Errorf("one of the two should have finished:\n  %v\n  %v", errs[0], errs[1])
	}
}

// Runs that ask for the same name get different ones, and a locked folder
// cannot be taken until its lock is released.
func TestRunNameReservation(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	a, b := &manager{spec: &config.Spec{}}, &manager{spec: &config.Spec{}}
	first, err := a.reserveName("store-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.reserveName("store-1")
	if err != nil || a.spec.Run == b.spec.Run || a.sock == b.sock || a.spec.Network.Bridge == b.spec.Network.Bridge {
		t.Fatalf("%v: %s and %s", err, a.spec.Run, b.spec.Run)
	}
	if l, _ := lockDir(a.sock); l != nil {
		t.Error("the folder of a running run was locked a second time")
	}
	first.Close() // as when the process exits
	if l, _ := lockDir(a.sock); l == nil {
		t.Error("the folder of an ended run cannot be locked")
	} else {
		l.Close()
	}
	second.Close()
}

// Only one run is evaluated at a time.
func TestTurn(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	var first, second screen
	end := Turn(&first)
	done := make(chan bool)
	go func() { Turn(&second)(); close(done) }()
	select {
	case <-done:
		t.Fatal("two turns at the same time")
	case <-time.After(300 * time.Millisecond):
	}
	end()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the second turn did not begin after the first")
	}
	if first.String() != "" || !strings.Contains(second.String(), "waiting") {
		t.Errorf("printed %q and %q", first.String(), second.String())
	}
}
