// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// During a cut the player has nothing to stop, but a program may still run.
func TestStopProgramDuringCut(t *testing.T) {
	var log bytes.Buffer
	a := &agent{log: NewJournal(&log), phase: "running", programs: map[int]*program{}}
	var err error
	a.player, err = NewPlayer(testDevice(everyReading), 1, 0, func() (*source.Reading, error) { return nil, nil }, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.player.Do(Command{Event: 1, Do: "cut", As: "fault"}, 0); err != nil {
		t.Fatal(err)
	}
	process := exec.Command("sleep", "60")
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	a.programs[2] = &program{Command: Command{Event: 2}, name: "scan", cmd: process}

	if err := a.stop(Command{Event: 3, Do: "stop", Text: "stop d1", As: "normal"}); err != nil {
		t.Errorf("stop: %v", err)
	}
	if process.Wait() == nil {
		t.Error("the program ended by itself instead of being stopped")
	}
	delete(a.programs, 2)
	if a.stop(Command{Event: 4, Do: "stop", As: "normal"}) == nil {
		t.Error("no error although nothing is running")
	}
	a.log.Close()
	if !strings.Contains(log.String(), `"text":"stop d1"`) {
		t.Errorf("the command is not in the log:\n%s", log.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// While the disk is busy, Write must not block. All lines are written later, in order.
func TestJournalWithBusyDisk(t *testing.T) {
	free := make(chan struct{})
	var file bytes.Buffer
	j := NewJournal(writerFunc(func(b []byte) (int, error) { <-free; return file.Write(b) }))
	start := time.Now()
	const n = 2000
	for i := range n {
		j.Write(map[string]int{"n": i})
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("%d lines took %v while the disk was busy", n, d)
	}
	close(free)
	j.Close()
	j.Write("too late")
	lines := strings.Split(strings.TrimSpace(file.String()), "\n")
	if len(lines) != n {
		t.Fatalf("%d lines in the file, want %d", len(lines), n)
	}
	for i, l := range lines {
		if l != fmt.Sprintf(`{"n":%d}`, i) {
			t.Fatalf("line %d is %s", i, l)
		}
	}
}
