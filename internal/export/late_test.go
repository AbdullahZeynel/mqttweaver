// SPDX-License-Identifier: AGPL-3.0-or-later

package export

// Tests of what counts as late (docs/formats.md §7).

import (
	"fmt"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
)

// A device behind a slow link is always 300 ms late. An attack on another device
// does not change that, so none of its messages is affected.
func TestUsualLateness(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+100*second, runStart+200*second, 1, "d1", "run d1 m", "attack")
	r.addLine("devices/d2", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.12:40000"})
	r.sendConnect(runStart-second, "10.0.0.12", 40000)
	for i := range 300 {
		at := runStart + int64(i)*second
		p := fmt.Sprintf(`{"temp":%d}`, i)
		r.addLine("devices/d2", agent.Line{Type: "message", AtUS: at, DueUS: at, Conn: 1, Topic: "d/2", Payload: &p, Cause: "reading"})
		r.sendPublish(at+300_000, "10.0.0.12", 40000, "d/2", p)
	}
	n := 0
	for _, m := range r.table() {
		if m["name"] == "d2" && m["affected"] == "1" {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d messages of d2 are affected by an attack on d1, want none", n)
	}
}

// Messages of a normal command that are late because of a cut have the label of
// the cut (rule 4).
func TestCutDuringNormalCommand(t *testing.T) {
	for as, want := range map[string]string{"fault": "attack=0 affected=0 fault=1", "attack": "attack=0 affected=1 fault=0"} {
		r := newRun(t)
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
		r.sendConnect(runStart-second, "10.0.0.11", 40000)
		r.addCommand(runStart+5*second, runStart+300*second, 1, "d1", "set d1 every=1s", "normal")
		r.addCommand(runStart+10*second, runStart+20*second, 2, "d1", "cut d1 for=10s", as)
		for i := range 5 {
			due := runStart + int64(11+i)*second
			p := fmt.Sprintf(`{"temp":%d}`, i)
			r.addLine("devices/d1", agent.Line{Type: "message", AtUS: due, DueUS: due, Conn: 1, Topic: "d/1", Payload: &p,
				Event: 1, Effect: "repeated", Cause: "repeat"})
			r.sendPublish(runStart+20*second+int64(200+i)*1000, "10.0.0.11", 40000, "d/1", p)
		}
		bad := map[string]int{}
		for _, m := range r.table() {
			if m["type"] == "PUBLISH" && labels(m) != want {
				bad[labels(m)]++
			}
		}
		if len(bad) > 0 {
			t.Errorf("cut as=%s: late messages have the labels %v, want %s", as, bad, want)
		}
	}
}

// A message that waits for the beat of a normal set command is not late, so an
// attack on another device does not affect it.
func TestWaitForBeatIsNotLate(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+100*second, runStart+200*second, 1, "d1", "run d1 m", "attack")
	r.addCommand(runStart+120*second, runStart+140*second, 2, "d2", "set d2 every=2s", "normal")
	r.addLine("devices/d2", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.12:40000"})
	r.sendConnect(runStart-second, "10.0.0.12", 40000)
	for i := range 1000 {
		due, beat := runStart+int64(i)*second, int64(0)
		at := due
		if i >= 120 && i < 140 {
			if i%2 == 1 {
				continue // replaced by the next reading
			}
			beat = due + 1_500_000
			at = beat
		}
		p := fmt.Sprintf(`{"temp":%d}`, i)
		r.addLine("devices/d2", agent.Line{Type: "message", AtUS: at, DueUS: due, BeatUS: beat, Conn: 1, Topic: "d/2", Payload: &p,
			Cause: "reading"})
		r.sendPublish(at+500, "10.0.0.12", 40000, "d/2", p)
	}
	for _, m := range r.table() {
		if m["name"] == "d2" && m["affected"] == "1" {
			t.Fatalf("the message of %s s waited for its beat and is affected", m["due"])
		}
	}
}
