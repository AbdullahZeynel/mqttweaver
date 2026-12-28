// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Tests of the log fields the labels are made from: event, effect, changed and
// original (docs/formats.md §4 and §5).

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// The message holds a value changed by an attack and one changed by a normal
// module that runs after it. It must name the attack.
func TestAttackAndNormalModule(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20", "hum", "50"),
		reading(1, 1, "a", "temp", "21", "hum", "51"),
	}, 2, run(1, 0.2, "shift-temp", "attack", 5, 0), run(2, 0.4, "shift-hum", "normal", 3, 0))
	l := find(t, r, `{"temp":16,"hum":48}`)
	if l.Event != 1 {
		t.Errorf("got event %d, want 1\n%s", l.Event, r)
	}
}

// Repeats exist only because of the set command, even if a normal module has
// changed their values.
func TestRepeatsNameTheSet(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20", "hum", "50"),
		reading(1, 1, "a", "temp", "21", "hum", "51"),
	}, 2, run(1, 0.2, "shift-hum", "normal", 3, 0), set(2, 0.4, "200ms", "attack", 0))
	n := 0
	for _, l := range r.sent() {
		if l.Effect == "repeated" && l.Event != 2 {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d repeats do not name event 2\n%s", n, r)
	}
}

func TestSetLongAfterAttack(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20"),
		reading(1, 10, "a", "temp", "21"),
		reading(2, 600, "a", "temp", "22"),
		reading(3, 610, "a", "temp", "23"),
	}, 612, run(1, 5, "shift-temp", "attack", 5, 10), set(2, 601, "1s", "normal", 5))
	n := 0
	for _, l := range r.sent() {
		if l.DueUS >= 601e6 && l.Event == 1 {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d messages name an attack that ended ten minutes earlier\n%s", n, r)
	}
}

// A merged message without the values of a dropped group is a changed message.
func TestMergedMessageWithDroppedGroup(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6, Merge: true})
	d.TickPhaseUS = 4e6
	r := replay(t, d, []source.Reading{reading(0, 1, "a", "temp", "20", "hum", "50"), reading(0, 2, "b", "set", "4")}, 5,
		run(1, 0.5, "drop-b", "attack", 1, 0))
	l := find(t, r, `{"temp":20,"hum":50}`)
	if l.Event != 1 {
		t.Errorf("got event %d for a message without the dropped group, want 1\n%s", l.Event, r)
	}
}

// The event must not depend on the iteration order of a map, hence the many runs.
func TestMergedMessageOfTwoCommands(t *testing.T) {
	events := map[int]int{}
	for range 200 {
		d := testDevice(config.SendSpec{EveryUS: 5e6, Merge: true})
		d.TickPhaseUS = 4e6
		r := replay(t, d, []source.Reading{reading(0, 1, "a", "temp", "20", "hum", "50"), reading(0, 3, "b", "set", "4")}, 5,
			run(1, 0.5, "shift-temp", "attack", 5, 1), run(2, 2, "shift-set", "normal", 1, 0))
		events[r.sent()[0].Event]++
	}
	if len(events) != 1 || events[1] == 0 {
		t.Errorf("events of the message in 200 equal runs: %v, want only 1", events)
	}
}

// When a delaying module ends, held readings can reach a timer gateway after newer
// ones and replace them. The old value that is sent must name the event.
func TestDelayWithTimer(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6})
	d.TickPhaseUS = 4.9e6
	var rs []source.Reading
	for i := range 20 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i)))
	}
	r := replay(t, d, rs, 20, run(1, 0.5, "delay", "attack", 6, 3))
	normal := replay(t, d, rs, 20)
	want := map[int64]string{}
	for _, l := range normal.sent() {
		want[l.DueUS] = *l.Payload
	}
	for _, l := range r.sent() {
		if want[l.DueUS] != *l.Payload && l.Event == 0 {
			t.Errorf("%.1f s: %s was sent instead of %s and names no event", float64(l.DueUS)/1e6, *l.Payload, want[l.DueUS])
		}
	}
	if t.Failed() {
		t.Log("\n" + r.String())
	}
}

// After a pause between two ticks an old value is sent. It must name the event.
func TestPauseWithTimer(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6})
	d.TickPhaseUS = 4.9e6
	var rs []source.Reading
	for i := range 6 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i)))
	}
	r := replay(t, d, rs, 6, command(3.5, Command{Event: 1, Do: "pause", As: "fault", ForUS: 1e6}))
	for _, l := range r.sent() {
		if *l.Payload != `{"temp":24}` && l.Event == 0 {
			t.Errorf("%s was sent instead of {\"temp\":24}, effect %q, and names no event\n%s", *l.Payload, l.Effect, r)
		}
	}
}

func TestPausedTimerReason(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 2e6})
	d.TickPhaseUS = 1.5e6
	var rs []source.Reading
	for i := range 8 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i)))
	}
	r := replay(t, d, rs, 8, command(2, Command{Event: 1, Do: "pause", As: "fault", ForUS: 3e6}))
	for _, l := range r.lines {
		if l.Type == "withheld" && l.Reason != "paused" {
			t.Errorf("got reason %q, want paused\n%s", l.Reason, r)
		}
	}
}

// The attack ends before the timer fires. A message that lacks a value or holds an
// old one has the effect "changed"; "after" is for right values only.
func TestTimerAfterAttack(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6, Merge: true})
	d.TickPhaseUS = 4e6
	r := replay(t, d, []source.Reading{reading(0, 1, "a", "temp", "20", "hum", "50"), reading(0, 2, "b", "set", "4")}, 5,
		run(1, 0.5, "drop-b", "attack", 1, 2.5))
	if l := r.sent()[0]; l.Effect != "changed" || strings.Join(l.Changed, ",") != "set" {
		t.Errorf("%s was sent instead of %s: effect %q, changed %v\n%s", *l.Payload, l.Original, l.Effect, l.Changed, r)
	}
	d = testDevice(config.SendSpec{EveryUS: 5e6})
	d.TickPhaseUS = 4.9e6
	var rs []source.Reading
	for i := range 12 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i)))
	}
	r = replay(t, d, rs, 12, run(1, 0.5, "delay", "attack", 6, 3))
	for _, l := range r.sent() {
		if l.Original != "" && l.Original != *l.Payload && (l.Effect != "changed" || len(l.Changed) == 0) {
			t.Errorf("%s was sent instead of %s: effect %q, changed %v\n%s", *l.Payload, l.Original, l.Effect, l.Changed, r)
		}
	}
}

// At the first tick the module still holds all readings. The withheld line must
// name its event, or the audit reports the message as missing.
func TestWithheldWhileAllReadingsAreHeld(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 2e6})
	d.TickPhaseUS = 1.4e6
	var rs []source.Reading
	for i := range 12 {
		rs = append(rs, reading(i, float64(i)/2, "a", "temp", fmt.Sprint(20+i)))
	}
	r := replay(t, d, rs, 6, run(1, 1.7, "delay", "attack", 5, 4))
	for _, l := range r.lines {
		if l.Type == "withheld" && l.Event == 0 {
			t.Errorf("%.1f s: withheld with reason %q, but no event\n%s", float64(l.DueUS)/1e6, l.Reason, r)
			break
		}
	}
}

// A reading that was sent once is not withheld, even if a later copy of it is.
func TestCopiesDuringPause(t *testing.T) {
	pause := command(2.5, Command{Event: 2, Do: "pause", As: "fault", ForUS: 6e6})
	for _, name := range []string{"repeat-later", "delay-twice"} {
		r := replay(t, testDevice(config.SendSpec{When: "every-reading"}), rising(12), 12, run(1, 0.5, name, "attack", 1, 5), pause)
		sent, withheld := map[int]int{}, map[int]int{}
		for _, l := range r.lines {
			if l.Type == "message" {
				sent[*l.Row]++
			} else if l.Type == "withheld" {
				withheld[*l.Row]++
			}
		}
		for i := range 12 {
			if sent[i] > 0 && withheld[i] > 0 || sent[i]+withheld[i] == 0 || withheld[i] > 1 {
				t.Errorf("%s: row %d sent %d times, withheld %d times\n%s", name, i, sent[i], withheld[i], r)
				break
			}
		}
	}
}

// All copies of a changed reading have the same original.
func TestOriginalOfCopies(t *testing.T) {
	r := replay(t, testDevice(everyReading), rising(6), 6, run(1, 0.5, "raise-and-repeat", "attack", 1, 2))
	n := 0
	for _, l := range r.sent() {
		if l.Event == 0 {
			continue
		}
		n++
		if l.Original != fmt.Sprintf(`{"temp":%d}`, 20+*l.Row) || fmt.Sprint(l.Changed) != "[temp]" {
			t.Errorf("row %d: %s, original %q, changed %v", *l.Row, *l.Payload, l.Original, l.Changed)
		}
	}
	if n != 6 { // rows 1 and 2, three copies each
		t.Errorf("%d changed messages, want 6\n%s", n, r)
	}
	if len(r.p.matched) != 0 {
		t.Errorf("%d matched messages were not removed", len(r.p.matched))
	}
}

// Two readings of the same moment are delayed. Each has its own original, so none
// of them differs from it.
func TestOriginalOfReadingsAtSameMoment(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20"),
		reading(1, 1, "a", "temp", "21"),
		reading(2, 1, "a", "temp", "22"),
	}, 4, run(1, 0.5, "delay", "attack", 1, 0))
	for _, l := range r.sent() {
		if l.Original != "" && len(l.Changed) == 0 {
			t.Errorf("%s has the original %s, but no changed field\n%s", *l.Payload, l.Original, r)
		}
	}
}

// An attack delays a reading for five seconds, and a normal module adds 0.3 s.
func TestAttackDelayAndNormalDelay(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{reading(0, 0, "a", "temp", "20"), reading(1, 1, "a", "temp", "21")}, 12,
		run(1, 0.2, "delay", "attack", 5, 0), run(2, 0.4, "delay", "normal", 0.3, 0))
	for _, l := range r.sent() {
		if *l.Row == 1 && classOf(l, r.p) != "attack" {
			t.Errorf("row 1 names event %d, want 1\n%s", l.Event, r)
		}
	}
}

// A random module of class normal starts during an attack and goes on after it.
func TestRandomModuleAfterAttack(t *testing.T) {
	var rs []source.Reading
	for i := range 60 {
		rs = append(rs, reading(i, float64(i), "a", "temp", "20"))
	}
	r := replay(t, testDevice(everyReading), rs, 60, run(1, 0.5, "shift-temp", "attack", 5, 4), run(2, 2.5, "noise", "normal", 1, 0))
	n, all := 0, 0
	for _, l := range r.sent() {
		if l.DueUS > 10e6 {
			all++
			if classOf(l, r.p) == "attack" {
				n++
			}
		}
	}
	if n > 0 {
		t.Errorf("%d of %d messages after 10 s name the attack that ended at 4.5 s", n, all)
	}
}

// The second module gets the same input twice and, because it has state, answers
// differently. It must not be taken for a random one.
func TestStatefulModuleAfterRepeatingModule(t *testing.T) {
	var rs []source.Reading
	for i := range 40 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i%3)))
	}
	r := replay(t, testDevice(everyReading), rs, 40,
		run(1, 0.2, "shift-temp", "attack", 5, 1), run(2, 5.2, "twice", "normal", 1, 0), run(3, 5.4, "alternate", "normal", 1, 0))
	n, all := 0, 0
	for _, l := range r.sent() {
		if l.DueUS > 10e6 {
			all++
			if classOf(l, r.p) == "attack" {
				n++
			}
		}
	}
	if n > 0 {
		t.Errorf("%d of %d messages after 10 s name the attack that ended at 1.2 s", n, all)
	}
}

// A connection lost long after an attack is not an effect of it.
func TestConnectionLossAfterAttack(t *testing.T) {
	var rs []source.Reading
	for i := range 40 {
		rs = append(rs, reading(i, float64(i)*30, "a", "temp", fmt.Sprint(20+i%3)))
	}
	down := action{600, func(p *Player, _ int64) { p.SetOnline(false) }}
	up := action{700, func(p *Player, _ int64) { p.SetOnline(true) }}
	r := replay(t, testDevice(onChange), rs, 1200, run(1, 40, "shift-temp", "attack", 5, 60), down, up)
	for _, l := range r.lines {
		if l.DueUS >= 600e6 && l.Event == 1 {
			t.Errorf("%.0f s: %s %s%s names the attack that ended at 100 s", float64(l.DueUS)/1e6, l.Type, l.Reason, l.Effect)
		}
	}
}
