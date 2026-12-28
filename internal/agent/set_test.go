// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Tests of "set every=" (docs/formats.md §4).

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Between two readings the last value is repeated.
func TestSetFaster(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7"}, 9,
		command(0.5, Command{Event: 2, Do: "set", Args: map[string]string{"every": "300ms"}, ForUS: 1e6})),
		`0.0 {"temp":5}`, `0.5 {"temp":5} repeat repeated#2`, `0.8 {"temp":5} repeat repeated#2`,
		`1.0 {"temp":6}`, `1.4 {"temp":6} repeat repeated#2`, `2.0 {"temp":7}`)
}

func TestSetSlower(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7", "8"}, 9,
		command(0.5, Command{Event: 2, Do: "set", Args: map[string]string{"every": "2s"}, ForUS: 2.2e6})),
		`0.0 {"temp":5}`, `0.5 {"temp":5} repeat repeated#2`, `1.0 withheld row 1 set#2`, `2.0 {"temp":7}`, `3.0 {"temp":8}`)
}

func TestSetWithModule(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6"}, 1.8,
		command(0.2, Command{Event: 1, Do: "run", Name: "shift-temp", Strength: 1}),
		command(0.3, Command{Event: 2, Do: "set", Args: map[string]string{"every": "400ms"}})),
		`0.0 {"temp":5}`, `0.3 {"temp":5} repeat repeated#2`, `0.7 {"temp":5} repeat repeated#2`,
		`1.0 {"temp":5} changed#1 temp was {"temp":6}`, `1.5 {"temp":5} repeat repeated#1 temp`)
}

// With on-change, a beat sends the newest reading even if its value has not
// changed. The readings it replaces are withheld.
func TestSetWithOnChange(t *testing.T) {
	values := []string{"20", "20", "20", "21", "20", "20", "20", "20", "20", "22", "22"}
	d := testDevice(onChange)
	r := replay(t, d, temps(values), 11, set(1, 2.5, "2s", "normal", 6))
	want := []string{
		"0.0 d/1 {\"temp\":20} row=0 cause=reading effect= event=0",
		"2.5 d/1 {\"temp\":20} row=2 cause=repeat effect=repeated event=1",
		"3.0 withheld row=3 set event=1",
		"4.0 d/1 {\"temp\":20} row=4 cause=tick effect= event=0",
		"6.0 d/1 {\"temp\":20} row=6 cause=tick effect=added event=1",
		"8.0 d/1 {\"temp\":20} row=8 cause=tick effect=added event=1",
		"9.0 d/1 {\"temp\":22} row=9 cause=reading effect= event=0",
	}
	got := strings.Split(strings.ReplaceAll(r.String(), " changed=[]", ""), "\n")
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// With a timer, the message of a tick waits for the beat and keeps the planned time
// of the tick. If a newer reading arrives first, the message is withheld, and the
// beat sends the newer reading.
func TestSetWithTimer(t *testing.T) {
	for _, c := range []struct {
		name string
		send config.SendSpec
		rs   []source.Reading
		want string
	}{
		{"one group", config.SendSpec{EveryUS: 4e6}, rising(9), `
0.5 repeat map[a:0] {"temp":20}
2.0 withheld map[a:2] set#1
3.5 repeat map[a:3] {"temp":23}
6.0 tick map[a:6] {"temp":26} beat 6.5`},
		{"merged", config.SendSpec{EveryUS: 4e6, Merge: true}, []source.Reading{
			reading(0, 0, "a", "temp", "20"),
			reading(0, 1, "b", "set", "4"),
			reading(1, 3, "b", "set", "5"), // new in one group only
			reading(1, 5, "a", "temp", "21"),
		}, `
0.5 repeat map[a:0] {"temp":20}
2.0 withheld map[a:0 b:0] set#1
3.5 repeat map[a:0 b:1] {"temp":20,"set":5}
6.0 tick map[a:1 b:1] {"temp":21,"set":5} beat 6.5`},
		{"split", config.SendSpec{EveryUS: 4e6, Split: "field", As: "number"}, []source.Reading{
			reading(0, 0, "a", "temp", "20", "hum", "50"),
			reading(1, 1, "a", "temp", "21"),
			reading(2, 3, "a", "temp", "22"), // the newest humidity is still that of row 0
		}, `
0.5 repeat map[a:0] 20
0.5 repeat map[a:0] 50
2.0 withheld map[a:1] set#1
2.0 tick map[a:0] 50 beat 3.5
3.5 repeat map[a:2] 22
6.0 tick map[a:2] 22 beat 6.5`},
	} {
		d := testDevice(c.send)
		d.TickPhaseUS = 2e6
		r := replay(t, d, c.rs, 7, set(1, 0.5, "3s", "normal", 0))
		var got []string
		for _, l := range r.lines {
			rows := l.Rows
			if l.Row != nil {
				rows = map[string]int{l.Group: *l.Row}
			}
			due := float64(l.DueUS) / 1e6
			switch {
			case l.Type == "withheld":
				got = append(got, fmt.Sprintf("%.1f withheld %v %s#%d", due, rows, l.Reason, l.Event))
			case l.Type == "message" && l.BeatUS > 0:
				got = append(got, fmt.Sprintf("%.1f %s %v %s beat %.1f", due, l.Cause, rows, *l.Payload, float64(l.BeatUS)/1e6))
			case l.Type == "message":
				got = append(got, fmt.Sprintf("%.1f %s %v %s", due, l.Cause, rows, *l.Payload))
			}
		}
		sort.Strings(got)
		want := strings.Split(strings.TrimSpace(c.want), "\n")
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// A message that is replaced before the beat, or outdated at the beat, is withheld
// by the set and not by a command that came later.
func TestWithheldMessagesNameTheSet(t *testing.T) {
	for _, c := range []struct {
		every, phase int64
		want         string
	}{
		{0, 0, "[row 1 set#1 row 2 set#1]"},   // replaced by the next reading
		{1e6, 0, "[row 1 set#1 row 2 set#1]"}, // replaced on the next tick
		{4e6, 2e6, "[row 2 set#1]"},           // row 3 arrives after the tick
	} {
		d := testDevice(config.SendSpec{When: "every-reading", EveryUS: c.every})
		d.TickPhaseUS = c.phase
		r := replay(t, d, rising(6), 6, set(1, 0.5, "3s", "normal", 0), run(2, 0.7, "shift-temp", "attack", 1, 0))
		var got []string
		for _, l := range r.lines {
			if l.Type == "withheld" && l.DueUS < 3.5e6 { // the first beat after the start is at 3.5 s
				got = append(got, fmt.Sprintf("row %d %s#%d", *l.Row, l.Reason, l.Event))
			}
		}
		if fmt.Sprint(got) != c.want {
			t.Errorf("every %d s: got %v, want %s\n%s", c.every/1e6, got, c.want, r)
		}
	}
}

func TestSetKeepsMergedMessages(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6, Merge: true})
	d.TickPhaseUS = 4e6
	r := replay(t, d, []source.Reading{
		reading(0, 1, "a", "temp", "20", "hum", "50"),
		reading(0, 2, "b", "set", "4"),
		reading(1, 5, "a", "temp", "21", "hum", "51"),
		reading(1, 6, "b", "set", "4"),
	}, 9, set(1, 4.5, "1s", "normal", 0))
	for _, l := range r.sent() {
		if !strings.Contains(*l.Payload, "temp") || !strings.Contains(*l.Payload, "set") {
			t.Errorf("%s does not hold both groups\n%s", *l.Payload, r)
			break
		}
	}
}

// Every reading that a slower timer skips must be in the log.
func TestSlowerTimerLogsAllReadings(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 1e6})
	d.TickPhaseUS = 0.5e6
	var rs []source.Reading
	for i := range 10 {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i)))
	}
	r := replay(t, d, rs, 10, set(1, 1.7, "4s", "normal", 0))
	for i := range 10 {
		if !strings.Contains(r.String(), fmt.Sprintf("row=%d", i)) {
			t.Errorf("row %d is not in the log\n%s", i, r)
			break
		}
	}
}

// Two rows with the same time are two readings (docs/formats.md §2), so both must
// be in the log.
func TestSetWithReadingsAtSameMoment(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20"),
		reading(1, 1, "a", "temp", "21"),
		reading(2, 1, "a", "temp", "22"),
		reading(3, 2, "a", "temp", "23"),
	}, 4, set(1, 0.3, "500ms", "normal", 0))
	if !strings.Contains(r.String(), "row=1") {
		t.Errorf("row 1 is not in the log\n%s", r)
	}
}

func TestBeatInLog(t *testing.T) {
	r := replay(t, testDevice(everyReading), rising(8), 8, set(1, 2.5, "2s", "normal", 4))
	got := ""
	for _, l := range r.sent() {
		got += fmt.Sprintf("%d@%.1f/%.1f ", *l.Row, float64(l.DueUS)/1e6, float64(l.BeatUS)/1e6)
	}
	if want := "0@0.0/0.0 1@1.0/0.0 2@2.0/0.0 2@2.5/0.0 4@4.0/4.5 6@6.0/6.5 7@7.0/0.0 "; got != want {
		t.Errorf("row@due/beat\ngot  %s\nwant %s", got, want)
	}
}

// A set with a duration suspends the one before it; a set without one ends it.
func TestSetDuringSet(t *testing.T) {
	r := replay(t, testDevice(config.SendSpec{When: "every-reading"}), rising(60), 60,
		set(1, 5.2, "5s", "normal", 0), set(2, 20.1, "500ms", "attack", 4), set(3, 40.1, "2s", "normal", 0))
	messages := func(from, to float64) (n int) {
		return r.count(func(l Line) bool {
			return l.Type == "message" && float64(l.AtUS)/1e6 >= from && float64(l.AtUS)/1e6 < to
		})
	}
	if a, b, c := messages(6, 20), messages(26, 40), messages(41, 59); a != 2 || b != 2 || c != 9 {
		t.Errorf("messages with every=5s, after the attack, with every=2s: %d %d %d, want 2 2 9\n%s", a, b, c, r)
	}
	var ends []int
	for _, l := range r.lines {
		if l.Type == "command-end" {
			ends = append(ends, l.Event)
		}
	}
	if fmt.Sprint(ends) != "[2 1]" {
		t.Errorf("events of the command-end lines: got %v, want [2 1]", ends)
	}
	if len(r.p.gateways[baseline].rates) != 0 || len(r.p.commands) != 3 {
		t.Error("the baseline twin got a command")
	}
}

func TestSetResumesAfterAttack(t *testing.T) {
	var rs []source.Reading
	for i := range 120 {
		rs = append(rs, reading(i, float64(i)*5, "a", "temp", fmt.Sprint(20+i%7)))
	}
	r := replay(t, testDevice(everyReading), rs, 600, set(1, 10.3, "1s", "normal", 0), set(2, 60.1, "200ms", "attack", 5))
	before, after, attacks := 0, 0, 0
	for _, l := range r.sent() {
		switch s := float64(l.DueUS) / 1e6; {
		case s > 20 && s < 60:
			before++
		case s > 70:
			after++
			if classOf(l, r.p) == "attack" {
				attacks++
			}
		}
	}
	perMinute := func(n int, sec float64) float64 { return float64(n) / sec * 60 }
	if after == 0 || perMinute(after, 530) < 0.5*perMinute(before, 40) {
		t.Errorf("%.0f messages a minute before the attack, %.0f after it", perMinute(before, 40), perMinute(after, 530))
	}
	if attacks > 0 {
		t.Errorf("%d of %d messages sent 5 s and more after the attack name it", attacks, after)
	}
}

func TestStopEndsAllSets(t *testing.T) {
	r := replay(t, testDevice(config.SendSpec{When: "every-reading"}), rising(30), 30,
		set(1, 5.2, "5s", "normal", 0), set(2, 8.1, "500ms", "attack", 60), command(10.1, Command{Event: 3, Do: "stop"}))
	n := r.count(func(l Line) bool {
		return l.Type == "message" && l.DueUS >= 11e6 && l.Event == 0 && l.Cause == "reading"
	})
	if n != 19 {
		t.Errorf("%d normal messages after the stop, want 19\n%s", n, r)
	}
}
