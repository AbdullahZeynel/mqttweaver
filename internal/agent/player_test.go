// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

func TestEveryReadingAndOnChange(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "5", "5.2"}, 9), `0.0 {"temp":5}`, `1.0 {"temp":5}`, `2.0 {"temp":5.2}`)
	check(t, play(t, onChange, []string{"5", "5", "5.2"}, 9), `0.0 {"temp":5}`, `2.0 {"temp":5.2}`)
}

func TestModuleChangesValue(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7", "8"}, 9,
		command(0.5, Command{Event: 1, Do: "run", Name: "shift-temp", Strength: 2, ForUS: 2e6})),
		`0.0 {"temp":5}`, `1.0 {"temp":4} changed#1 temp was {"temp":6}`, `2.0 {"temp":5} changed#1 temp was {"temp":7}`, `3.0 {"temp":8}`)
}

// With on-change, the start and the end of a module cause a message each, even if
// the recorded value is constant.
func TestModuleWithOnChange(t *testing.T) {
	check(t, play(t, onChange, []string{"5", "5", "5", "5", "5"}, 9,
		command(0.5, Command{Event: 3, Do: "run", Name: "shift-temp", Strength: 2, ForUS: 2e6})),
		`0.0 {"temp":5}`, `1.0 {"temp":3} changed#3 temp`, `3.0 {"temp":5} after#3`)
}

func TestModuleDropsAddsDelays(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7"}, 9, command(0.5, Command{Event: 1, Do: "run", Name: "drop", ForUS: 1e6})),
		`0.0 {"temp":5}`, `1.0 withheld row 1 module#1`, `2.0 {"temp":7}`)
	check(t, play(t, everyReading, []string{"5", "6"}, 9, command(0.5, Command{Event: 1, Do: "run", Name: "twice"})),
		`0.0 {"temp":5}`, `1.0 {"temp":6}`, `1.0 {"temp":6} added#1`)
	// A delayed message keeps its planned moment.
	check(t, play(t, everyReading, []string{"5", "6", "7", "8"}, 9,
		command(0.5, Command{Event: 1, Do: "run", Name: "delay", Strength: 1.5, ForUS: 1e6})),
		`0.0 {"temp":5}`, `2.0 {"temp":7}`, `1.0 {"temp":6} delayed#1`, `3.0 {"temp":8}`)
}

func TestModulePanic(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6"}, 9, command(0.5, Command{Event: 1, Do: "run", Name: "panic"})),
		`0.0 {"temp":5}`, "note", `1.0 {"temp":6}`)
}

func TestModuleTimeout(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7"}, 9, command(0.5, Command{Event: 1, Do: "run", Name: "hang"})),
		`0.0 {"temp":5}`, "note", `1.0 {"temp":6}`, `2.0 {"temp":7}`)
}

func TestModuleOutputLimit(t *testing.T) {
	got := play(t, everyReading, []string{"5", "6"}, 9, command(0.5, Command{Event: 1, Do: "run", Name: "many"}))
	if n := strings.Count(got, "\n"); n != 1+maxOutputs {
		t.Errorf("%d lines", n)
	}
}

func TestModuleConstructorPanic(t *testing.T) {
	defer func() {
		if e := recover(); e != nil {
			t.Errorf("a panic in the constructor of a module was not recovered: %v", e)
		}
	}()
	p, _ := NewPlayer(testDevice(everyReading), 1, 0, func() (*source.Reading, error) { return nil, nil }, &recorder{})
	p.Do(Command{Event: 1, Do: "run", Name: "panic-in-constructor"}, 0)
}

// Changes a module makes to m.Fields must not affect a later module.
func TestModuleGetsCopyOfFields(t *testing.T) {
	d := testDevice(everyReading)
	r := replay(t, d, []source.Reading{
		reading(0, 0, "a", "temp", "20.1"),
		reading(1, 1, "a", "temp", "21.3"),
		reading(2, 2, "a", "temp", "22.7"),
	}, 3, run(1, 0.5, "clear-fields", "attack", 1, 1), run(2, 1.7, "shift-temp", "attack", 0.123456, 0))
	if l := r.sent()[2]; *l.Payload != `{"temp":22.6}` {
		t.Errorf("got %s, want {\"temp\":22.6}, rounded to the decimals of the field", *l.Payload)
	}
}

// If the decimals are unknown, a changed value must not show floating-point noise.
func TestChangedValueWithoutDecimals(t *testing.T) {
	d := testDevice(everyReading)
	d.Messages[0].Fields[0].Decimals = nil
	r := replay(t, d, []source.Reading{reading(0, 0, "a", "temp", "26.3")}, 1, run(1, 0, "shift-temp", "attack", 1.2, 0))
	if p := *r.sent()[0].Payload; len(p) > len(`{"temp":26.31}`) {
		t.Errorf("26.3 - 1.2 was sent as %s", p)
	}
}

func TestPause(t *testing.T) {
	check(t, play(t, onChange, []string{"5", "6", "6", "6"}, 9, command(0.5, Command{Event: 4, Do: "pause", ForUS: 1e6})),
		`0.0 {"temp":5}`, `1.0 withheld row 1 paused#4`, `2.0 {"temp":6} after#4`)
}

func TestStopEndsPause(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6", "7", "8"}, 4,
		command(0.5, Command{Event: 4, Do: "pause"}), command(2.5, Command{Event: 5, Do: "stop"})),
		`0.0 {"temp":5}`, `1.0 withheld row 1 paused#4`, `2.0 withheld row 2 paused#4`, `3.0 {"temp":8}`)
}

// A pause also stops "set every=" and the release of held readings.
func TestNothingIsSentWhilePaused(t *testing.T) {
	r := replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20"),
		reading(1, 1, "a", "temp", "21"),
		reading(2, 2, "a", "temp", "22"),
		reading(3, 3, "a", "temp", "23"),
	}, 4, set(1, 0.1, "300ms", "normal", 0), command(0.5, Command{Event: 2, Do: "pause", As: "fault", ForUS: 2e6}))
	n := 0
	for _, l := range r.sent() {
		if l.DueUS > 0.5e6 && l.DueUS < 2.5e6 {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d messages were sent during the pause from 0.5 s to 2.5 s\n%s", n, r)
	}
	r = replay(t, testDevice(everyReading), []source.Reading{
		reading(0, 0, "a", "temp", "20"),
		reading(1, 1, "a", "temp", "21"),
		reading(2, 5, "a", "temp", "22"),
	}, 6, run(1, 0.1, "delay", "attack", 1, 0), command(1.5, Command{Event: 2, Do: "pause", As: "fault", ForUS: 2e6}))
	for _, l := range r.sent() {
		if *l.Payload == `{"temp":21}` {
			t.Errorf("a held message was sent at 2.0 s, during the pause from 1.5 s to 3.5 s\n%s", r)
		}
	}
}

func TestTimer(t *testing.T) {
	every := config.SendSpec{EveryUS: 2e6}
	d := &config.DeviceSpec{Name: "d1", Topic: "d/1", Send: every, TickPhaseUS: 1e6}
	// A reading planned for the same moment as the timer is sent with it.
	check(t, playDevice(t, d, []string{"5", "6", "7", "8"}, 9), `1.0 {"temp":6}`, `3.0 {"temp":8}`)
	check(t, playDevice(t, d, []string{"5", "6", "7", "8"}, 9, command(1.5, Command{Event: 1, Do: "run", Name: "shift-temp", Strength: 1})),
		`1.0 {"temp":6}`, `3.0 {"temp":7} changed#1 temp was {"temp":8}`)
	check(t, playDevice(t, d, []string{"5", "6", "7", "8"}, 9, command(1.5, Command{Event: 1, Do: "run", Name: "drop"})),
		`1.0 {"temp":6}`, `3.0 withheld row 3 module#1`)
}

// A merged message holds the newest reading of every group that has had one, and
// is only sent if one of them is new.
func TestMergedMessage(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 2e6, Merge: true})
	d.TickPhaseUS = 1e6
	r := replay(t, d, []source.Reading{
		reading(0, 0, "a", "temp", "20", "hum", "50"),
		reading(0, 2, "b", "set", "4"),
		reading(1, 4, "a", "temp", "21", "hum", "51"),
		reading(2, 8, "a", "temp", "22", "hum", "52"), // after the tick at 7 s
	}, 10)
	want := `1.0 d/1 {"temp":20,"hum":50} row=map[a:0] cause=tick effect= event=0 changed=[]
3.0 d/1 {"temp":20,"hum":50,"set":4} row=map[a:0 b:0] cause=tick effect= event=0 changed=[]
5.0 d/1 {"temp":21,"hum":51,"set":4} row=map[a:1 b:0] cause=tick effect= event=0 changed=[]
9.0 d/1 {"temp":22,"hum":52,"set":4} row=map[a:2 b:0] cause=tick effect= event=0 changed=[]`
	if got := r.String(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// The log must name the row a value comes from, also if a timer sends fields of
// different readings.
func TestRowOfSplitFields(t *testing.T) {
	d := testDevice(config.SendSpec{EveryUS: 5e6, Split: "field", As: "number"})
	d.TickPhaseUS = 4e6
	r := replay(t, d, []source.Reading{reading(0, 1, "a", "temp", "20", "hum", "50"), reading(1, 2, "a", "temp", "21")}, 5)
	for _, l := range r.sent() {
		if l.Topic == "d/1/hum" && *l.Row != 0 {
			t.Errorf("hum was read in row 0, the log says row %d\n%s", *l.Row, r)
		}
	}
}

func TestOffline(t *testing.T) {
	down := action{0.5, func(p *Player, _ int64) { p.SetOnline(false) }}
	up := action{2.5, func(p *Player, _ int64) { p.SetOnline(true) }}
	// Lost messages do not count as sent, so the next reading is a change.
	check(t, play(t, onChange, []string{"5", "6", "6", "6"}, 9, down, up),
		`0.0 {"temp":5}`, `1.0 withheld row 1 offline#0`, `2.0 withheld row 2 offline#0`, `3.0 {"temp":6}`)
	d := &config.DeviceSpec{Name: "d1", Topic: "d/1", Send: everyReading, MQTT: config.MQTTSpec{BufferUS: 1 << 60}}
	check(t, playDevice(t, d, []string{"5", "6", "7", "8"}, 9, down, up),
		`0.0 {"temp":5}`, `1.0 {"temp":6} buffer`, `2.0 {"temp":7} buffer`, `3.0 {"temp":8}`)
}

func TestHeldReadingAtTheEnd(t *testing.T) {
	check(t, play(t, everyReading, []string{"5", "6"}, 3, command(0.5, Command{Event: 1, Do: "run", Name: "delay", Strength: 9})),
		`0.0 {"temp":5}`, `1.0 withheld row 1 module#1`)
}

// Messages that are still held or buffered at the end of the run are logged.
func TestUnsentMessagesAtTheEnd(t *testing.T) {
	rs := []source.Reading{reading(0, 0, "a", "temp", "20"), reading(1, 1, "a", "temp", "21")}
	r := replay(t, testDevice(everyReading), rs, 2, run(1, 0.5, "delay", "attack", 5, 0))
	if !strings.Contains(r.String(), "row=1") {
		t.Errorf("row 1 was held at the end of the run and is not in the log\n%s", r)
	}
	d := testDevice(everyReading)
	d.MQTT.BufferUS = 1 << 60
	r = replay(t, d, rs, 2, action{0.5, func(p *Player, _ int64) { p.SetOnline(false) }})
	if !strings.Contains(r.String(), "row=1") {
		t.Errorf("row 1 was in the buffer at the end of the run and is not in the log\n%s", r)
	}
}

func TestBehaviour(t *testing.T) {
	d := &config.DeviceSpec{Name: "d1", Topic: "d/1", Send: everyReading, Behaviour: "third-row"}
	check(t, playDevice(t, d, []string{"5", "5", "9", "5", "5"}, 9), `0.0 {"temp":5}`, `2.0 {"temp":9}`, `3.0 {"temp":5}`)
}

func TestBehaviourWithSplit(t *testing.T) {
	d := testDevice(config.SendSpec{When: "every-reading", Split: "field", As: "number"})
	d.Behaviour = "third-row"
	r := replay(t, d, []source.Reading{reading(0, 0, "a", "temp", "20", "hum", "50")}, 1)
	if n := len(r.sent()); n != 2 || r.sent()[0].Topic != "d/1/temp" {
		t.Errorf("want a message for each of the two fields\n%s", r)
	}
}

// The labels are only right if a behaviour is deterministic.
func TestRandomBehaviour(t *testing.T) {
	d := testDevice(config.SendSpec{When: "every-reading"})
	d.Behaviour = "random"
	_, err := NewPlayer(d, 1, 0, func() (*source.Reading, error) { return nil, nil }, &recorder{})
	if err == nil || !strings.Contains(err.Error(), "deterministic") {
		t.Errorf("got error %v", err)
	}
	d.Behaviour = "third-call" // state is allowed; the test in NewPlayer uses instances of its own
	r := replay(t, d, rising(9), 9)
	if got := r.String(); r.count(func(l Line) bool { return l.Type == "message" }) != 3 || !strings.HasPrefix(got, "0.0 ") {
		t.Errorf("want rows 0, 3, 6\n%s", got)
	}
}

// The player looks at all held readings in every step; this must stay fast.
func TestManyHeldReadings(t *testing.T) {
	var rs []source.Reading
	const n = 6000 // ten minutes at ten readings a second
	for i := range n {
		rs = append(rs, reading(i, float64(i)/10, "a", "temp", "20"))
	}
	start := time.Now()
	replay(t, testDevice(everyReading), rs, n/10, run(1, 0, "delay", "attack", 600, 0))
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("600 s of data took %.0f s", took.Seconds())
	} else {
		t.Logf("600 s of data took %.1f s", took.Seconds())
	}
}
