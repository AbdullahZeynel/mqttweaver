// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

type moduleFunc func(m device.Message, s float64) []device.Message

func (f moduleFunc) Apply(m device.Message, s float64) []device.Message { return f(m, s) }

func registerFunc(name string, f moduleFunc) {
	device.RegisterModule(name, func() device.Module { return f })
}

type behaviourFunc func(r device.Reading) bool

func (f behaviourFunc) Send(r device.Reading) bool { return f(r) }

type drop struct{}

func (drop) Apply(device.Message, float64) []device.Message { return nil }

type twice struct{}

func (twice) Apply(m device.Message, _ float64) []device.Message {
	return []device.Message{m, m.Copy()}
}

type late struct{}

func (late) Apply(m device.Message, s float64) []device.Message {
	m.Delay = time.Duration(s * float64(time.Second))
	return []device.Message{m}
}

type broken struct{}

func (broken) Apply(device.Message, float64) []device.Message { panic("broken") }

type stuck struct{}

func (stuck) Apply(device.Message, float64) []device.Message { select {} }

type many struct{}

func (many) Apply(m device.Message, _ float64) (out []device.Message) {
	for range 5000 {
		out = append(out, m.Copy())
	}
	return out
}

type everyThird struct{}

func (everyThird) Send(r device.Reading) bool { return r.Outside("temp") || r.Row%3 == 0 }

func init() {
	for _, field := range []string{"temp", "hum", "set"} {
		registerFunc("shift-"+field, func(m device.Message, s float64) []device.Message {
			if _, ok := m.Values[field]; ok {
				m.Values[field] -= s
			}
			return []device.Message{m}
		})
	}
	registerFunc("noise", func(m device.Message, _ float64) []device.Message {
		if v, ok := m.Values["temp"]; ok {
			m.Values["temp"] = v + float64(rand.IntN(5))/10
		}
		return []device.Message{m}
	})
	device.RegisterModule("alternate", func() device.Module { // changes every second reading
		n := 0
		return moduleFunc(func(m device.Message, s float64) []device.Message {
			n++
			if n%2 == 0 {
				for k := range m.Values {
					m.Values[k] += s
				}
			}
			return []device.Message{m}
		})
	})
	device.RegisterModule("freeze", func() device.Module { // repeats the first values of a group
		first := map[string]map[string]float64{}
		return moduleFunc(func(m device.Message, _ float64) []device.Message {
			if first[m.Group] == nil {
				first[m.Group] = m.Copy().Values
			}
			for k := range m.Values {
				if v, ok := first[m.Group][k]; ok {
					m.Values[k] = v
				}
			}
			return []device.Message{m}
		})
	})

	device.RegisterModule("drop", func() device.Module { return drop{} })
	registerFunc("drop-b", func(m device.Message, _ float64) []device.Message {
		if m.Group == "b" {
			return nil
		}
		return []device.Message{m}
	})
	device.RegisterModule("twice", func() device.Module { return twice{} })
	device.RegisterModule("many", func() device.Module { return many{} })
	device.RegisterModule("delay", func() device.Module { return late{} })
	registerFunc("delay-twice", func(m device.Message, _ float64) []device.Message {
		b := m.Copy()
		m.Delay, b.Delay = time.Second, 3*time.Second
		return []device.Message{m, b}
	})
	registerFunc("repeat-later", func(m device.Message, _ float64) []device.Message {
		b := m.Copy()
		b.Delay = 2 * time.Second
		return []device.Message{m, b}
	})
	registerFunc("raise-and-repeat", func(m device.Message, s float64) []device.Message {
		m.Values["temp"] += s
		b, c := m.Copy(), m.Copy()
		c.Delay = 1500 * time.Millisecond
		return []device.Message{m, b, c}
	})

	device.RegisterModule("panic", func() device.Module { return broken{} })
	device.RegisterModule("panic-in-constructor", func() device.Module { panic("no file") })
	device.RegisterModule("hang", func() device.Module { return stuck{} })
	registerFunc("clear-fields", func(m device.Message, _ float64) []device.Message {
		clear(m.Fields)
		return []device.Message{m}
	})

	device.RegisterBehaviour("third-row", func() device.Behaviour { return everyThird{} })
	device.RegisterBehaviour("third-call", func() device.Behaviour {
		n := 0
		return behaviourFunc(func(device.Reading) bool { n++; return n%3 == 1 })
	})
	device.RegisterBehaviour("random", func() device.Behaviour {
		return behaviourFunc(func(device.Reading) bool { return rand.IntN(2) == 0 })
	})
}

var (
	everyReading = config.SendSpec{When: "every-reading"}
	onChange     = config.SendSpec{When: "on-change"}
)

func intp(n int) *int { return &n }

// testDevice has two message groups: a with temp and hum, and b with set.
func testDevice(send config.SendSpec) *config.DeviceSpec {
	if send.As == "" {
		send.As = "json"
	}
	if send.TopicForm == "" {
		send.TopicForm = "{topic}"
		if send.Split == "field" {
			send.TopicForm = "{topic}/{field}"
		}
	}
	return &config.DeviceSpec{Name: "d1", Topic: "d/1", Send: send, Messages: []config.GroupSpec{
		{Name: "a", Fields: []config.FieldSpec{
			{Name: "temp", Key: "temp", Decimals: intp(1)},
			{Name: "hum", Key: "hum", Decimals: intp(0)},
		}},
		{Name: "b", Fields: []config.FieldSpec{
			{Name: "set", Key: "set", Decimals: intp(0)},
		}},
	}}
}

// reading returns a reading made of pairs of field name and value.
func reading(row int, sec float64, group string, pairs ...string) source.Reading {
	r := source.Reading{Row: row, T: int64(math.Round(sec * 1e6)), Group: group}
	for i := 0; i < len(pairs); i += 2 {
		r.V = append(r.V, source.Value{Field: pairs[i], Text: pairs[i+1]})
	}
	return r
}

// temps returns one reading of temp per second.
func temps(values []string) (rs []source.Reading) {
	for i, v := range values {
		rs = append(rs, reading(i, float64(i), "a", "temp", v))
	}
	return rs
}

// rising returns n readings of temp, one per second, that rise from 20 to 26 and
// start over.
func rising(n int) (rs []source.Reading) {
	for i := range n {
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprint(20+i%7)))
	}
	return rs
}

// action is something that happens during a run, at a moment in seconds.
type action struct {
	sec float64
	do  func(p *Player, now int64)
}

// command returns the action of giving a command. A command without a class gets
// the default one.
func command(sec float64, c Command) action {
	if c.As == "" {
		c.As = map[string]string{"run": "attack", "pause": "fault", "cut": "fault"}[c.Do]
	}
	return action{sec, func(p *Player, now int64) {
		if err := p.Do(c, now); err != nil {
			panic(err)
		}
	}}
}

// run and set return the command of that name. dur is its duration in seconds; 0
// means no end.
func run(event int, sec float64, name, as string, strength, dur float64) action {
	return command(sec, Command{Event: event, Do: "run", Name: name, As: as, Strength: strength, ForUS: int64(dur * 1e6)})
}

func set(event int, sec float64, every, as string, dur float64) action {
	return command(sec, Command{Event: event, Do: "set", As: as, Args: map[string]string{"every": every}, ForUS: int64(dur * 1e6)})
}

// recorder is a Sink that keeps all lines.
type recorder struct {
	p     *Player
	lines []Line
}

func (r *recorder) Send(o Outgoing) {
	l := *o.Line
	l.AtUS = r.p.now().UnixMicro()
	r.lines = append(r.lines, l)
}

func (r *recorder) Log(l Line) { r.lines = append(r.lines, l) }

func (r *recorder) sent() (out []Line) {
	for _, l := range r.lines {
		if l.Type == "message" {
			out = append(out, l)
		}
	}
	return out
}

func (r *recorder) count(what func(Line) bool) (n int) {
	for _, l := range r.lines {
		if what(l) {
			n++
		}
	}
	return n
}

func rowText(l Line) string {
	switch {
	case l.Row != nil:
		return fmt.Sprint(*l.Row)
	case l.Rows != nil:
		return fmt.Sprint(l.Rows)
	}
	return "-"
}

func (r *recorder) String() string {
	var out []string
	for _, l := range r.lines {
		switch l.Type {
		case "message":
			out = append(out, fmt.Sprintf("%.1f %s %s row=%s cause=%s effect=%s event=%d changed=%v", float64(l.DueUS)/1e6,
				l.Topic, *l.Payload, rowText(l), l.Cause, l.Effect, l.Event, l.Changed))
		case "withheld":
			out = append(out, fmt.Sprintf("%.1f withheld row=%s %s event=%d", float64(l.DueUS)/1e6, rowText(l), l.Reason, l.Event))
		case "note":
			out = append(out, "note "+l.Text)
		}
	}
	return strings.Join(out, "\n")
}

// short leaves out what is usual: `2.0 {"temp":5} changed#1 temp was {"temp":7}`.
func (r *recorder) short() string {
	var out []string
	for _, l := range r.lines {
		switch l.Type {
		case "message":
			s := fmt.Sprintf("%.1f %s", float64(l.DueUS)/1e6, *l.Payload)
			if l.Cause == "repeat" || l.Cause == "buffer" {
				s += " " + l.Cause
			}
			if l.Effect != "" {
				s += fmt.Sprintf(" %s#%d", l.Effect, l.Event)
			}
			if len(l.Changed) > 0 {
				s += " " + strings.Join(l.Changed, "+")
			}
			if l.Original != "" {
				s += " was " + l.Original
			}
			out = append(out, s)
		case "withheld":
			out = append(out, fmt.Sprintf("%.1f withheld row %s %s#%d", float64(l.DueUS)/1e6, rowText(l), l.Reason, l.Event))
		case "note":
			out = append(out, "note")
		}
	}
	return strings.Join(out, "\n")
}

// checkLines checks what must hold in every run: a message has an effect if and
// only if it names an event, and it is not planned before one of its readings.
func (r *recorder) checkLines(t testing.TB, rs []source.Reading) {
	t.Helper()
	type id struct {
		group string
		row   int
	}
	moments := map[id]int64{}
	for _, x := range rs {
		moments[id{x.Group, x.Row}] = x.T
	}
	for _, l := range r.sent() {
		if (l.Effect == "") != (l.Event == 0) {
			t.Errorf("%.3f s: effect %q, but event %d", float64(l.DueUS)/1e6, l.Effect, l.Event)
		}
		rows := l.Rows
		if l.Row != nil {
			rows = map[string]int{l.Group: *l.Row}
		}
		for group, row := range rows {
			if at := moments[id{group, row}]; at > l.DueUS {
				t.Errorf("%.3f s: planned before its reading, %s row %d at %.3f s", float64(l.DueUS)/1e6, group, row, float64(at)/1e6)
			}
		}
	}
}

// replay runs a player until the given second. Its clock shows the planned time.
func replay(t testing.TB, d *config.DeviceSpec, rs []source.Reading, until float64, actions ...action) *recorder {
	t.Helper()
	i := 0
	rec := &recorder{}
	p, err := NewPlayer(d, 1, 0, func() (*source.Reading, error) {
		if i == len(rs) {
			return nil, nil
		}
		i++
		r := rs[i-1]
		return &r, nil
	}, rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.p = p
	clock := int64(0)
	p.now = func() time.Time { return time.UnixMicro(clock) }
	p.SetOnline(true)
	end := int64(until * 1e6)
	for {
		next := p.Next()
		if len(actions) > 0 && int64(actions[0].sec*1e6) <= min(next, end) {
			clock = int64(actions[0].sec * 1e6)
			actions[0].do(p, clock)
			actions = actions[1:]
			continue
		}
		if next >= end {
			p.End()
			rec.checkLines(t, rs)
			return rec
		}
		clock = next
		if err := p.Step(); err != nil {
			t.Fatal(err)
		}
	}
}

// playDevice gives the device a single message group and one reading of temp per
// second, and returns the short form of its log.
func playDevice(t *testing.T, d *config.DeviceSpec, temps []string, until float64, acts ...action) string {
	t.Helper()
	if d.Send.As == "" {
		d.Send.As = "json"
	}
	d.Send.TopicForm = "{topic}"
	d.Messages = []config.GroupSpec{{Name: "all", Fields: []config.FieldSpec{
		{Name: "temp", Key: "temp", Decimals: intp(1), Limits: [2]float64{2, 8}},
		{Name: "hum", Key: "hum"},
	}}}
	var rs []source.Reading
	for i, v := range temps {
		rs = append(rs, reading(i, float64(i), "all", "temp", v))
	}
	return replay(t, d, rs, until, acts...).short()
}

func play(t *testing.T, send config.SendSpec, temps []string, until float64, acts ...action) string {
	return playDevice(t, &config.DeviceSpec{Name: "d1", Topic: "d/1", Send: send}, temps, until, acts...)
}

func check(t *testing.T, got string, want ...string) {
	t.Helper()
	if w := strings.Join(want, "\n"); got != w {
		t.Errorf("got\n%s\nwant\n%s", got, w)
	}
}

// find returns the first message with this payload.
func find(t *testing.T, r *recorder, payload string) Line {
	t.Helper()
	for _, l := range r.sent() {
		if *l.Payload == payload {
			return l
		}
	}
	t.Fatalf("payload %s was not sent\n%s", payload, r)
	return Line{}
}

// classOf returns the class of the command a line names, or "".
func classOf(l Line, p *Player) string { return p.commands[l.Event].As }
