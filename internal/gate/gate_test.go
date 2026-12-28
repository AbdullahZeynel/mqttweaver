// SPDX-License-Identifier: AGPL-3.0-or-later

package gate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

func dev(send config.SendSpec) *config.DeviceSpec {
	if send.TopicForm == "" {
		send.TopicForm = "{topic}"
	}
	if send.As == "" {
		send.As = "json"
	}
	return &config.DeviceSpec{Name: "d1", Topic: "store/1", Send: send, Messages: []config.GroupSpec{
		{Name: "a", Fields: []config.FieldSpec{{Name: "temp", Key: "t"}, {Name: "hum", Key: "hum"}}},
		{Name: "b", Fields: []config.FieldSpec{{Name: "set", Key: "set"}}}}}
}

func reading(row int, group string, kv ...string) source.Reading {
	r := source.Reading{Row: row, T: int64(row) * 1e6, Group: group}
	for i := 0; i < len(kv); i += 2 {
		r.V = append(r.V, source.Value{Field: kv[i], Text: kv[i+1]})
	}
	return r
}

// run replays the readings, with a tick after some of them, and returns the
// messages as lines of topic and payload.
func run(d *config.DeviceSpec, tickAfter map[int]bool, rs ...source.Reading) string {
	g, w := New(d), NewWriter(d)
	var out []string
	send := func(ps []Packet) {
		for _, p := range ps {
			g.Sent(p)
			out = append(out, w.Topic(p)+" "+w.Payload(p, time.Unix(0, 0)))
		}
	}
	for i, r := range rs {
		send(g.Offer(r))
		if tickAfter[i] {
			send(g.Tick())
		}
	}
	return strings.Join(out, "\n")
}

func TestRules(t *testing.T) {
	rs := []source.Reading{
		reading(0, "a", "temp", "5", "hum", "60"), reading(0, "b", "set", "4"),
		reading(1, "a", "temp", "5", "hum", "60"),
		reading(2, "a", "temp", "5.2", "hum", "60"),
		reading(3, "a", "temp", "5.2"), // a missing value is not a change
		reading(1, "b", "set", "4"),
		reading(4, "a", "temp", "5.6", "hum", "61"),
	}
	for _, c := range []struct {
		name string
		send config.SendSpec
		tick map[int]bool
		want string
	}{
		{"every reading", config.SendSpec{When: "every-reading"}, nil,
			"store/1 {\"t\":5,\"hum\":60}\nstore/1 {\"set\":4}\nstore/1 {\"t\":5,\"hum\":60}\nstore/1 {\"t\":5.2,\"hum\":60}\nstore/1 {\"t\":5.2}\nstore/1 {\"set\":4}\nstore/1 {\"t\":5.6,\"hum\":61}"},
		{"on change", config.SendSpec{When: "on-change"}, nil,
			"store/1 {\"t\":5,\"hum\":60}\nstore/1 {\"set\":4}\nstore/1 {\"t\":5.2,\"hum\":60}\nstore/1 {\"t\":5.6,\"hum\":61}"},
		{"min change", config.SendSpec{When: "on-change", MinChange: 0.5}, nil,
			"store/1 {\"t\":5,\"hum\":60}\nstore/1 {\"set\":4}\nstore/1 {\"t\":5.6,\"hum\":61}"},
		{"one topic per field, on change", config.SendSpec{When: "on-change", Split: "field", As: "number", TopicForm: "{topic}/{field}"}, nil,
			"store/1/t 5\nstore/1/hum 60\nstore/1/set 4\nstore/1/t 5.2\nstore/1/t 5.6\nstore/1/hum 61"},
		{"timer", config.SendSpec{EveryUS: 5e6, TopicForm: "{topic}/{message}"}, map[int]bool{3: true, 4: true, 5: true},
			"store/1/a {\"t\":5.2,\"hum\":60}\nstore/1/b {\"set\":4}\nstore/1/a {\"t\":5.2}\nstore/1/b {\"set\":4}"},
		{"timer, merged", config.SendSpec{EveryUS: 5e6, Merge: true}, map[int]bool{0: true, 3: true, 4: true, 6: true},
			"store/1 {\"t\":5,\"hum\":60}\nstore/1 {\"t\":5.2,\"hum\":60,\"set\":4}\n" + // no reading of b yet, then of both
				"store/1 {\"t\":5.2,\"set\":4}\nstore/1 {\"t\":5.6,\"hum\":61,\"set\":4}"}, // only a is new, then both
		{"timer, one topic per field", config.SendSpec{EveryUS: 5e6, Split: "field", As: "number", TopicForm: "{field}"}, map[int]bool{3: true},
			"t 5.2\nhum 60\nset 4"},
		{"template", config.SendSpec{
			When:     "on-change",
			As:       "template",
			Template: `{"id":"{device}","at":{unix},"v":[{items}]}`,
			Item:     `{"k":"{NAME}","v":"{value}"}`,
		}, nil,
			`store/1 {"id":"d1","at":0,"v":[{"k":"T","v":"5"},{"k":"HUM","v":"60"}]}` + "\n" +
				`store/1 {"id":"d1","at":0,"v":[{"k":"SET","v":"4"}]}` + "\n" +
				`store/1 {"id":"d1","at":0,"v":[{"k":"T","v":"5.2"},{"k":"HUM","v":"60"}]}` + "\n" +
				`store/1 {"id":"d1","at":0,"v":[{"k":"T","v":"5.6"},{"k":"HUM","v":"61"}]}`},
	} {
		if got := run(dev(c.send), c.tick, rs...); got != c.want {
			t.Errorf("%s: got\n%s\nwant\n%s", c.name, got, c.want)
		}
	}
}

func TestPlainTemplate(t *testing.T) {
	d := dev(config.SendSpec{When: "every-reading", As: "template", Template: `{"ENERGY":{"Power":{t}}}`})
	if got := run(d, nil, reading(0, "a", "temp", "5.2")); got != `store/1 {"ENERGY":{"Power":5.2}}` {
		t.Error(got)
	}
	d = dev(config.SendSpec{When: "every-reading", As: "template", Template: `{now:2006-01-02}|{value}`})
	if got, want := run(d, nil, reading(0, "a", "temp", "5.2")), fmt.Sprintf("store/1 %s|5.2", time.Unix(0, 0).Format("2006-01-02")); got != want {
		t.Error(got)
	}
}

// The placeholder of a field that the reading lacks must not be sent as it is.
func TestTemplateWithMissingField(t *testing.T) {
	null := "null"
	for _, missing := range []*string{nil, &null} {
		d := dev(config.SendSpec{When: "every-reading", As: "template",
			Template: `{"ENERGY":{"Power":{t},"Humidity":{hum}}}`, Missing: missing})
		if got := run(d, nil, reading(0, "a", "temp", "5.2")); strings.Contains(got, "{hum}") {
			t.Errorf("missing=%v: %s", missing != nil, got)
		}
	}
	// {t} belongs to the other message group.
	d := dev(config.SendSpec{When: "every-reading", As: "template", Template: `{"t":{t},"set":{set}}`})
	if got := run(d, nil, reading(0, "b", "set", "4")); strings.Contains(got, "{t}") {
		t.Errorf("two groups: %s", got)
	}
}

// {fixed} must not round values that have more decimals than the device, in
// scientific notation either.
func TestFixedDoesNotRound(t *testing.T) {
	d := dev(config.SendSpec{When: "every-reading", As: "template", Template: `[{items}]`, Item: `{fixed}`})
	for _, decimals := range []int{1, 3} {
		d.Messages[0].Fields[0].Decimals = &decimals
		for _, raw := range []string{"1e-05", "4e-4", "2E-2"} {
			got := run(d, nil, reading(0, "a", "temp", raw))
			if decimals == 3 && raw == "2E-2" {
				continue // 0.020 is exact
			}
			if !strings.Contains(strings.ToLower(got), strings.ToLower(raw)) {
				t.Errorf("decimals %d: recorded %s, sent %s", decimals, raw, got)
			}
		}
	}
}

// Fields added by a module are sent after those of the template, in a fixed order.
func TestOrderOfAddedFields(t *testing.T) {
	d := dev(config.SendSpec{EveryUS: 1e6, Split: "field", As: "number", TopicForm: "{field}"})
	for range 20 {
		got := run(d, map[int]bool{0: true}, reading(0, "a", "z", "1", "x", "2", "temp", "5", "y", "3"))
		if want := "t 5\nx 2\ny 3\nz 1"; got != want {
			t.Fatalf("got\n%s\nwant\n%s", got, want)
		}
	}
}

func TestMergeWithSameAddedField(t *testing.T) {
	d := dev(config.SendSpec{EveryUS: 1e6, Merge: true})
	got := run(d, map[int]bool{1: true}, reading(0, "a", "temp", "5", "extra", "1"), reading(0, "b", "set", "4", "extra", "2"))
	if want := `store/1 {"t":5,"extra":2,"set":4}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
