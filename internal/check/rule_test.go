// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// expectedLines returns the messages that the rule calls for, each as "seconds
// topic payload".
func expectedLines(d *device, speed float64) []string {
	r := handmade(nil, d)
	r.Speed, d.expected, d.merged = speed, nil, nil
	r.expect(d)
	var out []string
	for _, m := range d.expected {
		out = append(out, fmt.Sprintf("%g %s %s", float64(m.due-r.Start)/1e6, m.topic, m.payload))
	}
	return out
}

// newDevice returns a device with one group and one reading per second. ""
// stands for a missing value.
func newDevice(fields []field, texts ...[]string) *device {
	d := &device{host: host{Name: "a-1", Client: "client"}, Topic: "a"}
	d.Send.As, d.Send.TopicForm = "json", "{topic}"
	d.addGroup("g", fields)
	for i, text := range texts {
		if len(present(text)) > 0 {
			d.readings[0].add(int64(i)*second, text)
		}
	}
	return d
}

// addGroup adds a group without readings.
func (d *device) addGroup(name string, fields []field) *readings {
	d.Messages = append(d.Messages, group{Name: name, Fields: fields})
	d.readings = append(d.readings, readings{fields: len(fields)})
	return &d.readings[len(d.readings)-1]
}

func TestEveryReading(t *testing.T) {
	d := newDevice(fieldsOf("temp", "state"), []string{"20", `"open"`}, []string{"", "-1.5"}, []string{"", ""}, []string{"20", ""})
	d.Messages[0].Fields[0].Key = "celsius"
	compareLines(t, expectedLines(d, 1), []string{
		`0 a {"celsius":20,"state":"\"open\""}`,
		`1 a {"state":-1.5}`,
		`3 a {"celsius":20}`,
	})
	compareLines(t, expectedLines(d, 60), []string{
		`0 a {"celsius":20,"state":"\"open\""}`,
		`0.016667 a {"state":-1.5}`,
		`0.05 a {"celsius":20}`,
	})
	absent := text("-")
	d.Send.Missing = &absent
	compareLines(t, expectedLines(d, 1), []string{
		`0 a {"celsius":20,"state":"\"open\""}`,
		`1 a {"celsius":"-","state":-1.5}`,
		`3 a {"celsius":20,"state":"-"}`,
	})
}

func TestOnChange(t *testing.T) {
	d := newDevice(fieldsOf("temp", "hum"),
		[]string{"20", "40"}, []string{"20", "40"}, []string{"20", "41"}, []string{"20", ""},
		[]string{"", "42"}, []string{"20", "42"}, []string{"21", "42"})
	d.Send.When = "on-change"
	compareLines(t, expectedLines(d, 1), []string{
		`0 a {"temp":20,"hum":40}`,
		`2 a {"temp":20,"hum":41}`, // all fields of the reading
		`4 a {"hum":42}`,           // the missing field at 3 is not a change
		`6 a {"temp":21,"hum":42}`,
	})
}

func TestMinChange(t *testing.T) {
	d := newDevice(fieldsOf("temp"),
		[]string{"10.3"}, []string{"10.35"}, []string{"10.4"}, []string{"10.45"}, []string{"10.3"}, []string{"10.21"})
	d.Send.When, d.Send.MinChange = "on-change", 0.1
	// The change counts from the value sent last. 10.4 - 10.3 is slightly less
	// than 0.1 in binary, but reaches the limit.
	compareLines(t, expectedLines(d, 1), []string{`0 a {"temp":10.3}`, `2 a {"temp":10.4}`, `4 a {"temp":10.3}`})
}

func TestTicks(t *testing.T) {
	readings := make([][]string, 14)
	for i := range readings {
		readings[i] = []string{fmt.Sprint(20 + i)}
	}
	readings[6], readings[7], readings[8], readings[9], readings[10] = []string{""}, []string{""}, []string{""}, []string{""}, []string{""}
	d := newDevice(fieldsOf("temp"), readings...)
	d.Send.Every = 5 * second
	compareLines(t, expectedLines(d, 1), []string{
		`0 a {"temp":20}`,
		`5 a {"temp":25}`,  // the reading due at the tick is included
		`15 a {"temp":33}`, // nothing new at 10
	})
	d.Phase = 4999999
	compareLines(t, expectedLines(d, 1), []string{`4.999999 a {"temp":24}`, `9.999999 a {"temp":25}`, `14.999999 a {"temp":33}`})
	d.Phase = 0
	// The speed does not apply to the timer of the gateway.
	compareLines(t, expectedLines(d, 2), []string{`0 a {"temp":20}`, `5 a {"temp":25}`, `10 a {"temp":33}`})
}

func TestMergedGroups(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"21"}, []string{""}, []string{""}, []string{""}, []string{""}, []string{"22"})
	config := d.addGroup("config", fieldsOf("target"))
	config.add(3*second, []string{"5"})
	config.add(17*second, []string{"6"})
	d.Send.Every, d.Send.Merge = 5*second, true
	compareLines(t, expectedLines(d, 1), []string{
		`0 a {"temp":20}`, // the other group has had no reading yet
		`5 a {"temp":21,"target":5}`,
		`10 a {"temp":22,"target":5}`, // the latest readings of all groups, new or not
		`20 a {"temp":22,"target":6}`, // nothing at 15, where no group has a new one
	})
	l := (&run{}).row(line{Rows: map[string]int32{"g": 2, "config": 0}})
	if m := &d.expected[2]; !d.sameReadings(m, l) || rowText(d.rowsOf(m)) != "config row 0 g row 2" {
		t.Errorf("the merged message has the readings %v, the log line %v", d.rowsOf(m), l.rows())
	}
	d.Send.Merge = false
	d.Send.TopicForm = "{device}/{message}"
	compareLines(t, expectedLines(d, 1), []string{
		`0 a-1/g {"temp":20}`,
		`5 a-1/g {"temp":21}`,
		`5 a-1/config {"target":5}`,
		`10 a-1/g {"temp":22}`,
		`20 a-1/config {"target":6}`,
	})
}

func TestSplitByField(t *testing.T) {
	d := newDevice(fieldsOf("temp", "hum"), []string{"20", "40"}, []string{"20", "41"}, []string{"21", ""}, []string{"21", "41"})
	d.Send.When, d.Send.Split, d.Send.As, d.Send.TopicForm = "on-change", "field", "number", "{topic}/{field}"
	absent := text("-")
	d.Send.Missing = &absent // has no effect on messages with a single field
	compareLines(t, expectedLines(d, 1), []string{`0 a/temp 20`, `0 a/hum 40`, `1 a/hum 41`, `2 a/temp 21`})
	d.Send.When, d.Send.Every = "", 2*second
	compareLines(t, expectedLines(d, 1), []string{`0 a/temp 20`, `0 a/hum 40`, `2 a/temp 21`, `2 a/hum 41`, `4 a/temp 21`, `4 a/hum 41`})
}

func TestTemplates(t *testing.T) {
	fields := fieldsOf("bis", "sqi")
	fields[0].Decimals, fields[1].Decimals, fields[1].Unit = digits(1), digits(0), "%"
	d := newDevice(fields, []string{"41.5", "92"}, []string{"92", ""}, []string{"41.25", "7"})
	absent := text("-")
	d.Send.As, d.Send.Missing = "template", &absent
	d.Send.Template = `[{items}]`
	d.Send.Item = `{"at":"{now:02-01-2006 15:04:05.000}","id":"{NAME}","v":"{fixed}{unit}","dev":"{device}"}`
	compareLines(t, expectedLines(d, 1), []string{
		`0 a [{"at":"{now:02-01-2006 15:04:05.000}","id":"BIS","v":"41.5","dev":"a-1"},{"at":"{now:02-01-2006 15:04:05.000}","id":"SQI","v":"92%","dev":"a-1"}]`,
		`1 a [{"at":"{now:02-01-2006 15:04:05.000}","id":"BIS","v":"92.0","dev":"a-1"},{"at":"{now:02-01-2006 15:04:05.000}","id":"SQI","v":"-%","dev":"a-1"}]`,
		`2 a [{"at":"{now:02-01-2006 15:04:05.000}","id":"BIS","v":"41.25","dev":"a-1"},{"at":"{now:02-01-2006 15:04:05.000}","id":"SQI","v":"7%","dev":"a-1"}]`,
	})
	sent := `[{"at":"27-12-2026 05:53:20.001","id":"BIS","v":"41.5","dev":"a-1"},{"at":"27-12-2026 05:53:20.002","id":"SQI","v":"92%","dev":"a-1"}]`
	first := d.expected[0]
	for payload, want := range map[string]bool{
		sent:                                  true,
		sent[:len(sent)-1]:                    false,
		sent + " ":                            false,
		strings.Replace(sent, "41.5", "9", 1): false,
		strings.Replace(sent, "05:53:20.001", "just now", 1):                    false, // not a time
		strings.Replace(sent, `05:53:20.001"`, `05:53:20.001","secret":"1"`, 1): false, // more than a time
	} {
		if got := first.fits(payload); got != want {
			t.Errorf("fits is %v for %s", got, payload)
		}
	}

	// A payload with the time of sending is looked up under the payload of its
	// expected message.
	for wait, want := range map[int64]bool{millisecond: true, -100 * millisecond: true, -second: false, 11 * second: false} {
		p := &outgoing{packet: &packet{content: &content{topic: "a", payload: sent}, at: first.due + wait}}
		if got := d.lookupContent(p) == first.content; got != want {
			t.Errorf("message found %d µs after its planned moment: %v", wait, got)
		}
	}

	d.Send.Missing = nil
	d.Send.Template = `{client} {bis} {json} {unix_ms}`
	compareLines(t, expectedLines(d, 1)[1:2], []string{`1 a client 92 {"bis":92} {unix_ms}`})
	if m := d.expected[1]; !m.fits(`client 92 {"bis":92} 1798340001000`) || m.fits(`client 92 {"bis":92} `) {
		t.Error("a time at the end of the payload is not matched correctly")
	}
	// A known field without a value, one of another group, and an unknown name.
	d.addGroup("config", fieldsOf("target"))
	d.Send.Template = `{bis}/{sqi}/{target}/{secret}`
	compareLines(t, expectedLines(d, 1), []string{`0 a 41.5/92/null/{secret}`, `1 a 92/null/null/{secret}`, `2 a 41.25/7/null/{secret}`})
	d.Send.Missing = &absent
	compareLines(t, expectedLines(d, 1)[1:2], []string{`1 a 92/-/-/{secret}`})
	d.Send.Missing = nil
	d.Send.Template = `{name}={value} {fixed}`
	compareLines(t, expectedLines(d, 1)[1:2], []string{`1 a bis=92 92.0`}) // only one field has a value
}

func TestEventProblem(t *testing.T) {
	d := newDevice(fieldsOf("temp", "hum"), []string{"20", "40"}, []string{"20", "40"}, []string{"21", "40"}, []string{"21", "40"})
	d.Send.When = "on-change" // sends 20 at 0 and 21 at 2
	expectedLines(d, 1)
	module := &command{Device: "a-1", At: clockAt(0.5), end: clockAt(2.5), Event: 1, As: "attack", verb: "run", kind: "module"}
	r := handmade([]*command{module}, d)
	text := func(s string) *string { return &s }
	unaltered := map[int]string{ // by row
		0: `{"temp":20,"hum":40}`, 1: `{"temp":20,"hum":40}`,
		2: `{"temp":21,"hum":40}`, 3: `{"temp":21,"hum":40}`,
	}
	temp, hum := []string{"temp"}, []string{"hum"}
	for _, c := range []struct {
		name string
		l    line
		want string // part of the problem, "" for none
	}{
		{"changed", line{Row: 2, Payload: `{"temp":16,"hum":40}`, Original: text(unaltered[2]), Effect: "changed", Changed: temp}, ""},
		{"one field missing", line{Row: 2, Payload: `{"temp":21}`, Original: text(unaltered[2]), Effect: "changed", Changed: hum}, ""},
		{"changed, without an original", line{Row: 1, Payload: `{"temp":15,"hum":40}`, Effect: "changed", Changed: temp}, ""},
		{"added", line{Row: 1, Payload: unaltered[1], Effect: "added"}, ""},
		{"after", line{Row: 3, Payload: unaltered[3], Effect: "after"}, ""},
		{"after, with a changed value", line{Row: 3, Payload: `{"temp":16,"hum":40}`, Effect: "after", Changed: temp}, ""},
		{"delayed", line{Row: 2, At: clockAt(7), Payload: unaltered[2], Effect: "delayed"}, ""},
		{"delayed, without an original", line{Row: 1, At: clockAt(6), Payload: unaltered[1], Effect: "delayed"}, ""},
		{"delayed, but on time", line{Row: 2, Payload: unaltered[2], Effect: "delayed"}, "would have gone out like this"},
		{"delayed, but on time and changed", line{Row: 2, Payload: `{"temp":16,"hum":40}`, Original: text(unaltered[2]), Effect: "delayed", Changed: temp}, "effect"},
		{"delayed, with a shifted planned moment", line{Row: 0, Due: clockAt(1.7), Payload: unaltered[0], Effect: "delayed"}, "effect"},
		{"repeated", line{Row: 1, Due: clockAt(1.7), Payload: unaltered[1], Effect: "repeated", Cause: "repeat"}, ""},
		{"repeated with a changed value", line{Row: 1, Due: clockAt(1.7), Payload: `{"temp":15,"hum":40}`, Effect: "repeated", Cause: "repeat", Changed: temp}, ""},
		// A module dropped reading 2, so reading 1 is sent at 2. It has the
		// values of its own reading, but not those of the original.
		{"previous reading sent instead", line{Row: 1, Due: clockAt(2), Payload: unaltered[1], Original: text(unaltered[2]), Effect: "changed", Changed: temp}, ""},
		{"same as without the command", line{Row: 2, Payload: unaltered[2], Effect: "added"}, "would have gone out like this"},
		{"same as without the command, 1 µs apart", line{Row: 2, Due: clockAt(2) + 1, Payload: unaltered[2], Effect: "added"}, "would have gone out like this"},
		{"missing original", line{Row: 2, Payload: `{"temp":16,"hum":40}`, Effect: "changed", Changed: temp}, "original"},
		{"unexpected original", line{Row: 1, Payload: `{"temp":15,"hum":40}`, Original: text(unaltered[1]), Effect: "changed", Changed: temp}, "original"},
		{"repeated, change not listed", line{Row: 1, Due: clockAt(1.7), Payload: `{"temp":15,"hum":40}`, Effect: "repeated", Cause: "repeat"}, "changed"},
		{"delayed, change not listed", line{Row: 1, At: clockAt(6), Payload: `{"temp":15,"hum":40}`, Effect: "delayed"}, "changed"},
		{"unchanged field listed", line{Row: 1, Payload: unaltered[1], Effect: "changed", Changed: temp}, "changed"},
		{"wrong field listed", line{Row: 1, Payload: `{"temp":15,"hum":40}`, Effect: "changed", Changed: hum}, "changed"},
		{"additional field listed", line{Row: 1, Payload: `{"temp":15,"hum":40}`, Effect: "changed", Changed: []string{"temp", "hum"}}, "changed"},
		{"changed without a change", line{Row: 1, Payload: unaltered[1], Effect: "changed"}, "effect"},
		{"added with a changed value", line{Row: 1, Payload: `{"temp":15,"hum":40}`, Effect: "added", Changed: temp}, "effect"},
		{"after during the command", line{Row: 1, Payload: unaltered[1], Effect: "after"}, "effect"},
		{"added after the command", line{Row: 3, Payload: unaltered[3], Effect: "added"}, "effect"},
		{"repeated without a repeat", line{Row: 1, Payload: unaltered[1], Effect: "repeated", Cause: "reading"}, "effect"},
		{"unknown effect", line{Row: 1, Payload: unaltered[1], Effect: "broken"}, "effect"},
	} {
		l := c.l
		l.Group, l.Topic, l.Event, l.cmd = "g", "a", 1, module
		if l.Due == 0 {
			l.Due = clockAt(float64(l.Row))
		}
		if l.At == 0 {
			l.At = l.Due + 300
		}
		if got := r.eventProblem(d, r.row(l), nil); got != c.want && (c.want == "" || !strings.Contains(got, c.want)) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := r.eventProblem(d, r.row(line{Event: 9}), nil); !strings.Contains(got, "is not a command") {
		t.Errorf("an event without a command: %q", got)
	}

	// If a message is in the log more often than expected, only the additional
	// lines may have the event of the module. Lines that the module delayed may
	// always have it and do not count for the others.
	for _, c := range []struct{ expected, rows, marked, late, problems int }{
		{1, 2, 1, 0, 0}, {1, 2, 2, 0, 1}, {1, 3, 2, 0, 0}, {1, 3, 3, 0, 1}, {1, 1, 1, 0, 1}, {2, 2, 1, 0, 1}, {2, 3, 1, 0, 0},
		{1, 2, 1, 1, 0}, {1, 2, 2, 1, 1}, {1, 2, 2, 2, 0}, {1, 3, 2, 1, 0}, {1, 3, 3, 1, 1}, {1, 3, 3, 2, 1},
	} {
		var lines []line
		for i := range c.rows {
			l := line{Type: "message", Group: "g", Row: 2, At: clockAt(2) + 300, Due: clockAt(2), Topic: "a", Payload: unaltered[2]}
			if i >= c.rows-c.marked {
				l.Event, l.Effect, l.cmd = 1, "added", module
			}
			if i >= c.rows-c.late {
				l.Effect, l.At = "delayed", clockAt(float64(7+i))
			}
			lines = append(lines, l)
		}
		r.writeLog(d, lines...)
		expectedLines(d, 1)
		if c.expected == 2 {
			d.expected = append(d.expected, d.expected[len(d.expected)-1]) // the one at 2
		}
		sent, problems := d.sentCounts(), 0
		for _, l := range d.log.all() {
			if l.Event != 0 && r.eventProblem(d, l, sent) != "" {
				problems++
			}
		}
		if problems != c.problems {
			t.Errorf("sent %d times instead of %d, %d with an event and %d late: %d problems, want %d",
				c.rows, c.expected, c.marked, c.late, problems, c.problems)
		}
	}
	r.writeLog(d)
	expectedLines(d, 1)

	// While a second command has an effect, the log does not tell whether the
	// message would have been sent without the first one.
	added := r.row(line{
		Type: "message", Group: "g", Row: 2, At: clockAt(2) + 300, Due: clockAt(2),
		Topic: "a", Payload: unaltered[2], Event: 1, Effect: "added", cmd: module,
	})
	for _, c := range []struct {
		name     string
		other    *command
		rejoin   float64
		accepted bool
	}{
		{"running set", &command{Device: "a-1", verb: "set", At: clockAt(-100), end: clockAt(50)}, 0, true},
		{"earlier set, no rejoin", &command{Device: "a-1", verb: "set", At: clockAt(-100), end: clockAt(-70)}, 0, true},
		{"earlier set, rejoin before", &command{Device: "a-1", verb: "set", At: clockAt(-100), end: clockAt(-70)}, -5, false},
		{"earlier set, rejoin after", &command{Device: "a-1", verb: "set", At: clockAt(-100), end: clockAt(-70)}, 90, true},
		{"later set", &command{Device: "a-1", verb: "set", At: clockAt(3), end: clockAt(50)}, 0, false},
		{"set of another device", &command{Device: "b", verb: "set", At: clockAt(1), end: clockAt(50)}, 0, false},
		{"program", &command{Device: "a-1", verb: "run", kind: "program", At: clockAt(1), end: clockAt(50)}, 0, false},
		{"stop", &command{Device: "a-1", verb: "stop", At: clockAt(1), end: clockAt(1)}, 0, false},
	} {
		r.give(c.other, module)
		d.rejoins = nil
		if c.rejoin != 0 {
			d.rejoins = []*logRow{r.row(line{Type: "rejoin", At: clockAt(c.rejoin)})}
		}
		if got := r.eventProblem(d, added, nil); (got == "") != c.accepted {
			t.Errorf("%s: %q, accepted should be %v", c.name, got, c.accepted)
		}
	}
	d.rejoins = nil
	r.give(module)

	// An additional field is a change, relative to the original and to the
	// recording. The template need not know it.
	bare := newDevice(fieldsOf("temp", "hum"), []string{"20", ""}, []string{"20", ""})
	b := handmade([]*command{module}, bare)
	for _, c := range []struct {
		when, payload, original string
		changed                 []string
		want                    string
	}{
		{"", `{"temp":20,"hum":47}`, `{"temp":20}`, hum, ""},
		{"", `{"temp":20,"flow":3}`, `{"temp":20}`, []string{"flow"}, ""},
		{"on-change", `{"temp":20,"hum":47}`, "", hum, ""},
		{"on-change", `{"temp":20,"flow":3}`, "", []string{"flow"}, ""},
		{"on-change", `{"temp":20,"flow":3}`, "", hum, "changed"},
		{"on-change", `{"temp":20,"hum":47}`, "", nil, "changed"},
	} {
		bare.Send.When = c.when
		expectedLines(bare, 1) // at 1 only without "on-change"
		l := line{Group: "g", Row: 1, Due: clockAt(1), At: clockAt(1), Topic: "a", Payload: c.payload,
			Event: 1, Effect: "changed", Changed: c.changed, cmd: module}
		if c.original != "" {
			l.Original = &c.original
		}
		if got := b.eventProblem(bare, b.row(l), nil); (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s with a field added by the module, changed %v: %q", c.payload, c.changed, got)
		}
	}
	bare.Send.Split, bare.Send.TopicForm = "field", "{topic}/{field}"
	for as, payload := range map[string]string{"json": `{"hum":47}`, "number": "47"} {
		bare.Send.As = as
		expectedLines(bare, 1)
		l := line{Group: "g", Row: 1, Due: clockAt(1), At: clockAt(1), Topic: "a/hum", Payload: payload,
			Event: 1, Effect: "changed", Changed: hum, cmd: module}
		if got := b.eventProblem(bare, b.row(l), nil); got != "" {
			t.Errorf("a field added by the module, as a %s of its own: %q", as, got)
		}
		l.Changed = []string{"temp"}
		if got := b.eventProblem(bare, b.row(l), nil); !strings.Contains(got, "changed") {
			t.Errorf("another field than the one added is listed, %s: %q", as, got)
		}
		l.Changed, l.Row = hum, 99
		if got := b.eventProblem(bare, b.row(l), nil); !strings.Contains(got, "changed") {
			t.Errorf("a field added to a reading that does not exist, %s: %q", as, got)
		}
	}

	// With "split: field", every field is a message of its own.
	d.Send.Split, d.Send.As, d.Send.TopicForm = "field", "number", "{topic}/{field}"
	if m := d.sourceMessages(r.row(line{Group: "g", Row: 2})); len(m) != 2 ||
		m[0].topic != "a/temp" || m[0].payload != "21" || m[1].payload != "40" {
		t.Errorf("a split reading is %d messages", len(m))
	}
	// At 2 only the temperature changes, so a message about the humidity has no
	// original.
	expectedLines(d, 1)
	otherTopic := r.row(line{
		Group: "g", Row: 2, Due: clockAt(2), At: clockAt(2), Topic: "a/hum", Payload: "9",
		Event: 1, Effect: "changed", Changed: hum, cmd: module,
	})
	if got := r.eventProblem(d, otherTopic, nil); got != "" {
		t.Errorf("a message is compared with one on another topic: %q", got)
	}

	// With "merge: true", all groups are in one message.
	d.Send.Split, d.Send.As = "", "json"
	d.addGroup("config", fieldsOf("target")).add(0, []string{"5"})
	if m := d.sourceMessages(r.row(line{Rows: map[string]int32{"g": 2, "config": 0}})); len(m) != 1 ||
		m[0].payload != `{"temp":21,"hum":40,"target":5}` {
		t.Errorf("a merged row is %d messages", len(m))
	}
	if m := d.sourceMessages(r.row(line{Group: "g", Row: 99})); m != nil {
		t.Error("a reading that does not exist has a message")
	}

	// One reading in a merged message can be from the time of the command and
	// altered by it, another one from after its end.
	d.Send.Merge, d.Send.Every, d.Send.TopicForm = true, 5*second, "{topic}"
	d.readings = []readings{{fields: 2}, {fields: 1}}
	d.readings[0].add(second, []string{"20", "40"})
	d.readings[1].add(3*second, []string{"5"})
	expectedLines(d, 1)
	merged := line{
		Rows: map[string]int32{"g": 0, "config": 0}, Due: clockAt(5), At: clockAt(5), Topic: "a",
		Payload: `{"temp":15,"hum":40,"target":5}`, Original: text(`{"temp":20,"hum":40,"target":5}`),
		Event: 1, Effect: "changed", Changed: temp, Cause: "tick", cmd: module,
	}
	if got := r.eventProblem(d, r.row(merged), nil); got != "" {
		t.Errorf("one of two readings altered: %q", got)
	}
	// If a module drops the reading of a group, the message lacks its fields.
	dropped := merged
	dropped.Rows, dropped.Payload, dropped.Changed = map[string]int32{"g": 0}, `{"temp":20,"hum":40}`, []string{"target"}
	if got := r.eventProblem(d, r.row(dropped), nil); got != "" {
		t.Errorf("one of two groups dropped: %q", got)
	}
	d.readings[0].at[0] = 2800 * millisecond // both readings are from after the command
	expectedLines(d, 1)
	if got := r.eventProblem(d, r.row(merged), nil); !strings.Contains(got, "effect") {
		t.Errorf("altered after the end of the command: %q", got)
	}
	if got := r.eventProblem(d, r.row(dropped), nil); !strings.Contains(got, "effect") {
		t.Errorf("group lost after the end of the command: %q", got)
	}
	d.readings[1].at[0] = 2 * second // lost during the command, and the group has no newer reading
	expectedLines(d, 1)
	if got := r.eventProblem(d, r.row(dropped), nil); got != "" {
		t.Errorf("group lost during the command: %q", got)
	}
}

// A reading that a command changed is attributed to the command for as long as the
// device sends it, even after a rejoin (§4).
func TestChangedReadingSentLongAfterCommand(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"})
	module := &command{Device: "a-1", At: clockAt(-1), end: clockAt(1), Event: 1, As: "attack", verb: "run", kind: "module"}
	set := &command{Device: "a-1", At: clockAt(100), end: clockAt(400), Event: 2, As: "normal", verb: "set"}
	r := handmade([]*command{module, set}, d)
	d.rejoins = []*logRow{r.row(line{Type: "rejoin", At: clockAt(70)})}
	expectedLines(d, 1)
	r.give(module, set)
	repeat := r.row(line{
		Group: "g", Due: clockAt(300), At: clockAt(300), Topic: "a", Payload: `{"temp":15}`,
		Event: 1, Effect: "repeated", Changed: []string{"temp"}, Cause: "repeat", cmd: module,
	})
	if got := r.eventProblem(d, repeat, nil); got != "" {
		t.Errorf("repeated by a set: %q", got)
	}

	d.addGroup("config", fieldsOf("target")).add(299*second, []string{"5"})
	d.Send.Every, d.Send.Merge = 5*second, true
	expectedLines(d, 1)
	r.give(module)
	original := `{"temp":20,"target":5}`
	merged := line{
		Rows: map[string]int32{"g": 0, "config": 0}, Due: clockAt(300), At: clockAt(300), Topic: "a",
		Payload: `{"temp":15,"target":5}`, Original: &original,
		Event: 1, Effect: "changed", Changed: []string{"temp"}, Cause: "tick", cmd: module,
	}
	if got := r.eventProblem(d, r.row(merged), nil); got != "" {
		t.Errorf("merged with a new reading of another group: %q", got)
	}

	// The twin that got only the normal command can hold another reading than the
	// real gateway, until the group has a new one.
	other := &command{Device: "a-1", At: clockAt(-1), end: clockAt(1), Event: 2, As: "normal", verb: "run", kind: "module"}
	r.give(module, other)
	same := merged
	same.Payload, same.Original, same.Changed, same.Effect = original, nil, nil, "added"
	if got := r.eventProblem(d, r.row(same), nil); got != "" {
		t.Errorf("same message as without commands, after two commands: %q", got)
	}
	d.readings[0].add(298*second, []string{"20"})
	expectedLines(d, 1)
	r.give(module, other)
	same.Rows = map[string]int32{"g": 1, "config": 0}
	if got := r.eventProblem(d, r.row(same), nil); !strings.Contains(got, "would have gone out like this") {
		t.Errorf("all readings are from after the rejoin: %q", got)
	}
}

// The placeholder of a field without a value is not a value that a message can
// lack.
func TestPlaceholderIsNotLost(t *testing.T) {
	d := newDevice(fieldsOf("temp", "hum"))
	absent := text("-1")
	d.Send.Missing = &absent
	names, exact := d.differing((&run{}).row(line{Group: "g", Payload: "{}"}), `{"temp":20,"hum":-1}`)
	if !exact || !slices.Equal(names, []string{"temp"}) {
		t.Errorf("the message lacks a value and a placeholder: %v differ", names)
	}
}

// If two commands are active, a module can turn a reading into the message that
// is sent without any command. The original is then not in the log.
func TestOriginalSameAsMessage(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"20"}, []string{"21"})
	d.Send.Every = 2 * second
	expectedLines(d, 1) // 21 at 2
	module := &command{Device: "a-1", At: clockAt(0.5), end: clockAt(9), Event: 1, As: "attack", verb: "run", kind: "module"}
	set := &command{Device: "a-1", At: clockAt(0.5), end: clockAt(9), Event: 2, As: "normal", verb: "set"}
	r := handmade([]*command{module, set}, d)
	l := line{Group: "g", Row: 1, Due: clockAt(2), At: clockAt(2), Topic: "a", Payload: `{"temp":21}`, Event: 1, Effect: "added", cmd: module}
	if got := r.eventProblem(d, r.row(l), nil); got != "" {
		t.Errorf("nothing changed: %q", got)
	}
	l.Effect, l.Changed = "changed", []string{"temp"}
	if got := r.eventProblem(d, r.row(l), nil); !strings.Contains(got, "changed") {
		t.Errorf("a field is listed that does not differ from the original: %q", got)
	}
}

// A timer message can carry an older reading with the same payload if a command
// removed the newest one or delayed the older one.
func TestOtherReading(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"20"}, []string{"21"}, []string{"20"})
	d.Send.Every = 5 * second
	expectedLines(d, 1)
	r := handmade(nil, d)
	for _, c := range []struct {
		name       string
		verb, kind string
		from, to   float64
		row        int32
		want       bool
	}{
		{"module at the newest reading", "run", "module", 2.5, 4, 1, true},
		{"pause at the newest reading", "pause", "", 2.5, 4, 1, true},
		{"module at the older reading", "run", "module", 0.5, 1.5, 1, true},
		{"pause at the older reading", "pause", "", 0.5, 1.5, 1, false},
		{"module between them", "run", "module", 1.5, 2.5, 1, false},
		{"module after both", "run", "module", 3.5, 6, 1, false},
		{"set", "set", "", 0.5, 4, 1, false},
		{"cut", "cut", "", 0.5, 4, 1, false},
		{"program", "run", "program", 0.5, 4, 1, false},
		{"other value", "run", "module", 2.5, 4, 2, false},
		{"other value, possibly changed", "run", "module", 1.5, 4, 2, true},
	} {
		r.give(&command{Device: "a-1", verb: c.verb, kind: c.kind, At: clockAt(c.from), end: clockAt(c.to)})
		l := r.row(line{Group: "g", Row: c.row, Due: clockAt(5), Topic: "a", Payload: `{"temp":20}`})
		if got := r.otherReading(d, l, &d.expected[1]); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	// In a merged message, the reading of each group counts by itself.
	config := d.addGroup("config", fieldsOf("target"))
	config.add(0, []string{"5"})
	config.add(4*second, []string{"5"})
	d.Send.Merge = true
	expectedLines(d, 1)
	r.give(&command{Device: "a-1", verb: "run", kind: "module", At: clockAt(3.5), end: clockAt(4.5)})
	l := line{Rows: map[string]int32{"g": 3, "config": 0}, Due: clockAt(5), Topic: "a", Payload: `{"temp":20,"target":5}`}
	if !r.otherReading(d, r.row(l), &d.expected[1]) {
		t.Error("merged, module at the newest reading of the second group")
	}
	l.Rows = map[string]int32{"g": 1, "config": 1}
	if r.otherReading(d, r.row(l), &d.expected[1]) {
		t.Error("merged, no command at the newest reading of the first group")
	}
	d.Send.Every, d.Send.Merge, l.Rows, l.Group = 0, false, nil, "g"
	if r.otherReading(d, r.row(l), &d.expected[1]) {
		t.Error("a gateway without a timer")
	}

	// With "split: field", the expected reading is the latest one with this field.
	// A module can add the field to a newer reading.
	d = newDevice(fieldsOf("temp", "hum"), []string{"20", "40"}, []string{"20", ""})
	d.Send.Every, d.Send.Split, d.Send.As, d.Send.TopicForm = 5*second, "field", "number", "{topic}/{field}"
	d.Phase = 2 * second
	expectedLines(d, 1) // both at 2: the temperature of reading 1, the humidity of reading 0
	r = handmade(nil, d)
	l = line{Group: "g", Row: 1, Due: clockAt(2), Topic: "a/hum", Payload: "40"}
	for _, at := range []float64{1, 0} {
		r.give(&command{Device: "a-1", verb: "run", kind: "module", At: clockAt(at), end: clockAt(at + 0.1)})
		if got := r.otherReading(d, r.row(l), &d.expected[1]); got != (at == 1) {
			t.Errorf("field added to a newer reading, module at %g: %v", at, got)
		}
	}
}

// A module delays a reading until the next tick, where it gives the same message
// as the expected reading. During a "set", the message is looked up by its planned
// moment first and not by its reading, whose own message was withheld.
func TestMatchByPlannedMoment(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"21"}, []string{"21"})
	d.Send.Every, d.Phase = second, 500*millisecond
	r := handmade([]*command{{Device: "a-1", verb: "set", At: clockAt(0), end: clockAt(9)}}, d)
	r.expect(d) // at 0.5, 1.5 and 2.5
	module := &command{Device: "a-1", verb: "run", kind: "module", At: clockAt(0.8), end: clockAt(1.2)}
	r.writeLog(d, line{Type: "withheld", Group: "g", Row: 1, Due: clockAt(1.5), cmd: module},
		line{Type: "message", Group: "g", Row: 1, Due: clockAt(2.5), Beat: clockAt(2.6), At: clockAt(2.6), Topic: "a", Payload: `{"temp":21}`})
	p := r.publish(packet{conn: &conn{device: d}, at: clockAt(2.6)}, "a", `{"temp":21}`)
	p.row = d.log.at(1)
	r.matchExpected(d)
	if p.want != &d.expected[2] {
		t.Errorf("matched with %+v, want the message planned at 2.5", p.want)
	}
}

// Two groups use the same keys on the same topic. A module turns the value of
// the second group into the one that the first group sends at the same moment.
func TestEventProblemWithSameKeys(t *testing.T) {
	module := &command{Device: "a-1", At: clockAt(-1), end: clockAt(2), Event: 1, As: "attack", verb: "run", kind: "module"}
	for _, c := range []struct {
		as, split, form, template string
		topic, payload, original  string
	}{
		{"json", "", "{topic}", "", "a", `{"temp":20}`, `{"temp":25}`},
		{"json", "field", "{topic}/{field}", "", "a/temp", `{"temp":20}`, `{"temp":25}`},
		{"number", "field", "{topic}/{field}", "", "a/temp", "20", "25"},
		{"template", "", "{topic}", "t={temp}", "a", "t=20", "t=25"},
	} {
		d := newDevice([]field{{Name: "temp_1", Key: "temp"}}, []string{"20"})
		d.addGroup("h", []field{{Name: "temp_2", Key: "temp"}}).add(0, []string{"25"})
		d.Send.As, d.Send.Split, d.Send.TopicForm, d.Send.Template = c.as, c.split, c.form, c.template
		expectedLines(d, 1)
		r := handmade([]*command{module}, d)
		first := line{Type: "message", Group: "g", Due: clockAt(0), At: clockAt(0), Topic: c.topic, Payload: c.payload}
		second := first
		second.Group, second.Event, second.cmd = "h", 1, module
		second.Original, second.Effect, second.Changed = &c.original, "changed", []string{"temp_2"}
		r.writeLog(d, first, second)
		if got := r.eventProblem(d, d.log.at(1), d.sentCounts()); got != "" {
			t.Errorf("%s, split %q: %q", c.as, c.split, got)
		}
		// The first message is sent without the command as well.
		first.Event, first.Effect, first.cmd = 1, "added", module
		r.writeLog(d, first, second)
		if got := r.eventProblem(d, d.log.at(0), d.sentCounts()); !strings.Contains(got, "would have gone out like this") {
			t.Errorf("%s, split %q, untrue event: %q", c.as, c.split, got)
		}
		if got := d.describeDiff(&d.expected[1], `{"temp":20}`); c.as == "json" && got != "temp_2" {
			t.Errorf("%s, split %q: %s differs", c.as, c.split, got)
		}
	}
}

// The planned moment of a message is that of its reading, even if a module
// delayed it. Repeats and the messages of a gateway with a timer have their
// own.
func TestPlannedMoment(t *testing.T) {
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"21"}, nil, nil, []string{"22"})
	d.addGroup("config", fieldsOf("target")).add(3*second, []string{"5"})
	r := handmade(nil, d)
	for _, c := range []struct {
		name  string
		l     line
		every int64
		wrong bool
	}{
		{"moment of the reading", line{Cause: "reading", Due: clockAt(1)}, 0, false},
		{"before the reading", line{Cause: "reading", Due: clockAt(0.99)}, 0, true},
		{"delayed by a module", line{Cause: "reading", Due: clockAt(1), At: clockAt(6), Effect: "delayed"}, 0, false},
		{"on a beat, moment of the reading", line{Cause: "tick", Due: clockAt(1)}, 0, false},
		{"on a beat, moment of the beat", line{Cause: "tick", Due: clockAt(1.4)}, 0, true},
		{"delayed by a module, on a beat", line{Cause: "tick", Due: clockAt(1), Beat: clockAt(1.4), Effect: "delayed"}, 0, false},
		{"delayed by a module, moment of the beat", line{Cause: "tick", Due: clockAt(1.4), Effect: "delayed"}, 0, true},
		{"repeat, moment of the beat", line{Cause: "repeat", Due: clockAt(1.4)}, 0, false},
		{"gateway with a timer", line{Cause: "tick", Due: clockAt(5)}, 5 * second, false},
		{"status message", line{Cause: "status"}, 0, false},
		{"unknown reading", line{Cause: "reading", Row: 98, Due: 1}, 0, false}, // not reported here
		{"merged, before the last reading", line{Cause: "tick", Rows: map[string]int32{"g": 1, "config": 0}, Due: clockAt(2)}, 5 * second, true},
		{"merged, last reading in the first group", line{Cause: "tick", Rows: map[string]int32{"g": 2, "config": 0}, Due: clockAt(3.5)}, 5 * second, true},
		{"merged, after both", line{Cause: "tick", Rows: map[string]int32{"g": 2, "config": 0}, Due: clockAt(5)}, 5 * second, false},
	} {
		l := c.l
		l.Type, l.Group, l.Row = "message", "g", l.Row+1
		d.Send.Every = c.every
		if got := r.misplanned(d, r.row(l)); got != c.wrong {
			t.Errorf("%s: %v, want %v", c.name, got, c.wrong)
		}
	}
}

// After a rejoin, changes count from the values that the log says were sent
// last.
func TestOnChangeAfterRejoin(t *testing.T) {
	message := func(row int32, due float64, payload string) line {
		return line{
			Type: "message", Group: "g", Row: row, At: clockAt(due), Due: clockAt(due),
			Topic: "a", Payload: payload, Cause: "reading",
		}
	}
	rejoin := func(at float64) line { return line{Type: "rejoin", At: clockAt(at), Due: clockAt(at)} }
	attack := &command{Device: "a-1", verb: "run", kind: "module", At: clockAt(1), end: clockAt(2)}
	expected := func(d *device, log ...line) []string {
		r := handmade([]*command{attack}, d)
		r.writeLog(d, log...)
		d.Send.When, d.expected, d.rejoins = "on-change", nil, nil
		r.expect(d)
		var out []string
		for _, m := range d.expected {
			out = append(out, fmt.Sprintf("%g %s", float64(m.due-r.Start)/1e6, m.payload))
		}
		return out
	}
	// The readings are at 0 to 3 and at 70, 71 and 72. Most have no humidity; the
	// second one has the given one.
	device := func(hum string) *device {
		d := newDevice(fieldsOf("temp", "hum"), []string{"20", "40"}, []string{"20", hum}, []string{"21", ""}, []string{"21", ""})
		for i, text := range [][]string{{"21", ""}, {"21", "40"}, {"22", "40"}} {
			d.readings[0].add(int64(70+i)*second, text)
		}
		return d
	}
	base := []string{`0 {"temp":20,"hum":40}`, `2 {"temp":21}`, `72 {"temp":22,"hum":40}`}
	altered := message(1, 1, `{"temp":20,"hum":47}`) // the module added a humidity
	restored := message(3, 3, `{"temp":21}`)
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), altered, restored), base)
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), altered, restored, rejoin(65)),
		[]string{base[0], base[1], `71 {"temp":21,"hum":40}`, base[2]}) // 40 differs from 47
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), altered, restored, rejoin(61)), base) // invalid rejoin

	// Withheld messages do not count. Buffered ones do, even if their line
	// comes after the rejoin: they count from their planned moment.
	withheld := message(3, 3, `{"temp":21}`)
	withheld.Type = "withheld"
	buffered := message(3, 3.5, `{"temp":22}`)
	waiting, later := message(3, 3.5, `{"temp":21}`), message(3, 66, `{"temp":21}`)
	buffered.Cause, waiting.Cause, later.Cause = "buffer", "buffer", "buffer"
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), message(1, 2.5, `{"temp":20}`), withheld, rejoin(65)),
		[]string{base[0], base[1], `70 {"temp":21}`, base[2]})
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), message(1, 2.5, `{"temp":20}`), rejoin(65), waiting),
		base)
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), message(1, 2.5, `{"temp":20}`), rejoin(65), later),
		[]string{base[0], base[1], `70 {"temp":21}`, base[2]}) // planned after the rejoin
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20}`), message(3, 3, `{"temp":21}`), rejoin(65)),
		[]string{base[0], base[1], `71 {"temp":21,"hum":40}`, base[2]}) // the module removed the humidity at 0
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), buffered, message(1, 2.5, `{"temp":21}`), rejoin(71.5)),
		[]string{base[0], base[1]}) // 22 was already sent
	// A message that a module delayed counts from the moment it was sent,
	// although it was planned earlier.
	delayed := message(1, 1, `{"temp":20}`)
	delayed.At, delayed.Effect = clockAt(3), "delayed"
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), message(2, 2, `{"temp":21}`), delayed, rejoin(65)),
		[]string{base[0], base[1], `70 {"temp":21}`, base[2]})
	// A reading due exactly at the rejoin is still compared with the expected
	// values.
	compareLines(t, expected(device(""), message(0, 0, `{"temp":20,"hum":40}`), message(1, 2.5, `{"temp":20}`), rejoin(70)),
		[]string{base[0], base[1], `71 {"temp":21,"hum":40}`, base[2]})

	// The placeholder of a removed value was not sent as a value.
	d := device("40")
	absent := text("-1")
	d.Send.Missing = &absent
	compareLines(t, expected(d, message(0, 0, `{"temp":20,"hum":40}`), message(1, 1, `{"temp":20,"hum":-1}`), message(3, 3, `{"temp":21,"hum":-1}`), rejoin(65)),
		[]string{base[0], `2 {"temp":21,"hum":-1}`, base[2]})
	// A value that a module added to a reading was sent.
	d = device("")
	d.Send.Missing = &absent
	compareLines(t, expected(d, message(0, 0, `{"temp":20,"hum":40}`), message(1, 1, `{"temp":20,"hum":47}`), message(3, 3, `{"temp":21,"hum":-1}`), rejoin(65)),
		[]string{base[0], `2 {"temp":21,"hum":-1}`, `71 {"temp":21,"hum":40}`, base[2]})

	// The values are kept per group.
	d = device("")
	config := d.addGroup("config", fieldsOf("target"))
	config.add(0, []string{"4"})
	config.add(71*second, []string{"5"})
	set := message(0, 2.5, `{"target":5}`)
	set.Group = "config"
	compareLines(t, expected(d, message(0, 0, `{"temp":20,"hum":40}`), set, rejoin(65)),
		[]string{base[0], `0 {"target":4}`, base[1], `70 {"temp":21}`, base[2]}) // 5 was already sent

	// With "split: field", they are kept per field.
	d = device("")
	d.Send.Split, d.Send.As, d.Send.TopicForm = "field", "number", "{topic}/{field}"
	temp, hum := message(1, 2.5, "20"), message(0, 1.5, "47")
	temp.Topic, hum.Topic = "a/temp", "a/hum"
	compareLines(t, expected(d, temp, hum, rejoin(65)), []string{"0 20", "0 40", "2 21", "70 21", "71 40", "72 22"})
	hum.Row = 1 // this reading has no humidity, a module added it
	compareLines(t, expected(d, temp, hum, rejoin(65)), []string{"0 20", "0 40", "2 21", "70 21", "71 40", "72 22"})
	temp.Payload, hum.At, hum.Due = "21", clockAt(2.6), clockAt(2.6)
	compareLines(t, expected(d, temp, hum, rejoin(65)), []string{"0 20", "0 40", "2 21", "71 40", "72 22"})
}

func TestRejoinProblem(t *testing.T) {
	d := &device{host: host{Name: "a"}}
	r := handmade(nil, d)
	r.writeLog(d, line{Type: "message", Cause: "status", At: clockAt(101)}, line{Type: "message", Cause: "reading", At: clockAt(120)})
	newCommand := func(verb, kind string, from, to float64) *command {
		return &command{Device: "a", verb: verb, kind: kind, At: clockAt(from), end: clockAt(to)}
	}
	for _, c := range []struct {
		name     string
		at       float64
		commands []*command
		want     string
	}{
		{"after a minute", 170, []*command{newCommand("run", "module", 100, 110)}, ""},
		{"before a minute", 169, []*command{newCommand("run", "module", 100, 110)}, "less than a minute"},
		{"two commands", 170, []*command{newCommand("run", "module", 100, 115), newCommand("set", "", 50, 60)}, "less than a minute"},
		{"running command", 170, []*command{newCommand("run", "module", 100, 110), newCommand("set", "", 90, 300)}, "still running"},
		{"later command", 170, []*command{newCommand("run", "module", 100, 110), newCommand("set", "", 171, 300)}, ""},
		{"running program", 170, []*command{newCommand("run", "module", 100, 110), newCommand("run", "program", 90, 300)}, ""},
		{"stop", 170, []*command{newCommand("run", "module", 100, 110), newCommand("stop", "", 169, 169)}, ""},
		{"no command", 170, nil, "no command"},
		{"command of another device", 170, []*command{{Device: "b", verb: "run", At: clockAt(1), end: clockAt(2)}}, "no command"},
		{"no message since the command", 200, []*command{newCommand("run", "module", 121, 130)}, "sent no message"},
		{"only a status message since the command", 119, []*command{newCommand("run", "module", 20, 30)}, "sent no message"},
	} {
		r.give(c.commands...)
		if got := d.rejoinProblem(r.row(line{Type: "rejoin", At: clockAt(c.at)})); got != c.want &&
			(c.want == "" || !strings.Contains(got, c.want)) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
