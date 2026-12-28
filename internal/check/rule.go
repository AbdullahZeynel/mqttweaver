// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// message is one publication that the gateway rule calls for.
type message struct {
	*content
	due       int64
	packet    *outgoing // the publication that matches it
	row       int32     // of the reading it carries, or an index in device.merged
	group     int16     // of the reading, 0 if the gateway merges the groups
	explained bool      // a command changed, withheld or lost it
}

// groupOf returns the group as in the log: empty if the gateway merges the groups.
func (d *device) groupOf(m *message) string {
	if d.Send.Merge {
		return ""
	}
	return d.Messages[m.group].Name
}

// rowsOf returns the readings that a message carries, in order of the groups.
func (d *device) rowsOf(m *message) []groupRow {
	if d.Send.Merge {
		return d.merged[m.row]
	}
	return []groupRow{{d.Messages[m.group].Name, m.row}}
}

// expect applies the gateway rule (§3) to the unaltered readings of a device.
// d.expected is then what the device sends if no command interferes.
func (r *run) expect(d *device) {
	for _, l := range d.log.all() {
		if l.Type == "rejoin" && d.rejoinProblem(l) == "" {
			d.rejoins = append(d.rejoins, l)
		}
	}
	lastSent := d.lastSent()
	for _, series := range d.series() {
		switch {
		case d.Send.Every > 0:
			// Ticks follow the real clock; only the readings follow the speed.
			// A reading that is due exactly at a tick is included.
			latest := map[int]place{} // by group; a single one unless merged
			for i := 0; i < len(series); {
				tick := r.tick(d, r.due(d, series[i]))
				for ; i < len(series) && r.due(d, series[i]) <= tick; i++ {
					latest[series[i].group] = series[i]
				}
				var all []reading
				for _, g := range slices.Sorted(maps.Keys(latest)) {
					all = append(all, d.reading(latest[g]))
				}
				r.addExpected(d, tick, all...)
			}
		case d.Send.When == "on-change":
			last := map[int]string{} // text sent last, by field
			rejoins := d.rejoins
			for _, p := range series {
				rd, due := d.reading(p), r.due(d, p)
				for len(rejoins) > 0 && due > rejoins[0].Due+1 { // +1 for rounding
					last = maps.Clone(lastSent[rejoins[0]][rd.group])
					rejoins = rejoins[1:]
				}
				fields := present(rd.text)
				if !slices.ContainsFunc(fields, func(f int) bool { return d.differs(last[f], rd.text[f]) }) {
					continue
				}
				for _, f := range fields {
					last[f] = rd.text[f]
				}
				r.addExpected(d, due, rd)
			}
		default:
			for _, p := range series {
				r.addExpected(d, r.due(d, p), d.reading(p))
			}
		}
	}
	slices.SortStableFunc(d.expected, func(a, b message) int { return cmp.Compare(a.due, b.due) })
}

// due is the planned moment of a reading (§1).
func (r *run) due(d *device, p place) int64 {
	return r.Start + int64(math.Round(float64(d.readings[p.group].at[p.row])/r.Speed))
}

// tick is the first tick of a gateway with a timer that is not before a moment.
func (r *run) tick(d *device, at int64) int64 {
	first := r.Start + d.Phase
	return first + (max(0, at-first)+d.Send.Every-1)/d.Send.Every*d.Send.Every
}

// place tells where a reading is, or one of its fields.
type place struct {
	group, row int
	field      int // allFields for the whole reading
}

const allFields = -1

// series returns the sequences of readings to which the rule applies
// separately: one per group, one per field with "split: field", a single one
// with "merge: true".
func (d *device) series() [][]place {
	var out [][]place
	for g := range d.readings {
		if d.Send.Split != "field" {
			whole := make([]place, d.readings[g].len())
			for row := range whole {
				whole[row] = place{g, row, allFields}
			}
			out = append(out, whole)
			continue
		}
		fields := make([][]place, len(d.Messages[g].Fields))
		for row := range d.readings[g].len() {
			for _, f := range present(d.readings[g].text(row)) {
				fields[f] = append(fields[f], place{g, row, f})
			}
		}
		out = append(out, fields...)
	}
	if d.Send.Merge && d.Send.Every > 0 && d.Send.Split != "field" {
		all := slices.Concat(out...)
		slices.SortStableFunc(all, func(a, b place) int {
			return cmp.Compare(d.readings[a.group].at[a.row], d.readings[b.group].at[b.row])
		})
		return [][]place{all}
	}
	return out
}

// differs reports whether a field counts as changed (§3).
func (d *device) differs(last, next string) bool {
	if last == "" || last == next {
		return last == ""
	}
	a, errA := strconv.ParseFloat(last, 64)
	b, errB := strconv.ParseFloat(next, 64)
	if d.Send.MinChange <= 0 || errA != nil || errB != nil {
		return true
	}
	// In binary, 10.4 - 10.3 is slightly less than 0.1.
	return math.Abs(b-a) >= d.Send.MinChange-1e-9
}

// afterEffect is how long a command can still influence the gateway (§4).
const afterEffect = 60 * second

// rejoinProblem checks a rejoin line (§4): all commands must have been over for
// a minute, and the device must have sent something since. It returns what is
// wrong, or "". Programs do not count, because they do not affect the gateway.
func (d *device) rejoinProblem(l *logRow) string {
	last := int64(math.MinInt64)
	for _, c := range d.commands {
		if c.At > l.At || !c.lasts() || c.kind == "program" {
			continue
		}
		if c.end > l.At {
			return "a command is still running"
		}
		last = max(last, c.end)
	}
	switch {
	case last == math.MinInt64:
		return "there is no command before it"
	case l.At-last < afterEffect-tolerance:
		return "the last command ended less than a minute ago"
	}
	for _, m := range d.log.all() {
		if m.Type == "message" && m.Cause != "status" && last <= m.At && m.At <= l.At+tolerance {
			return ""
		}
	}
	return "the device has sent no message since the command"
}

// lastSent returns, for every rejoin, the text that each field was sent with
// last, per group. Messages count in the order of the log, except that a
// buffered one counts from the moment it was due.
func (d *device) lastSent() map[*logRow][]map[int]string {
	out := map[*logRow][]map[int]string{}
	if d.Send.When != "on-change" || len(d.rejoins) == 0 {
		return out
	}
	var rows []*logRow
	for _, l := range d.log.all() {
		if l.Type == "message" && l.Cause != "status" || slices.Contains(d.rejoins, l) {
			rows = append(rows, l)
		}
	}
	moment := func(l *logRow) int64 {
		if l.Cause == "buffer" {
			return l.Due
		}
		return l.At
	}
	slices.SortStableFunc(rows, func(a, b *logRow) int { return cmp.Compare(moment(a), moment(b)) })
	last := make([]map[int]string, len(d.Messages))
	for g := range last {
		last[g] = map[int]string{}
	}
	for _, l := range rows {
		for g := range last {
			if l.Type == "rejoin" {
				out[l] = append(out[l], maps.Clone(last[g]))
			} else if p, ok := d.readingOf(l, g); ok {
				maps.Copy(last[g], d.sentValues(l, d.reading(p)))
			}
		}
	}
	return out
}

// sentValues reads the values of one group back from the payload of a message.
// A template cannot be parsed, so there the values of the reading are used.
func (d *device) sentValues(l *logRow, rd reading) map[int]string {
	var object map[string]any
	if d.Send.As != "number" && d.Send.As != "template" {
		dec := json.NewDecoder(strings.NewReader(l.payload))
		dec.UseNumber() // keeps the text of numbers
		dec.Decode(&object)
	}
	values := map[int]string{}
	for f, text := range rd.text {
		key := d.Messages[rd.group].Fields[f].Key
		if d.Send.Split == "field" && d.topicFor(l.Group, key) != l.topic {
			continue
		}
		switch recorded := text; d.Send.As {
		case "template":
		case "number":
			text = l.payload
		default:
			text = ""
			if v, ok := object[key]; ok {
				text = fmt.Sprint(v)
			}
			if d.Send.Missing != nil && text == string(*d.Send.Missing) && text != recorded {
				text = "" // send.missing, not a value
			}
		}
		if text != "" {
			values[f] = text
		}
	}
	return values
}

// fieldValue is a field and the text to send for it.
type fieldValue struct {
	*field
	text string
}

// addExpected adds the message that carries these readings.
func (r *run) addExpected(d *device, due int64, readings ...reading) {
	c := d.compose(readings)
	m := message{content: r.contents.add([]byte(c.topic), []byte(c.payload)), due: due}
	if d.Send.Merge {
		var rows []groupRow
		for _, rd := range readings {
			rows = append(rows, groupRow{d.Messages[rd.group].Name, int32(rd.row)})
		}
		slices.SortFunc(rows, func(a, b groupRow) int { return cmp.Compare(a.group, b.group) })
		m.row = int32(len(d.merged))
		d.merged = append(d.merged, rows)
	} else {
		m.group, m.row = int16(readings[0].group), int32(readings[0].row)
	}
	d.expected = append(d.expected, m)
}

// sourceMessages returns the messages that carry the readings of a log line
// unaltered, whether or not the rule sends them.
func (d *device) sourceMessages(l *logRow) []content {
	var out []content
	var all []reading
	for g := range d.Messages {
		p, ok := d.readingOf(l, g)
		if !ok {
			continue
		}
		all = append(all, d.reading(p))
		if d.Send.Split == "field" {
			for _, f := range present(d.reading(p).text) {
				out = append(out, d.compose([]reading{d.reading(place{g, p.row, f})}))
			}
		}
	}
	if d.Send.Split != "field" && len(all) > 0 {
		out = append(out, d.compose(all))
	}
	return out
}

// rows returns the readings in a log line, in order of the groups.
func (l *logRow) rows() []groupRow {
	if len(l.Rows) > 0 {
		return l.Rows
	}
	return []groupRow{{l.Group, l.Row}}
}

// sameReadings reports whether a message carries the readings of a log line.
func (d *device) sameReadings(m *message, l *logRow) bool { return slices.Equal(d.rowsOf(m), l.rows()) }

// readingOf returns the place of the reading of group g that a log line refers to.
func (d *device) readingOf(l *logRow, g int) (place, bool) {
	for _, gr := range l.rows() {
		if gr.group == d.Messages[g].Name && gr.row >= 0 && int(gr.row) < d.readings[g].len() {
			return place{g, int(gr.row), allFields}, true
		}
	}
	return place{}, false
}

// reading returns the reading at a place. If the place is that of a field, the others
// are empty.
func (d *device) reading(p place) reading {
	rd := reading{group: p.group, row: p.row, text: d.readings[p.group].text(p.row)}
	if p.field != allFields {
		for f := range rd.text {
			if f != p.field {
				rd.text[f] = ""
			}
		}
	}
	return rd
}

// compose builds the message for these readings: one, or one per group if the
// gateway merges them.
func (d *device) compose(readings []reading) content {
	var values []fieldValue
	for _, rd := range readings {
		fields := d.Messages[rd.group].Fields
		for i, t := range rd.text {
			if t == "" && d.Send.Missing != nil && d.Send.Split != "field" {
				t = string(*d.Send.Missing)
			}
			if t != "" {
				values = append(values, fieldValue{&fields[i], t})
			}
		}
	}
	group := ""
	if !d.Send.Merge {
		group = d.Messages[readings[0].group].Name
	}
	return content{topic: d.topicFor(group, values[0].Key), payload: d.payload(values)}
}

func (d *device) topicFor(group, key string) string {
	return strings.NewReplacer("{topic}", d.Topic, "{device}", d.Name, "{message}", group, "{field}", key).
		Replace(d.Send.TopicForm)
}

// fieldsIn returns the fields that a message of a group can carry. Keys are only
// unique within a message, so they must not be looked up in another group. With
// "merge: true" it returns the fields of all groups, because the message can also
// lack the fields of a group that a module dropped.
func (d *device) fieldsIn(group string) []field {
	var fields []field
	for _, g := range d.Messages {
		if d.Send.Merge || g.Name == group {
			fields = append(fields, g.Fields...)
		}
	}
	return fields
}

func (d *device) payload(values []fieldValue) string {
	switch d.Send.As {
	case "number":
		return values[0].text
	case "template":
	default:
		return asJSON(values)
	}
	common := map[string]string{"device": d.Name, "topic": d.Topic, "client": d.Client}
	vars := maps.Clone(common)
	for _, group := range d.Messages { // defaults for fields without a value
		for _, f := range group.Fields {
			vars[f.Key] = "null"
			if d.Send.Missing != nil {
				vars[f.Key] = string(*d.Send.Missing)
			}
		}
	}
	items := make([]string, len(values))
	for i, v := range values {
		itemVars := maps.Clone(common)
		itemVars["name"], itemVars["NAME"], itemVars["unit"] = v.Key, strings.ToUpper(v.Key), v.Unit
		itemVars["value"], itemVars["fixed"] = v.text, v.fixed()
		items[i] = fill(d.Send.Item, itemVars)
		vars[v.Key] = v.text
		if len(values) == 1 {
			maps.Copy(vars, itemVars)
		}
	}
	vars["items"], vars["json"] = strings.Join(items, ","), asJSON(values)
	return fill(d.Send.Template, vars)
}

func asJSON(values []fieldValue) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = quote(v.Key) + ":" + jsonValue(v.text)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func jsonValue(text string) string {
	if isNumber(text) {
		return text
	}
	return quote(text)
}

func quote(s string) string {
	b, _ := json.Marshal(s) // cannot fail for a string
	return string(b)
}

func isNumber(s string) bool {
	return json.Valid([]byte(s)) && strings.ContainsAny(s[:1], "-0123456789")
}

// fixed pads the value with zeros to the decimals of the device: 92 as 92.0.
func (v fieldValue) fixed() string {
	if v.Decimals == nil || !isNumber(v.text) || strings.ContainsAny(v.text, "eE") {
		return v.text
	}
	_, digits, dotted := strings.Cut(v.text, ".")
	short := *v.Decimals - len(digits)
	if short <= 0 {
		return v.text
	}
	if !dotted {
		v.text += "."
	}
	return v.text + strings.Repeat("0", short)
}

var (
	// Matches {value}, {temp} or {now:15:04:05}, but not the braces of JSON.
	placeholder = regexp.MustCompile(`\{(?:now:[^{}]*|[^{}":,\s]+)\}`)
	// Matches the placeholders for the time of sending.
	sendTimePlaceholder = regexp.MustCompile(`\{(?:now:[^{}]*|unix|unix_ms)\}`)
)

// fill replaces the placeholders of a template. Those without a value stay,
// among them the ones for the time of sending; see fits.
func fill(form string, values map[string]string) string {
	return placeholder.ReplaceAllStringFunc(form, func(p string) string {
		if v, ok := values[p[1:len(p)-1]]; ok {
			return v
		}
		return p
	})
}

// fits reports whether a payload is this message. Where the template prints the
// time of sending, which cannot be predicted, any valid time is accepted. All
// other characters must be equal.
func (c *content) fits(payload string) bool {
	want := c.payload
	if !strings.Contains(want, "{now:") && !strings.Contains(want, "{unix") {
		return payload == want
	}
	for {
		at := sendTimePlaceholder.FindStringIndex(want)
		if at == nil {
			return payload == want
		}
		rest, ok := strings.CutPrefix(payload, want[:at[0]])
		if !ok {
			return false
		}
		kind := want[at[0]+1 : at[1]-1]
		want = want[at[1]:]
		after := want // the text between this time and the next one
		if next := sendTimePlaceholder.FindStringIndex(want); next != nil {
			after = want[:next[0]]
		}
		n := strings.Index(rest, after)
		if after == "" {
			n = len(rest)
		}
		if n < 0 || !isTime(rest[:n], kind) {
			return false
		}
		payload = rest[n:]
	}
}

func isTime(s, kind string) bool {
	if layout, ok := strings.CutPrefix(kind, "now:"); ok {
		_, err := time.Parse(layout, s)
		return err == nil
	}
	_, err := strconv.ParseUint(s, 10, 63)
	return err == nil
}

// lookupContent returns the content under which a publication is matched with the
// expected messages: its own or, if the template prints the time of sending, that
// of the expected message around its time that it fits.
func (d *device) lookupContent(p *outgoing) *content {
	if d.Send.As != "template" || !sendTimePlaceholder.MatchString(d.Send.Template+d.Send.Item) {
		return p.content
	}
	from, _ := slices.BinarySearchFunc(d.expected, d.sentAt(p)-matchWindow, func(m message, at int64) int {
		return cmp.Compare(m.due, at)
	})
	for i := range d.expected[from:] {
		m := &d.expected[from+i]
		if m.due > d.sentAt(p)+lateLimit {
			break
		}
		if m.topic == p.topic && m.fits(p.payload) {
			return m.content
		}
	}
	return p.content
}

// rowText names readings for the report: "vitals row 12", or "settings row 3 vitals
// row 12" for a merged message.
func rowText(rows []groupRow) string {
	var parts []string
	for _, gr := range rows {
		parts = append(parts, fmt.Sprintf("%s row %d", gr.group, gr.row))
	}
	return strings.Join(parts, " ")
}

// describe names the message of a log line for the report.
func (l *logRow) describe(d *device) string {
	if l.Cause == "status" {
		return d.Name + " status message"
	}
	return d.Name + " " + rowText(l.rows())
}
