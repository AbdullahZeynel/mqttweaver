// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// label is the label of a packet. A higher value takes precedence (§7).
type label int

const (
	clean label = iota
	affected
	fault
	attack
)

func (l label) String() string {
	return [...]string{"unlabelled", "affected", "fault", "attack"}[l]
}

// class is the label of what a command does directly.
func (c *command) class() label {
	switch c.As {
	case "attack":
		return attack
	case "fault":
		return fault
	}
	return clean
}

// indirectClass is the label of what a command causes indirectly: a message
// that is late because of an attack is affected, but not an attack.
func (c *command) indirectClass() label {
	if c.class() == attack {
		return affected
	}
	return c.class()
}

// label applies the label rules (§7) to one packet.
func (r *run) label(p *packet) label {
	switch k := p.conn; k.role {
	case "program", "machine": // rule 1
		if k.cmd != nil {
			return k.cmd.class()
		}
	case "listener": // rule 3
		if p.original != nil {
			return r.label(p.original.packet)
		}
	case "device":
		return r.deviceLabel(p)
	}
	return clean
}

func (r *run) deviceLabel(p *packet) label {
	verdict, d := clean, p.conn.device
	for _, c := range p.conn.recoversFrom(p) { // rule 4: the reconnection
		verdict = max(verdict, c.indirectClass())
	}
	if p.original == nil || p.original.row == nil {
		return verdict
	}
	l := p.original.row
	if l.Event != 0 && l.cmd != nil { // rule 2
		direct := l.cmd.class()
		if l.Effect == "after" {
			direct = l.cmd.indirectClass()
		}
		if direct != clean {
			return direct // rules 4 and 5 only apply under a normal command
		}
	}
	for _, c := range d.cuts { // rule 4: late because of a cut
		if c.delays(p.original, d.usualDelay+lateLimit) {
			verdict = max(verdict, c.indirectClass())
		}
	}
	// Rule 5 applies only if no other rule does. That holds here, because
	// affected is the lowest label.
	if l.Due > 0 && p.at-l.ready() > d.usualDelay+lateLimit && r.attacks.at(p.at) != nil {
		verdict = max(verdict, affected)
	}
	return verdict
}

// recoversFrom returns the cuts whose reconnection a packet belongs to (§7,
// rule 4): the handshake and the status message, up to cutTail after the end of
// the cut. A device with a connection per message does not reconnect; there the
// handshake counts if the message on its connection is late.
func (k *conn) recoversFrom(p *packet) []*command {
	handshake := p.kind() == typeConnect || p.kind() == typeConnack
	var cuts []*command
	if k.device.MQTT.Connection != "per-message" {
		for _, c := range k.cuts {
			if (handshake || p.original != nil && p.original.status) && k.opened <= c.end+cutTail {
				cuts = append(cuts, c)
			}
		}
		return cuts
	}
	for _, c := range k.device.cuts {
		if handshake && slices.ContainsFunc(k.published, func(p *outgoing) bool {
			return c.delays(p, k.device.usualDelay+lateLimit)
		}) {
			cuts = append(cuts, c)
		}
	}
	return cuts
}

// willOf returns the device whose last will a copy may be. The broker publishes
// the will when it loses the device, so there is no original in the capture.
func (r *run) willOf(p *packet) *device {
	for _, d := range r.Devices {
		if d.Status.Enabled && p.topic == d.Status.Topic && p.payload == d.Status.Offline {
			return d
		}
	}
	return nil
}

// checkLabels is check 8: is every departure from the source explained by a
// command, and does messages.csv have the labels that follow from it?
func (r *run) checkLabels(c *Check) {
	if c.blocked(r.sourceErr, r.packetsErr) {
		return
	}
	var unexplained, untrue int
	for _, d := range r.Devices {
		if d.logErr != nil {
			c.skipf("cannot read the log of %s: %v", d.Name, d.logErr)
			continue
		}
		for _, p := range d.published.all() {
			if p.free && p.want == nil {
				unexplained++
				c.failf("%s: differs from the source, no command explains it", p.describe(d))
			}
		}
		sent := d.sentCounts()
		for _, l := range d.log.all() {
			if l.Type == "message" && (l.Event != 0 || l.Effect != "") {
				if problem := r.eventProblem(d, l, sent); problem != "" {
					untrue++
					c.failf("%s: %s", l.describe(d), problem)
				}
			}
			if l.Type == "rejoin" {
				if problem := d.rejoinProblem(l); problem != "" {
					untrue++
					c.failf("%s: a rejoin says the after-effect is over, but %s", d.Name, problem)
				}
			}
		}
	}

	var count [attack + 1]int
	var rows, wrongLabel, wrongRow int
	t, err := openTable(r.dir)
	if err == nil {
		defer t.file.Close()
		err = t.next()
	}
	for i := 0; err == nil && (i < r.packets.n || t.frame < math.MaxInt); {
		if i == r.packets.n || t.frame < int(r.packets.at(i).frame) {
			wrongRow++
			c.failf("messages.csv frame %d: no such MQTT packet in the capture", t.frame)
			rows++
			err = t.next()
			continue
		}
		p := r.packets.at(i)
		i++
		want := r.label(p)
		count[want]++
		where := func() string { return fmt.Sprintf("frame %d (%s %s)", p.frame, p.conn.name, typeNames[p.kind()]) }
		if t.frame > int(p.frame) {
			wrongRow++
			c.failf("%s: not in messages.csv", where())
			continue
		}
		if got, single := t.label(); !single {
			wrongLabel++
			c.failf("%s: more than one label", where())
		} else if got != want {
			wrongLabel++
			c.failf("%s: should be %v, is %v", where(), want, got)
		}
		if columns := t.differs(r, p); len(columns) > 0 {
			wrongRow++
			c.failf("%s: differs in column %s", where(), strings.Join(columns, ", "))
		}
		rows++
		err = t.next()
	}
	if err != nil {
		c.skipf("%v", err)
	}
	c.Numbers = map[string]any{
		"packets":           r.packets.n,
		"rows":              rows,
		"attack":            count[attack],
		"fault":             count[fault],
		"affected":          count[affected],
		"unexplained":       unexplained,
		"untrue_events":     untrue,
		"label_differences": wrongLabel,
		"row_differences":   wrongRow,
	}
	c.summaryf("packets %s: attack %s, fault %s, affected %s · label differences %s, row differences %s · unexplained %s, untrue events %s",
		num(r.packets.n), num(count[attack]), num(count[fault]), num(count[affected]),
		num(wrongLabel), num(wrongRow), num(unexplained), num(untrue))
}

// sentCounts returns how often the messages with an event were sent, without the
// lines that a module delayed.
func (d *device) sentCounts() map[sending]int {
	counts := map[sending]int{}
	for _, l := range d.log.all() {
		if l.Event != 0 {
			counts[l.sending()] = 0
		}
	}
	for _, l := range d.log.all() {
		if l.Type != "message" || l.delayedByModule() {
			continue
		}
		if n, ok := counts[l.sending()]; ok {
			counts[l.sending()] = n + 1
		}
	}
	return counts
}

// sending identifies what a log line says was sent, and for which moment.
type sending struct {
	due     int64
	group   string
	content *content
}

func (l *logRow) sending() sending { return sending{l.Due, l.Group, l.content} }

// eventProblem compares what a log line says about the effect of a command with
// the source and the rule (§4, §5). It returns what is wrong, or "". sent holds the
// result of sentCounts.
func (r *run) eventProblem(d *device, l *logRow, sent map[sending]int) string {
	if l.Event == 0 {
		return "has an effect but does not name its command"
	}
	if l.cmd == nil {
		return fmt.Sprintf("event %d is not a command given to this device", l.Event)
	}
	expected := d.expectedAt(l)
	matching := 0
	for _, m := range expected {
		if m.fits(l.payload) {
			matching++
		}
	}
	unchanged := matching > 0
	first, ok := r.oldestReading(d, l)
	if unchanged && !l.delayedByModule() && d.onlyCommand(l, first) {
		if sent[l.sending()] <= matching {
			return "has an event, but the message would have gone out like this without the command"
		}
		sent[l.sending()]-- // sent more often than expected: this line is the module's
	}
	if (l.Original != nil) != (len(expected) > 0 && !unchanged) ||
		l.Original != nil && !slices.ContainsFunc(expected, func(m *message) bool { return m.fits(l.Original.payload) }) {
		return "\"original\" is not the payload that would have gone out without the command"
	}

	// "changed" is relative to the original or, without one, to the recording. An
	// original that is the same as the message is not in the log.
	listed := l.changedFields()
	changed, exact := []string(nil), true
	if l.Original != nil {
		changed, exact = d.differing(l, l.Original.payload)
	} else if recorded := d.sourceMessages(l); len(recorded) > 0 && !unchanged && !slices.ContainsFunc(recorded, func(m content) bool {
		return m.topic == l.topic && m.fits(l.payload)
	}) {
		payload := "{}" // with "split: field", a module can send a field that the reading lacks
		for _, m := range recorded {
			if m.topic == l.topic {
				payload = m.payload
			}
		}
		changed, exact = d.differing(l, payload)
	}
	if exact && !d.sameFields(changed, listed) || !exact && len(listed) == 0 {
		return "\"changed\" does not list the fields that changed"
	}

	if ok && first > l.cmd.end+tolerance && l.Effect != "after" {
		return fmt.Sprintf("\"effect\" cannot be %q: the command was over when the reading came", l.Effect)
	}
	var valid bool
	switch l.Effect {
	case "after": // the command is over
		valid = l.At >= l.cmd.end-tolerance
	case "delayed": // the module may choose any delay
		valid = l.At-l.Due > tolerance
	case "repeated":
		valid = l.Cause == "repeat"
	case "changed":
		valid = len(listed) > 0
	case "added":
		valid = len(listed) == 0
	}
	if !valid {
		return fmt.Sprintf("\"effect\" is not %q", l.Effect)
	}
	return ""
}

// oldestReading returns the planned moment of the oldest reading that determines
// a message: one that it carries or, for a group that a merged message lacks, the
// latest one, which was lost to a command. ok is false if there is none.
func (r *run) oldestReading(d *device, l *logRow) (first int64, ok bool) {
	first, _, ok = r.readingTimes(d, l)
	for g, group := range d.Messages {
		if !d.Send.Merge || slices.ContainsFunc(l.Rows, func(gr groupRow) bool { return gr.group == group.Name }) {
			continue
		}
		n := sort.Search(d.readings[g].len(), func(i int) bool { return r.due(d, place{group: g, row: i}) > l.Due })
		if n > 0 {
			first = min(first, r.due(d, place{group: g, row: n - 1}))
		}
	}
	return first, ok
}

// onlyCommand reports whether no other command can have influenced a log line.
// Another one can while it runs and until the next rejoin, and after it as long as
// the message depends on a reading from before; first is the oldest one. What the
// other command would have caused by itself cannot be told from the log.
func (d *device) onlyCommand(l *logRow, first int64) bool {
	since := int64(math.MinInt64)
	for _, rejoin := range d.rejoins {
		if rejoin.At <= min(first, l.At) {
			since = rejoin.At
		}
	}
	return !slices.ContainsFunc(d.commands, func(c *command) bool {
		return c != l.cmd && c.lasts() && c.kind != "program" && c.At <= l.At && c.end >= since
	})
}

// differing returns the fields in which a message differs from another payload:
// changed values, missing fields and additional ones. exact is false if the
// payload does not tell the fields, as with a template.
func (d *device) differing(l *logRow, other string) (names []string, exact bool) {
	switch d.Send.As {
	case "template":
		return nil, false
	case "number":
		for _, f := range d.fieldsIn(l.Group) {
			if d.topicFor(l.Group, f.Key) == l.topic {
				names = append(names, f.Name)
			}
		}
		return names, len(names) == 1
	}
	var sent, want map[string]json.RawMessage
	if json.Unmarshal([]byte(l.payload), &sent) != nil || json.Unmarshal([]byte(other), &want) != nil {
		return nil, false
	}
	placeholder := "" // for a field without a value
	if d.Send.Missing != nil {
		placeholder = jsonValue(string(*d.Send.Missing))
	}
	fields := d.fieldsIn(l.Group)
	for key := range sent {
		if !slices.ContainsFunc(fields, func(f field) bool { return f.Key == key }) {
			fields = append(fields, field{Name: key, Key: key}) // only a module knows it
		}
	}
	for _, f := range fields {
		a, b := string(sent[f.Key]), string(want[f.Key])
		if a == "" && b == placeholder {
			continue // the field had no value anyway
		}
		if a != b {
			names = append(names, f.Name)
		}
	}
	return names, true
}

// sameFields compares two lists of fields. The log may use the key of a field
// instead of its name.
func (d *device) sameFields(names, given []string) bool {
	keys := map[string]string{} // by name
	for _, group := range d.Messages {
		for _, f := range group.Fields {
			keys[f.Name] = f.Key
		}
	}
	return len(names) == len(given) && !slices.ContainsFunc(names, func(name string) bool {
		return !slices.Contains(given, name) && !slices.Contains(given, keys[name])
	})
}

// table reads messages.csv line by line.
type table struct {
	file    *os.File
	csv     *csv.Reader
	columns map[string]int
	line    []string
	frame   int

	conns map[*conn]string // the number of each connection in the file
	used  map[string]bool  // the numbers assigned so far
}

func openTable(dir string) (*table, error) {
	f, err := os.Open(filepath.Join(dir, "messages.csv"))
	if err != nil {
		return nil, errors.New("there is no messages.csv")
	}
	t := &table{
		file:    f,
		csv:     csv.NewReader(bufio.NewReaderSize(f, 1<<20)),
		columns: map[string]int{},
		conns:   map[*conn]string{},
		used:    map[string]bool{},
	}
	t.csv.ReuseRecord = true
	head, err := t.csv.Read()
	if err != nil {
		f.Close()
		return nil, errors.New("messages.csv is empty")
	}
	for i, name := range head {
		t.columns[name] = i
	}
	return t, nil
}

// next reads the following line. After the last one, frame is math.MaxInt.
func (t *table) next() error {
	var err error
	if t.line, err = t.csv.Read(); err == io.EOF {
		t.frame = math.MaxInt
		return nil
	}
	if err != nil {
		return fmt.Errorf("messages.csv: %w", err)
	}
	if t.frame, err = strconv.Atoi(t.get("frame")); err != nil {
		return errors.New("cannot read a frame number in messages.csv")
	}
	return nil
}

func (t *table) get(column string) string {
	if i, ok := t.columns[column]; ok {
		return t.line[i]
	}
	return ""
}

// label reads the three label columns. ok is false if more than one is set.
func (t *table) label() (l label, ok bool) {
	set := 0
	for i, column := range []string{"affected", "fault", "attack"} {
		if v := t.get(column); v == "1" || strings.EqualFold(v, "true") {
			l = affected + label(i)
			set++
		}
	}
	return l, set <= 1
}

// differs returns the columns that do not agree with the capture, the settings
// and the log. "len" and "strength" are not checked (§8).
func (t *table) differs(r *run, p *packet) []string {
	var out []string
	same := func(column, want string) {
		if t.get(column) != want {
			out = append(out, column)
		}
	}
	near := func(column string, want, slack float64) {
		if have, err := strconv.ParseFloat(t.get(column), 64); err != nil || math.Abs(have-want) > slack {
			out = append(out, column)
		}
	}
	flag := map[bool]string{false: "0", true: "1"}
	src, dst, dir := r.Broker.IP, p.conn.ip, "down"
	if p.up {
		src, dst, dir = dst, src, "up"
	}
	same("src", src)
	same("dst", dst)
	same("dir", dir)
	same("name", p.conn.name)
	same("role", p.conn.role)
	same("type", typeNames[p.kind()])
	near("time", float64(p.at-r.Start)/1e6, 0.001)
	// The numbers may differ from conn.n, but each connection needs its own.
	number := t.get("conn")
	if _, known := t.conns[p.conn]; !known && !t.used[number] {
		t.conns[p.conn], t.used[number] = number, true
	}
	same("conn", t.conns[p.conn])
	if p.id > 0 {
		same("id", strconv.Itoa(int(p.id)))
	}
	if p.kind() != typePublish {
		return out
	}
	same("topic", p.topic)
	same("qos", strconv.Itoa(int(p.qos())))
	same("retain", flag[p.retain()])
	same("dup", flag[p.dup()])
	if utf8.ValidString(p.payload) {
		same("payload", p.payload)
	}
	if p.up && p.original.row != nil {
		l := p.original.row
		if len(l.Rows) == 0 && l.Group != "" {
			same("group", l.Group)
			same("row", strconv.Itoa(int(l.Row)))
		}
		event, original := "", ""
		if l.Event != 0 {
			event = strconv.Itoa(l.Event)
		}
		if l.Original != nil {
			original = l.Original.payload
		}
		same("event", event)
		same("original", original)
		same("module", l.Module)
		changed := l.changedFields()
		slices.Sort(changed)
		same("changed", strings.Join(changed, "|"))
		same("cause", l.Cause)
		same("effect", l.Effect)
		if l.Due > 0 {
			near("due", float64(l.Due-r.Start)/1e6, 0.001)
			near("late_ms", float64(p.at-l.Due)/1e3, 1)
		}
	}
	return out
}
