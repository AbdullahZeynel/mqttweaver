// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
)

// Run audits a run folder. An error means that there is no run to audit;
// everything else ends up in the report.
func Run(dir string) (*Report, error) {
	// Nearly everything stays in memory until the end, so by default the heap would
	// become twice as large as necessary.
	defer debug.SetGCPercent(debug.SetGCPercent(25))
	r, err := open(dir)
	if err != nil {
		return nil, err
	}
	var work sync.WaitGroup
	work.Go(func() { r.sourceErr = r.readSource() })
	work.Go(func() { r.framesErr = r.readFrames() })
	work.Go(func() { r.packetsErr = r.readPackets() })
	work.Wait()
	r.link()

	report := &Report{Passed: true}
	for i, check := range []struct {
		name string
		run  func(*Check)
	}{
		{"source", r.checkSource},
		{"expected", r.checkExpected},
		{"timing", r.checkTiming},
		{"identity", r.checkIdentity},
		{"delivery", r.checkDelivery},
		{"settings", r.checkSettings},
		{"log", r.checkLog},
		{"labels", r.checkLabels},
		{"capture", r.checkCapture},
	} {
		c := &Check{ID: i + 1, Name: check.name, Numbers: map[string]any{}, Examples: []string{}}
		check.run(c)
		c.setStatus()
		report.Checks = append(report.Checks, c)
		report.Passed = report.Passed && c.Status == pass
	}
	return report, nil
}

// blocked reports whether an error prevents the check, and then skips it.
func (c *Check) blocked(errs ...error) bool {
	for _, err := range errs {
		if err != nil {
			c.skipf("%v", err)
			return true
		}
	}
	return false
}

// checkExpected is check 2: does the network carry the messages that the source
// and the gateway rule call for?
func (r *run) checkExpected(c *Check) {
	if c.blocked(r.sourceErr, r.packetsErr) {
		return
	}
	var expected, found, missing, extra, changed, excused int
	for _, d := range r.Devices {
		var lacking []*message
		for i := range d.expected {
			m := &d.expected[i]
			switch {
			case m.packet != nil:
				found++
			case r.End > 0 && m.due >= r.End:
				continue // planned after the end of the run
			case m.explained:
				excused++
			default:
				lacking = append(lacking, m)
			}
			expected++
		}
		var unmatched []*outgoing
		for _, p := range d.published.all() {
			if p.free && p.want == nil {
				unmatched = append(unmatched, p)
			}
		}

		// A wrong value is both a missing and an extra message. Report it once.
		topics := numbering[string]{}
		messages, packets := make([]entry, len(lacking)), make([]entry, len(unmatched))
		for i, m := range lacking {
			messages[i] = entry{m.due, topics.of(m.topic), int32(i)}
		}
		for i, p := range unmatched {
			packets[i] = entry{p.at, topics.of(p.topic), int32(i)}
		}
		match(messages, packets, latest(lateLimit, second), func(i, j int) {
			m, p := lacking[i], unmatched[j]
			lacking[i], unmatched[j] = nil, nil
			changed++
			c.failf("%s %s: different %s", d.Name, rowText(d.rowsOf(m)), d.describeDiff(m, p.payload))
		})
		for _, m := range lacking {
			if m != nil {
				missing++
				c.failf("%s %s: not on the network", d.Name, rowText(d.rowsOf(m)))
			}
		}
		for _, p := range unmatched {
			if p != nil {
				extra++
				c.failf("%s: unexpected message", p.describe(d))
			}
		}
	}
	c.Numbers = map[string]any{
		"expected":           expected,
		"found":              found,
		"missing":            missing,
		"extra":              extra,
		"changed":            changed,
		"touched_by_command": excused,
	}
	c.summaryf("expected %s messages, %s on the network: missing %s, extra %s, wrong value %s · touched by a command %s",
		num(expected), num(found), num(missing), num(extra), num(changed), num(excused))
}

// describe names a publication for the report.
func (p *outgoing) describe(d *device) string {
	if p.row != nil {
		return fmt.Sprintf("%s (frame %d)", p.row.describe(d), p.frame)
	}
	return fmt.Sprintf("%s frame %d", d.Name, p.frame)
}

// describeDiff names the fields in which a JSON payload differs from the message
// that was expected instead.
func (d *device) describeDiff(m *message, payload string) string {
	var x, y map[string]json.RawMessage
	if json.Unmarshal([]byte(m.payload), &x) != nil || json.Unmarshal([]byte(payload), &y) != nil {
		return "payload"
	}
	var names []string
	for _, f := range d.fieldsIn(d.groupOf(m)) {
		if string(x[f.Key]) != string(y[f.Key]) {
			names = append(names, f.Name)
		}
	}
	if names == nil {
		return "payload format"
	}
	return strings.Join(names, ", ")
}

// delay is how late a message was.
type delay struct {
	due, late int64
	message   *outgoing
}

// checkTiming is check 3: were the messages on time that no command held up?
func (r *run) checkTiming(c *Check) {
	if c.blocked(r.sourceErr, r.packetsErr) {
		return
	}
	var delays []delay
	var held, elsewhere, punctual int
	for _, d := range r.Devices {
		for _, p := range d.published.all() {
			switch {
			case !p.free:
			case !r.mayBeDelayed(p) && r.label(p.packet) == clean:
				if p.want != nil {
					delays = append(delays, delay{p.want.due, d.sentAt(p) - p.want.due, p})
				}
			default:
				held++
				if p.want != nil && !d.underOwnCommand(p) {
					elsewhere++
					if distance(d.sentAt(p), p.want.due) <= tolerance {
						punctual++
					}
				}
			}
		}
	}
	if len(delays) == 0 {
		c.skipf("no message to measure")
		return
	}
	evaluateTiming(c, delays)
	c.Numbers["held_up_by_command"] = held
	if elsewhere > 0 { // for information, because an attack on another device can slow down the network
		onTime := percent(punctual, elsewhere)
		c.Numbers["on_time_under_command_percent"] = onTime
		c.Summary += fmt.Sprintf(" · sent under a command of another device: %s, on time %s%%", num(elsewhere), dec(math.Floor(onTime*10)/10))
	}
	if held > elsewhere {
		c.Summary += fmt.Sprintf(" · not measured, sent under a command: %s", num(held-elsewhere))
	}
}

// percent returns a share, rounded down to two decimals, so that 98.999 does not
// become 99.
func percent(part, whole int) float64 {
	return math.Floor(100*float64(part)/float64(whole)*100) / 100
}

// evaluateTiming requires 99 % of the messages to be within the tolerance, and
// the median lateness of the first and the last minute to differ by at most
// 10 ms.
func evaluateTiming(c *Check, delays []delay) {
	start, end := int64(math.MaxInt64), int64(math.MinInt64)
	for _, d := range delays {
		start, end = min(start, d.due), max(end, d.due)
	}
	// The worst delay comes first; of equal ones, that of the earliest message.
	byLateness := func(a, b delay) int {
		return cmp.Or(cmp.Compare(distance(b.late, 0), distance(a.late, 0)), cmp.Compare(a.due, b.due))
	}
	var all, first, last []int64
	var outliers []delay
	worst := delays[0]
	for _, d := range delays {
		all = append(all, d.late)
		if d.due < start+60*second {
			first = append(first, d.late)
		}
		if d.due > end-60*second {
			last = append(last, d.late)
		}
		if distance(d.late, 0) > tolerance {
			outliers = append(outliers, d)
		}
		if byLateness(d, worst) < 0 {
			worst = d
		}
	}
	drift := median(last) - median(first)
	ms := func(us int64) float64 { return float64(us) / 1000 }
	if len(outliers)*100 > len(delays) {
		slices.SortStableFunc(outliers, byLateness)
		for _, d := range outliers {
			device := d.message.conn.device
			c.failf("%s %s: %s ms", device.Name, rowText(device.rowsOf(d.message.want)), dec(ms(d.late)))
		}
	}
	if distance(drift, 0) > 10*millisecond {
		c.failf("lateness in the last minute differs from the first by %s ms", dec(ms(drift)))
	}
	onTime := percent(len(delays)-len(outliers), len(delays))
	c.Numbers = map[string]any{
		"messages":        len(delays),
		"on_time_percent": onTime,
		"median_ms":       ms(median(all)),
		"max_ms":          ms(worst.late),
		"drift_ms":        ms(drift),
	}
	c.summaryf("messages %s, on time (±50 ms) %s%% · lateness median %s ms, max %s ms, drift %s ms",
		num(len(delays)), dec(math.Floor(onTime*10)/10), dec(ms(median(all))), dec(ms(worst.late)), dec(ms(drift)))
}

// checkIdentity is check 4: does every connection have the client name, IP and
// MAC address of its owner in run.json?
func (r *run) checkIdentity(c *Check) {
	if c.blocked(r.framesErr, r.packetsErr) {
		return
	}
	// In run.json, no two hosts may have the same address or client name.
	taken := map[string]string{}
	clients := map[string]string{}
	register := func(h *host) {
		clients[h.Name] = h.Client
		for _, id := range [][2]string{{"IP", h.IP}, {"MAC", strings.ToLower(h.MAC)}, {"client name", h.Client}} {
			key := id[0] + " " + id[1]
			if other, ok := taken[key]; ok && id[1] != "" {
				c.failf("%s and %s have the same %s", other, h.Name, id[0])
			}
			taken[key] = h.Name
		}
	}
	r.Broker.Name = "broker"
	register(&r.Broker.host)
	for _, d := range r.Devices {
		register(&d.host)
	}
	for _, l := range r.Listeners {
		register(&l.host)
	}
	for _, m := range r.Machines {
		register(m)
	}

	// In the capture, only devices and listeners have a fixed client name.
	// Programs and external machines may use any.
	seen := map[string]bool{}
	for _, k := range r.conns {
		seen[k.name] = true
		switch k.role {
		case "":
			c.failf("connection %d: %s is not in run.json", k.n, k.ip)
		case "program":
			if k.opened > k.cmd.end+second {
				c.failf("%s connection %d: neither in the device's log nor made by a running program", k.name, k.n)
			}
		case "device", "listener":
			if k.connect == nil {
				c.failf("%s connection %d: no CONNECT seen", k.name, k.n)
			} else if k.connect.client != clients[k.name] {
				c.failf("%s connection %d: different client name", k.name, k.n)
			}
		}
	}
	for _, d := range r.Devices {
		if len(d.expected) > 0 && !seen[d.Name] {
			c.failf("%s never appeared on the network", d.Name)
		}
	}
	for _, pair := range slices.Sorted(maps.Keys(r.frames.mismatched)) {
		c.failf("%s: this IP does not belong to this MAC (frames: %s)", pair, num(r.frames.mismatched[pair]))
	}
	for _, address := range slices.Sorted(maps.Keys(r.frames.unknown)) {
		c.failf("%s is not in run.json (frames: %s)", address, num(r.frames.unknown[address]))
	}
	c.Numbers = map[string]any{
		"connections":       len(r.conns),
		"wrong":             c.problems,
		"unknown_addresses": len(r.frames.unknown),
	}
	c.summaryf("connections %s: identity errors %s, unknown addresses %s",
		num(len(r.conns)), num(c.problems-len(r.frames.unknown)), num(len(r.frames.unknown)))
}

// checkDelivery is check 5: was every publication acknowledged, and did every
// listener get its copy once?
func (r *run) checkDelivery(c *Check) {
	if c.blocked(r.packetsErr) {
		return
	}
	var confirmable, unconfirmed, copies, lost, surplus, excused, afterClose int
	// accounted reports whether a lost message has a known reason.
	accounted := func(d *device, p *outgoing) bool {
		switch {
		case r.lostToCommand(d, p):
			excused++
		case p.afterClose():
			afterClose++
		default:
			return false
		}
		return true
	}
	r.matchAcks()
	for _, d := range r.Devices {
		for _, p := range d.published.all() {
			if p.qos() == 0 || p.resent {
				continue
			}
			confirmable++
			if !p.acked && !accounted(d, p) {
				unconfirmed++
				c.failf("%s: no acknowledgement", p.describe(d))
			}
		}
	}
	for i, l := range r.Listeners {
		number := uint32(i + 1)
		for _, p := range r.copiesFor(l) {
			if p.original != nil {
				p.original.reached = number
			} else if r.willOf(p) == nil && !p.dup() && r.interference.at(p.at) == nil {
				surplus++
				c.failf("%s frame %d: a second copy, or one of unknown origin", l.Name, p.frame)
			}
		}
		from, to := r.listening(l)
		subscribed := map[string]bool{} // by topic
		for _, d := range r.Devices {
			for _, p := range d.published.all() {
				wanted, known := subscribed[p.topic]
				if !known {
					wanted = l.subscribes(p.topic)
					subscribed[p.topic] = wanted
				}
				if !wanted || p.resent {
					continue
				}
				if p.status && (p.at < from || p.at > to) && p.reached != number {
					continue // the listener was not subscribed at that time
				}
				copies++
				if p.reached != number && !accounted(d, p) {
					lost++
					c.failf("%s: %s did not receive it", p.describe(d), l.Name)
				}
			}
		}

		// The copies in the capture must be those in the log of the listener.
		received, err := r.received(l)
		if err != nil {
			c.skipf("cannot read the log of %s: %v", l.Name, err)
			continue
		}
		var sent []entry
		for i, p := range r.copiesFor(l) {
			sent = append(sent, entry{p.at, p.number, int32(i)})
		}
		logged, arrived := make([]bool, r.packets.n), make([]bool, len(received))
		match(sent, received, latest(tolerance, tcpTimeout), func(packet, line int) { logged[packet], arrived[line] = true, true })
		for i, p := range r.copiesFor(l) {
			if !logged[i] && !p.dup() {
				lost++
				c.failf("%s frame %d: copy is on the network, not in its log", l.Name, p.frame)
			}
		}
		for i, ok := range arrived {
			if !ok {
				surplus++
				c.failf("%s: message %d that it logged as received is not on the network", l.Name, i+1)
			}
		}
	}
	if confirmable+copies == 0 {
		c.skipf("no publication to acknowledge and no listener")
	}
	c.Numbers = map[string]any{
		"confirmable":        confirmable,
		"unconfirmed":        unconfirmed,
		"copies":             copies,
		"lost":               lost,
		"surplus":            surplus,
		"excused_by_command": excused,
		"after_close":        afterClose,
	}
	c.summaryf("publications to acknowledge %s, unacknowledged %s · copies to listeners %s: missing %s, extra %s · lost to a command %s",
		num(confirmable), num(unconfirmed), num(copies), num(lost), num(surplus), num(excused))
	if afterClose > 0 {
		c.Summary += fmt.Sprintf(" · sent on a connection the broker had closed: %s", num(afterClose))
	}
}

// received reads the messages in the log of a listener. A message that nobody has
// published gets a number that no text has.
func (r *run) received(l *listener) ([]entry, error) {
	var out []entry
	err := eachJSON(filepath.Join(r.dir, "listeners", l.Name, "log.jsonl"), func(n *logLine) {
		if n.Type != "received" {
			return
		}
		number := uint32(math.MaxUint32)
		if known := r.contents.find([]byte(n.Topic), []byte(n.Payload)); known != nil {
			number = known.number
		}
		out = append(out, entry{n.At, number, int32(len(out))})
	})
	return out, err
}

// matchAcks marks the publications that the broker acknowledged. A
// retransmission has the packet identifier of the first attempt, so an answer
// to either counts.
func (r *run) matchAcks() {
	type attempt struct {
		device *device
		id     uint16
	}
	open := map[attempt]*outgoing{}
	for _, p := range r.packets.all() {
		if p.conn.role != "device" {
			continue
		}
		this := attempt{p.conn.device, p.id}
		switch kind := p.kind(); {
		case kind == typePublish && p.up && p.qos() > 0 && !p.afterClose():
			if before := open[this]; before == nil || !p.dup() || before.payload != p.payload {
				open[this] = p.original
			}
		case (kind == typePuback || kind == typePubcomp) && !p.up && open[this] != nil:
			open[this].acked = true
			delete(open, this)
		}
	}
}

// listening returns the first and last moment at which a listener was subscribed.
func (r *run) listening(l *listener) (from, to int64) {
	from = math.MaxInt64
	for _, p := range r.packets.all() {
		if p.conn.role == "listener" && p.conn.name == l.Name {
			if p.kind() == typeSuback {
				from = min(from, p.at)
			}
			to = p.at
		}
	}
	return from, to
}

// lostToCommand reports whether a command accounts for a lost message: the
// device was cut off, the broker had closed the connection because of a cut, or
// an attack interfered with the network.
func (r *run) lostToCommand(d *device, p *outgoing) bool {
	return r.interference.at(p.at) != nil || slices.ContainsFunc(d.cuts, func(c *command) bool {
		return c.At-second <= p.at && p.at <= c.restored ||
			p.afterClose() && p.conn.opened <= c.At && c.At <= p.at && !p.conn.outlived(c)
	})
}

// subscribes reports whether one of the topic filters of the listener matches.
func (l *listener) subscribes(topic string) bool {
	return slices.ContainsFunc(l.Topics, func(filter string) bool {
		want, have := strings.Split(filter, "/"), strings.Split(topic, "/")
		for i, level := range want {
			if level == "#" {
				return true
			}
			if i >= len(have) || level != "+" && level != have[i] {
				return false
			}
		}
		return len(want) == len(have)
	})
}

// readingTimes returns the planned moments of the first and the last reading in
// a log line. There are several only if the gateway merges its groups.
func (r *run) readingTimes(d *device, l *logRow) (first, last int64, ok bool) {
	first = math.MaxInt64
	for g := range d.Messages {
		if p, found := d.readingOf(l, g); found {
			first, last, ok = min(first, r.due(d, p)), max(last, r.due(d, p)), true
		}
	}
	return first, last, ok
}

// otherReading reports whether a gateway with a timer can have sent the readings
// of a log line instead of the expected ones. A module or a pause must have been
// able to remove the expected reading, or a module to delay the one in the log or
// to add the field to it. The payload must be that of the readings in the log,
// unless a module may have changed them.
func (r *run) otherReading(d *device, l *logRow, want *message) bool {
	samePayload := slices.ContainsFunc(d.sourceMessages(l), func(m content) bool {
		return m.topic == l.topic && m.fits(l.payload)
	})
	rows := map[string]int{} // of the expected message
	for _, gr := range d.rowsOf(want) {
		rows[gr.group] = int(gr.row)
	}
	for g, group := range d.Messages {
		p, ok := d.readingOf(l, g)
		if !ok {
			continue
		}
		module := d.active(r.due(d, p), "run")
		samePayload = samePayload || module
		if row := rows[group.Name]; p.row != row && !module &&
			(p.row > row || !d.active(r.due(d, place{group: g, row: row}), "run", "pause")) {
			return false
		}
	}
	return d.Send.Every > 0 && samePayload
}

// active reports whether one of the given commands was running on a device at a
// moment. Programs do not count, because they do not affect the gateway.
func (d *device) active(at int64, verbs ...string) bool {
	return slices.ContainsFunc(d.commands, func(c *command) bool {
		return slices.Contains(verbs, c.verb) && c.kind != "program" && c.At-tolerance <= at && at <= c.end+tolerance
	})
}

// misplanned reports whether the planned moment in a log line is impossible: it
// is before that of the reading or, for a new reading sent on a beat of "set
// every=", after it (§4).
func (r *run) misplanned(d *device, l *logRow) bool {
	_, last, ok := r.readingTimes(d, l)
	if !ok || l.Cause == "status" {
		return false
	}
	beat := l.Cause == "tick" && d.Send.Every == 0 // otherwise it is the gateway's own timer
	return l.Due+millisecond < last || beat && l.Due-millisecond > last
}

// checkLog is check 7: do the logs of the devices and the capture match one to
// one?
func (r *run) checkLog(c *Check) {
	if c.blocked(r.packetsErr) {
		return
	}
	var lines, publications, unsent, unlogged, different, lost int
	for _, d := range r.Devices {
		if d.logErr != nil {
			c.skipf("cannot read the log of %s: %v", d.Name, d.logErr)
			continue
		}
		onNetwork := map[int32]bool{}
		for _, k := range r.conns {
			if k.role == "device" && k.name == d.Name {
				onNetwork[k.logNumber] = true
				if !k.logged {
					unlogged++
					c.failf("%s: connection %d is not in the log", d.Name, k.n)
				}
			}
		}
		for _, l := range d.log.all() {
			if l.Type == "connect" && !onNetwork[l.Conn] {
				unsent++
				c.failf("%s: connection %d of the log is not on the network", d.Name, l.Conn)
			}
			if l.Type != "message" {
				continue
			}
			lines++
			wrong := ""
			switch p := l.packet; {
			case p == nil && l.cmd != nil && l.Event == 0:
				lost++ // sent on a dead connection
			case p == nil:
				unsent++
				c.failf("%s: in the log, not on the network", l.describe(d))
			case p.qos() != l.QoS || p.retain() != l.Retain ||
				p.conn.logNumber != 0 && p.conn.logNumber != l.Conn && !p.dup():
				// A retransmission (dup) may go out on the next connection.
				wrong = "the log has another QoS, retain flag or connection"
			case p.want != nil && d.sameReadings(p.want, l) && distance(p.want.due, l.Due) > millisecond:
				wrong = "wrong planned time in the log"
			case p.want != nil && !d.sameReadings(p.want, l) && distance(p.want.due, l.Due) <= millisecond &&
				!r.otherReading(d, l, p.want):
				wrong = "wrong name or number of the reading in the log"
			case r.misplanned(d, l):
				wrong = "planned time does not fit the reading it carries"
			case l.Beat != 0 && !d.validBeat(l):
				wrong = "no \"set\" command has the beat given in the log"
			}
			if wrong != "" {
				different++
				c.failf("%s: %s", l.describe(d), wrong)
			}
		}
		for _, p := range d.published.all() {
			publications++
			if p.row == nil {
				unlogged++
				c.failf("%s: on the network, not in the log", p.describe(d))
			}
		}
	}
	c.Numbers = map[string]any{
		"lines":           lines,
		"publications":    publications,
		"not_on_network":  unsent,
		"not_in_log":      unlogged,
		"different":       different,
		"lost_to_command": lost,
	}
	c.summaryf("log lines %s, publications %s: not on the network %s, not in the log %s, contradicting %s · lost to a command %s",
		num(lines), num(publications), num(unsent), num(unlogged), num(different), num(lost))
}
