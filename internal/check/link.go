// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"cmp"
	"iter"
	"math"
	"slices"
	"sort"
)

// Times are in microseconds.
const (
	millisecond = int64(1000)
	second      = 1000 * millisecond

	tolerance   = 50 * millisecond  // on time (§8.3)
	lateLimit   = 250 * millisecond // late: this much above the usual delay (§7)
	attackTail  = 10 * second       // how long an attack still counts after its end (§7, rule 5)
	cutTail     = 60 * second       // how long a cut still counts after its end (§7, rule 4)
	copyTimeout = 5 * second        // an original older than this has lost its copy (§7, rule 3)
	matchWindow = 10 * second       // longest delay at which a publication still matches an expected message
	dialTimeout = 20 * second       // longest time between a connection and its log line (§8.7)
	tcpTimeout  = 15 * 60 * second  // roughly how long TCP retransmits
)

// conn is one TCP connection that carried MQTT.
type conn struct {
	n        int          // its place in the capture, from 1
	ip, port string       // of the client
	opened   int64        // time of its first frame
	lastUse  int64        // time of the last packet before the broker closed it
	connect  *connectData // nil if no CONNECT was seen
	accepted bool         // the broker sent a positive CONNACK
	closed   uint32       // the frame in which the broker closed it, 0 for never

	role         string      // device, listener, program or machine; "" for an unknown address
	name         string      // the owner of the address
	device       *device     // for role device
	logged       bool        // the log of the device has a line for it
	logNumber    int32       // its number in that log, 0 for a failed attempt
	cmd          *command    // for role program or machine: the command that started it
	cuts         []*command  // the cuts after which it was opened
	measurements int         // publications without status messages and retransmissions
	published    []*outgoing // only for a device with a connection per message
}

// link connects source, logs and capture: it finds the owner of every
// connection, and the log line and the expected message of every publication.
func (r *run) link() {
	r.identify()
	for _, d := range r.Devices {
		r.expect(d)
		d.matchLog()
		r.explain(d)
		r.matchExpected(d)
	}
	r.matchCopies()
}

// identify assigns every connection to the owner of its address. The
// connections in the log of a device are its own; others from the same address
// belong to a program in its container.
func (r *run) identify() {
	type owner struct{ role, name string }
	owners := map[string]owner{}
	devices := map[string]*device{}
	for _, d := range r.Devices {
		owners[d.IP], devices[d.Name] = owner{"program", d.Name}, d
	}
	for _, l := range r.Listeners {
		owners[l.IP] = owner{"listener", l.Name}
	}
	for _, m := range r.Machines {
		owners[m.IP] = owner{"machine", m.Name}
	}
	// Ports are reused within seconds, and on a slow link a connection reaches
	// the capture well after its log line. So every line is matched with a
	// different connection, the nearest in time.
	numbers := numbering[string]{}
	var conns, lines []entry
	var attempts []*logRow
	for i, k := range r.conns {
		k.role, k.name = owners[k.ip].role, owners[k.ip].name
		conns = append(conns, entry{k.opened, numbers.of(k.ip + ":" + k.port), int32(i)})
	}
	for _, d := range r.Devices {
		for _, l := range d.log.all() {
			if l.Type == "connect" || l.Type == "connect-failed" {
				lines = append(lines, entry{l.At, numbers.of(l.Local), int32(len(attempts))})
				attempts = append(attempts, l)
			}
		}
	}
	match(conns, lines, nearest(dialTimeout), func(conn, line int) {
		if k := r.conns[conn]; k.role == "program" { // the address is that of a device
			k.role, k.logNumber, k.logged = "device", attempts[line].Conn, true
		}
	})
	for _, k := range r.conns {
		if k.role == "program" || k.role == "machine" {
			k.cmd = r.started(k.name, k.opened)
		}
		if k.role == "program" && k.cmd == nil {
			k.role = "device" // no program has run there yet: its own, but not in its log
		}
		if k.cmd != nil {
			k.cmd.hasTraffic = true
		}
		if k.role == "device" {
			k.device = devices[k.name]
		}
	}
	r.interference = newTimeline(r.commands, func(c *command) bool { return c.hasTraffic && c.class() != clean })

	for _, p := range r.packets.all() {
		if p.kind() != typePublish || !p.up {
			continue
		}
		k, d := p.conn, p.conn.device
		if d == nil {
			p.original = r.foreign.add(outgoing{packet: p})
			continue
		}
		status := d.Status.Enabled && p.topic == d.Status.Topic && (p.payload == d.Status.Online || p.payload == d.Status.Offline)
		p.original = d.published.add(outgoing{packet: p, status: status})
		if !status && !p.dup() {
			k.measurements++
		}
		if d.MQTT.Connection == "per-message" {
			k.published = append(k.published, p.original)
		}
	}
}

func distance(a, b int64) int64 { return max(a-b, b-a) }

// started returns the program that was started last on a host before a moment.
// Modules do not count: they run inside the device and open no connections.
func (r *run) started(name string, at int64) *command {
	var last *command
	for _, c := range r.commands {
		if c.Device == name && c.verb == "run" && c.kind != "module" && c.At <= at && (last == nil || c.At >= last.At) {
			last = c
		}
	}
	return last
}

// matchLog matches the publications of a device with the lines of its log.
func (d *device) matchLog() {
	var first, resent, afterClose []*outgoing
	for _, p := range d.published.all() {
		switch {
		case p.afterClose():
			afterClose = append(afterClose, p)
		case p.dup():
			resent = append(resent, p)
		default:
			first = append(first, p)
		}
	}
	entries := func(list []*outgoing) []entry {
		out := make([]entry, len(list))
		for i, p := range list {
			out[i] = entry{p.at, p.number, int32(i)}
		}
		return out
	}
	lines := func(open bool) []entry { // all, or those without a packet
		var out []entry
		for i, l := range d.log.all() {
			if l.Type == "message" && !(open && l.packet != nil) {
				out = append(out, entry{l.At, l.number, int32(i)})
			}
		}
		return out
	}
	tie := func(list []*outgoing) func(line, i int) {
		return func(line, i int) { l, p := d.log.at(line), list[i]; l.packet, p.row = p, l }
	}
	rule := latest(tolerance, tcpTimeout)
	match(lines(false), entries(first), rule, tie(first))
	if len(resent)+len(afterClose) == 0 {
		return
	}

	// A retransmission only counts if the first attempt is not in the capture.
	match(lines(true), entries(resent), rule, tie(resent))
	// What is sent after the broker closed the connection can be older than
	// messages on a newer one. It belongs to the first open line of its
	// connection.
	type onConn struct {
		conn int32
		text uint32
	}
	numbers := numbering[onConn]{}
	late, open := entries(afterClose), lines(true)
	for i := range late {
		late[i].text = numbers.of(onConn{afterClose[i].conn.logNumber, late[i].text})
	}
	for i := range open {
		open[i].text = numbers.of(onConn{d.log.at(int(open[i].index)).Conn, open[i].text})
	}
	match(open, late, inOrder(tcpTimeout), tie(afterClose))

	rest := slices.DeleteFunc(slices.Concat(resent, afterClose), func(p *outgoing) bool { return p.row != nil })
	match(lines(false), entries(rest), rule, func(line, i int) { rest[i].row, rest[i].resent = d.log.at(line), true })
}

// explain finds the command behind every log line that departs from the rule,
// and the usual delay of the device.
func (r *run) explain(d *device) {
	for _, c := range d.commands {
		if c.verb == "cut" {
			d.cuts = append(d.cuts, c)
			r.findReconnect(d, c)
		}
	}
	for _, l := range d.log.all() {
		if l.Type != "message" && l.Type != "withheld" {
			continue
		}
		if l.Event != 0 {
			for _, c := range d.commands {
				// The number alone is no proof: the command must have been given to
				// this device, and earlier.
				if c.Event == l.Event && c.At <= l.At+second {
					l.cmd = c
				}
			}
		}
		// The device need not know why it was offline. A message that it
		// withheld then, or that never reached the network, is attributed to
		// the cut or the attack of that time.
		if l.Event == 0 && (l.Reason == "offline" || l.Type == "message" && l.packet == nil) {
			l.cmd = r.interference.at(l.At)
			for _, c := range d.cuts {
				if c.At-second <= l.At && l.At <= c.restored {
					l.cmd = c
				}
			}
		}
	}

	// The usual delay is the 95th percentile of the calm messages (§7).
	var calm []int64
	for _, p := range d.published.all() {
		if p.row != nil && p.row.Due > 0 && p.row.Event == 0 && !p.resent && r.attacks.at(p.at) == nil &&
			!slices.ContainsFunc(d.cuts, func(c *command) bool { return c.covers(p.row.Due) }) {
			calm = append(calm, p.at-p.row.ready())
		}
	}
	if n := len(calm); n > 0 {
		slices.Sort(calm)
		d.usualDelay = max(0, calm[95*(n-1)/100])
	}
}

// findReconnect finds the reconnection after a cut (§7, rule 4): the first
// connection that succeeds, and the failed attempts before it.
func (r *run) findReconnect(d *device, c *command) {
	c.restored = math.MaxInt64 // the device may never come back
	for _, k := range r.conns {
		if k.device != d {
			continue
		}
		if k.opened > c.At {
			k.cuts = append(k.cuts, c)
			if k.accepted {
				c.restored = min(c.restored, max(k.opened, c.end))
				return
			}
		} else if k.outlived(c) {
			c.restored = c.end
		}
	}
}

// outlived reports whether a connection was still in use after a cut.
func (k *conn) outlived(c *command) bool { return k.lastUse > c.end }

// covers reports whether a message due at the given moment can have been held
// up by the cut (§7, rule 4).
func (c *command) covers(due int64) bool { return due >= c.At-second && due <= c.end+cutTail }

// delays reports whether the cut held a message up for longer than limit.
func (c *command) delays(p *outgoing, limit int64) bool {
	return p.row != nil && p.row.Due > 0 && c.covers(p.row.Due) && p.at <= c.end+cutTail && p.at-p.row.ready() > limit
}

// ready is the moment at which a message could leave: when it was due or, if
// its reading waited for a beat of "set every=", at that beat (§7).
func (l *logRow) ready() int64 { return max(l.Due, l.Beat) }

// delayedByModule reports whether a module delayed a message: the log says so,
// and it left later than it could. Its planned moment stays the same.
func (l *logRow) delayedByModule() bool { return l.Effect == "delayed" && l.At-l.ready() > tolerance }

// validBeat reports whether the beat in a log line belongs to a "set every=" of
// the device, whose beats count from the moment of the command (§4). Otherwise
// any delay could be explained by a beat.
func (d *device) validBeat(l *logRow) bool {
	return l.Beat <= l.At+millisecond && slices.ContainsFunc(d.commands, func(c *command) bool {
		return c.verb == "set" && c.At-tolerance <= l.Beat && l.Beat <= c.end+tolerance &&
			(c.every == 0 || (l.Beat-c.At+tolerance)%c.every <= 2*tolerance)
	})
}

// sentAt returns the moment at which a publication left its device. With a
// configured link the capture shows it later, so there the log counts (§8.3).
func (d *device) sentAt(p *outgoing) int64 {
	if p.row == nil {
		return p.at
	}
	for _, v := range d.Link {
		if v != nil && v != 0.0 && v != "" && v != false {
			return p.row.At
		}
	}
	return p.at
}

// matchExpected matches the publications with the expected messages. It uses
// the log for three things only: to leave out what a command changed or withheld,
// to identify the reading of a message that a command may have delayed, and to
// tell which of two groups sent a message if a command touched that of the other.
func (r *run) matchExpected(d *device) {
	tie := func(m *message, p *outgoing) { m.packet, p.want = p, m }
	// touchedDouble reports whether another group had the same message to send at
	// the same moment, and a command changed or withheld it.
	touchedDouble := func(m *message) bool {
		return slices.ContainsFunc(d.dueAt(m.due), func(o message) bool {
			return o.group != m.group && o.content == m.content && o.explained
		})
	}
	for _, l := range d.log.all() {
		if l.cmd == nil {
			continue
		}
		for _, m := range d.expectedAt(l) {
			m.explained = true
		}
		if l.Effect != "repeated" { // a repeat does not replace the message of its reading
			for _, m := range r.expectedWith(d, l) {
				m.explained = true
			}
		}
	}

	var free []*outgoing
	for _, p := range d.published.all() {
		if p.status || p.resent || p.row != nil && p.row.cmd != nil {
			continue
		}
		p.free = true
		free = append(free, p)
		if p.row == nil {
			continue
		}
		// The planned moment comes first: after a command, a gateway with a timer
		// can send the reading of one message in place of another.
		delayed := r.mayBeDelayed(p)
		for _, m := range d.expectedAt(p.row) {
			if p.want == nil && m.packet == nil && m.fits(p.payload) && (delayed || touchedDouble(m)) {
				tie(m, p)
			}
		}
		if !delayed {
			continue
		}
		for _, m := range r.expectedWith(d, p.row) {
			if p.want == nil && m.packet == nil && m.topic == p.topic && m.fits(p.payload) {
				tie(m, p)
			}
		}
	}
	pairUp := func(rule pairing, all bool) {
		var messages, packets []entry
		for i := range d.expected {
			if m := &d.expected[i]; m.packet == nil && (all || !m.explained) {
				messages = append(messages, entry{m.due, m.number, int32(i)})
			}
		}
		for i, p := range free {
			if p.want == nil {
				packets = append(packets, entry{d.sentAt(p), d.lookupContent(p).number, int32(i)})
			}
		}
		match(messages, packets, rule, func(m, p int) { tie(&d.expected[m], free[p]) })
	}
	// First match what is roughly on time; check 3 judges the exact timing. A
	// message that is later than that must not match an expected one that a
	// command already accounts for.
	pairUp(latest(lateLimit, lateLimit), true)
	pairUp(latest(0, matchWindow), false)
}

// mayBeDelayed reports whether a command can be the reason for the timing of a
// message (§8.3): one given to its device, or an attack with traffic of its own.
func (r *run) mayBeDelayed(p *outgoing) bool {
	return r.interference.at(p.at) != nil || p.conn.device.mayDelay(p)
}

// mayDelay reports whether a command given to the device can have held a message up:
// a cut, or "set every=", under which readings wait for a beat. What is sent on a
// closed connection has been waiting as well.
func (d *device) mayDelay(p *outgoing) bool {
	return p.afterClose() ||
		slices.ContainsFunc(d.cuts, func(c *command) bool { return c.delays(p, tolerance) }) ||
		p.row != nil && slices.ContainsFunc(d.commands, func(c *command) bool {
			return c.verb == "set" && c.At-tolerance <= p.row.Due && p.row.Due <= c.end
		})
}

// underOwnCommand reports whether a command given to the device itself was active
// when it sent a message, had ended less than attackTail ago, or held the message up.
func (d *device) underOwnCommand(p *outgoing) bool {
	return d.mayDelay(p) || slices.ContainsFunc(d.commands, func(c *command) bool {
		return c.At <= p.at && p.at <= c.end+attackTail
	})
}

// dueAt returns the expected messages with a planned moment.
func (d *device) dueAt(due int64) []message {
	from := sort.Search(len(d.expected), func(i int) bool { return d.expected[i].due >= due })
	to := from
	for to < len(d.expected) && d.expected[to].due == due {
		to++
	}
	return d.expected[from:to]
}

// expectedAt returns the expected messages with the moment, group and topic of a
// log line: what the device would have sent there without any command.
func (d *device) expectedAt(l *logRow) []*message {
	var out []*message
	for due := l.Due - 1; due <= l.Due+1; due++ { // ±1 for rounding
		messages := d.dueAt(due)
		for i := range messages {
			if m := &messages[i]; d.groupOf(m) == l.Group && m.topic == l.topic {
				out = append(out, m)
			}
		}
	}
	return out
}

// expectedWith returns the expected messages with the readings of a log line. Their
// planned moment follows from the readings.
func (r *run) expectedWith(d *device, l *logRow) []*message {
	_, due, ok := r.readingTimes(d, l)
	if !ok {
		return nil
	}
	if d.Send.Every > 0 {
		due = r.tick(d, due)
	}
	var out []*message
	messages := d.dueAt(due)
	for i := range messages {
		if m := &messages[i]; d.sameReadings(m, l) {
			out = append(out, m)
		}
	}
	return out
}

// matchCopies finds the original of each copy that the broker sent to a
// listener (§7, rule 3). A message that the broker never read takes no place in
// the queue. Copies of retained messages may be much later than their original.
func (r *run) matchCopies() {
	var all, retained []entry
	for i, p := range r.packets.all() {
		if p.kind() == typePublish && p.up && !p.afterClose() {
			e := entry{p.at, p.number, int32(i)}
			all = append(all, e)
			if p.retain() {
				retained = append(retained, e)
			}
		}
	}
	tie := func(original, repeat int) { r.packets.at(repeat).original = r.packets.at(original).original }
	for _, l := range r.Listeners {
		var live, stored []entry
		for i, p := range r.copiesFor(l) {
			if e := (entry{p.at, p.number, int32(i)}); p.retain() {
				stored = append(stored, e)
			} else {
				live = append(live, e)
			}
		}
		match(all, live, inOrder(copyTimeout), tie)
		match(retained, stored, latest(0, math.MaxInt64), tie)
	}
}

// copiesFor returns the publications that the broker sent to a listener, with their
// indexes in r.packets.
func (r *run) copiesFor(l *listener) iter.Seq2[int, *packet] {
	return func(yield func(int, *packet) bool) {
		for i, p := range r.packets.all() {
			if p.kind() == typePublish && !p.up && p.conn.role == "listener" && p.conn.name == l.Name && !yield(i, p) {
				return
			}
		}
	}
}

// entry is a cause or an effect: its time, the number of its text, and its index
// in the list of the caller.
type entry struct {
	at    int64
	text  uint32
	index int32
}

// numbering numbers texts in the order in which they appear.
type numbering[K comparable] map[K]uint32

func (n numbering[K]) of(text K) uint32 {
	number, ok := n[text]
	if !ok {
		number = uint32(len(n))
		n[text] = number
	}
	return number
}

// match pairs causes with effects and calls tie with the indexes of each pair. Only
// entries with the same text can belong together; among these, the pairing rule
// decides by time. match sorts both lists.
func match(causes, effects []entry, rule pairing, tie func(cause, effect int)) {
	if len(effects) == 0 {
		return
	}
	for _, list := range [][]entry{causes, effects} {
		slices.SortFunc(list, func(a, b entry) int {
			if a.text != b.text {
				return cmp.Compare(a.text, b.text)
			}
			if a.at != b.at {
				return cmp.Compare(a.at, b.at)
			}
			return cmp.Compare(a.index, b.index)
		})
	}
	// next cuts the entries with the given text off a sorted list.
	next := func(list *[]entry, text uint32) (same []entry) {
		from := 0
		for from < len(*list) && (*list)[from].text < text {
			from++
		}
		to := from
		for to < len(*list) && (*list)[to].text == text {
			to++
		}
		same, *list = (*list)[from:to], (*list)[to:]
		return same
	}
	for len(effects) > 0 {
		text := effects[0].text
		got, want := next(&effects, text), next(&causes, text)
		for i, j := range rule(want, got) {
			if j >= 0 {
				tie(int(want[j].index), int(got[i].index))
			}
		}
	}
}

// pairing returns for every entry of got the index of its cause in want, or -1.
// All entries have the same text, and both lists are in order of time.
type pairing func(want, got []entry) []int

// latest lets each arrival claim the latest cause that is still open, so that
// one lost message does not shift all the pairs after it. The claimed causes
// are then reassigned in order, because messages do not overtake each other on
// a connection. If there are as many arrivals as causes, all within the limits,
// they are paired one to one.
func latest(maxEarly, maxDelay int64) pairing {
	return func(want, got []entry) []int {
		claims := make([]int, len(got))
		complete := len(want) == len(got)
		for i := 0; complete && i < len(got); i++ {
			claims[i] = i
			complete = want[i].at-got[i].at <= maxEarly && got[i].at-want[i].at <= maxDelay
		}
		if complete {
			return claims
		}
		var claimed, open []int
		next := 0
		for i, g := range got {
			for ; next < len(want) && want[next].at <= g.at; next++ {
				open = append(open, next)
			}
			claims[i] = -1
			if n := len(open); n > 0 && g.at-want[open[n-1]].at <= maxDelay {
				claims[i], open = open[n-1], open[:n-1]
			} else if next < len(want) && want[next].at-g.at <= maxEarly {
				claims[i] = next
				next++
			}
			if claims[i] >= 0 {
				claimed = append(claimed, claims[i])
			}
		}
		slices.Sort(claimed)
		for i := range claims {
			if claims[i] >= 0 {
				claims[i], claimed = claimed[0], claimed[1:]
			}
		}
		return claims
	}
}

// nearest pairs the closest entries first. Pairs never cross.
func nearest(limit int64) pairing {
	return func(want, got []entry) []int {
		type candidate struct {
			i, j int
			gap  int64
		}
		var candidates []candidate
		claims := make([]int, len(got))
		for i, g := range got {
			claims[i] = -1
			for j, w := range want {
				if gap := distance(g.at, w.at); gap <= limit {
					candidates = append(candidates, candidate{i, j, gap})
				}
			}
		}
		slices.SortStableFunc(candidates, func(a, b candidate) int { return cmp.Compare(a.gap, b.gap) })
		for _, c := range candidates {
			free := claims[c.i] < 0
			for i, j := range claims {
				if j >= 0 && i != c.i && (i < c.i) != (j < c.j) || j == c.j {
					free = false
				}
			}
			if free {
				claims[c.i] = c.j
			}
		}
		return claims
	}
}

// inOrder pairs the entries in order. A cause older than limit is skipped,
// because its effect was lost.
func inOrder(limit int64) pairing {
	return func(want, got []entry) []int {
		claims := make([]int, len(got))
		next := 0
		for i, g := range got {
			for next < len(want) && g.at-want[next].at > limit {
				next++
			}
			claims[i] = -1
			if next < len(want) && want[next].at <= g.at {
				claims[i] = next
				next++
			}
		}
		return claims
	}
}

// median returns the median of a non-empty list.
func median(v []int64) int64 {
	v = slices.Clone(v)
	slices.Sort(v)
	return v[len(v)/2]
}
