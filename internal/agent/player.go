// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agent contains what runs inside the containers: the device replaying
// its recording, the listener, and plugged-in programs.
package agent

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/gate"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Line is one line of the device log (docs/formats.md §5). Package export
// derives the labels from it.
type Line struct {
	Type string `json:"type"`
	AtUS int64  `json:"at_us"`

	// message, withheld
	N        int            `json:"n,omitempty"`
	Conn     int            `json:"conn,omitempty"`
	Group    string         `json:"group,omitempty"`
	Row      *int           `json:"row,omitempty"`
	Rows     map[string]int `json:"rows,omitempty"`
	TUS      *int64         `json:"t_us,omitempty"`
	DueUS    int64          `json:"due_us,omitempty"`
	BeatUS   int64          `json:"beat_us,omitempty"` // the beat of "set every=" a new reading waited for
	Topic    string         `json:"topic,omitempty"`
	QoS      int            `json:"qos,omitempty"`
	Retain   bool           `json:"retain,omitempty"`
	Payload  *string        `json:"payload,omitempty"`
	Cause    string         `json:"cause,omitempty"`
	Original string         `json:"original,omitempty"`
	Changed  []string       `json:"changed,omitempty"`
	Event    int            `json:"event,omitempty"`
	Effect   string         `json:"effect,omitempty"`
	Module   string         `json:"module,omitempty"`
	Strength float64        `json:"strength,omitempty"`
	Reason   string         `json:"reason,omitempty"`

	// connect, disconnect, command, bye, note
	Client  string `json:"client,omitempty"`
	Local   string `json:"local,omitempty"`
	Text    string `json:"text,omitempty"`
	Kind    string `json:"kind,omitempty"` // of a run command: module or program
	As      string `json:"as,omitempty"`
	Sent    int    `json:"sent,omitempty"`
	Acked   int    `json:"acked,omitempty"`
	Unacked int    `json:"unacked,omitempty"`
}

// Planned returns the moment the message had to leave the device.
func (l *Line) Planned() int64 { return max(l.DueUS, l.BeatUS) }

// Outgoing is a message for the MQTT client, with its log line.
type Outgoing struct {
	Topic, Payload string
	QoS            byte
	Retain         bool
	Line           *Line
}

// Sink receives the messages and log lines of a Player.
type Sink interface {
	Send(Outgoing) // must not block
	Log(Line)
}

// Player decides what a device sends and when. It has no goroutines and never
// sleeps: the caller waits until the moment returned by Next and calls Step.
// This way events are handled in the order of their planned time.
//
// Moments are microseconds of real time since the start of the run.
type Player struct {
	dev    *config.DeviceSpec
	speed  float64
	start  int64 // start of the run, Unix time in µs
	sink   Sink
	writer *gate.Writer
	info   map[string]map[string]device.Field // group -> field -> description for plugged-in code
	read   func() (*source.Reading, error)    // next reading of the recording; nil at the end
	now    func() time.Time
	online bool

	next         *source.Reading
	tick         int64               // next moment of the gateway's timer
	gateways     [real + 1]*gateway  // by rank
	answers      map[string][]output // of the real gateway's modules to the current reading
	calls        map[int]int         // event -> calls of its module for the current reading
	commands     map[int]Command
	endedAt      map[int]time.Time        // event -> end of the command, wall clock
	classes      [real + 1]class          // rank -> what its commands have in common
	sentSinceEnd bool                     // a message was sent after the last command ended
	diverged     [real]bool               // twins whose state may differ from the real gateway's
	ends         []end                    // scheduled ends of commands
	cuts         []int                    // events of all cut commands
	cutEvent     int                      // the cut behind the current loss of connection; 0 if there is none
	pending      map[packetID]gate.Packet // normal messages the real gateway has not sent yet
	heldPending  map[packetID]gate.Packet // the same, while a module holds their reading back
	matched      map[packetID]gate.Packet // normal messages already sent, for further copies of their readings
	reasons      map[packetID]withheld
	limit        int // number of entries at which forget cleans matched, reasons and unmatched
	buffer       []Outgoing
	sent         int
	LastText     string // for `mqttweaver ps`
}

// packetID identifies a normal message by planned moment, packet key and row;
// two readings can have the same moment. For a whole reading, key is its group.
type packetID struct {
	due int64
	key string
	row int
}

type end struct {
	at int64
	c  Command
}

// class sums up the commands of a class.
type class struct {
	last    int   // event of the last one
	active  int   // number of those that have not ended
	settled int64 // moment at which the after-effects of the others are over
}

// Command is an instruction from the control socket.
type Command struct {
	Event    int               `json:"event"`
	Do       string            `json:"do"` // set, pause, resume, run, cut, stop
	Text     string            `json:"text"`
	As       string            `json:"as"` // attack, fault, normal
	Args     map[string]string `json:"args"`
	Name     string            `json:"name"` // module or program
	Strength float64           `json:"strength"`
	ForUS    int64             `json:"for_us"`
}

func NewPlayer(dev *config.DeviceSpec, speed float64, start int64, read func() (*source.Reading, error), sink Sink) (*Player, error) {
	p := &Player{
		dev:         dev,
		speed:       speed,
		start:       start,
		sink:        sink,
		read:        read,
		writer:      gate.NewWriter(dev),
		now:         time.Now,
		tick:        math.MaxInt64,
		info:        map[string]map[string]device.Field{},
		answers:     map[string][]output{},
		calls:       map[int]int{},
		commands:    map[int]Command{},
		endedAt:     map[int]time.Time{},
		pending:     map[packetID]gate.Packet{},
		heldPending: map[packetID]gate.Packet{},
		matched:     map[packetID]gate.Packet{},
		reasons:     map[packetID]withheld{},
	}
	for _, m := range dev.Messages {
		p.info[m.Name] = map[string]device.Field{}
		for _, f := range m.Fields {
			p.info[m.Name][f.Name] = device.Field{Unit: f.Unit, Decimals: f.Decimals, Usual: f.Usual, Limits: f.Limits}
		}
	}
	for i := range p.gateways {
		g, err := p.newGateway(i)
		if err != nil {
			return nil, err
		}
		p.gateways[i] = g
	}
	if name := dev.Behaviour; name != "" {
		var copies [2]device.Behaviour
		for i := range copies {
			copies[i], _ = device.NewBehaviour(name)
		}
		if p.nondeterministic(func(i int, r source.Reading) string { return fmt.Sprint(copies[i].Send(p.deviceReading(r))) }) {
			return nil, fmt.Errorf("behaviour %s gives different answers to the same reading; a behaviour must be deterministic", name)
		}
	}
	if dev.Send.EveryUS > 0 {
		p.tick = dev.TickPhaseUS
	}
	return p, p.advance()
}

// fields returns a copy, because plugged-in code may modify it.
func (p *Player) fields(group string) map[string]device.Field {
	m := make(map[string]device.Field, len(p.info[group]))
	for k, f := range p.info[group] {
		m[k] = f
	}
	return m
}

// deviceReading converts a reading for a behaviour.
func (p *Player) deviceReading(r source.Reading) device.Reading {
	return device.Reading{Group: r.Group, Row: r.Row, Values: numbers(r.V), Fields: p.fields(r.Group)}
}

func (p *Player) advance() (err error) {
	if p.next, err = p.read(); p.next != nil {
		for i := range p.next.V {
			p.next.V[i].Was = p.next.V[i].Text
		}
	}
	return err
}

func (p *Player) due(t int64) int64 { return int64(math.Round(float64(t) / p.speed)) }

// Next returns the planned moment of the next event.
func (p *Player) Next() int64 {
	at := p.tick
	if p.next != nil {
		at = min(at, p.due(p.next.T))
	}
	for _, g := range p.gateways {
		at = min(at, g.next())
	}
	for _, e := range p.ends {
		at = min(at, e.at)
	}
	return at
}

// Step handles the next event. At the same moment readings come before timers,
// so that a timer sends the newest value, and the twins come before the real
// gateway, so that its messages can be compared with theirs.
func (p *Player) Step() error {
	at := p.Next()
	defer func() {
		p.logWithheld(at)
		if p.Next() > at { // all gateways have handled this moment
			p.rejoin(at)
			p.forget()
		}
	}()
	if p.next != nil && p.due(p.next.T) == at {
		r := *p.next
		if err := p.advance(); err != nil {
			return err
		}
		clear(p.answers)
		clear(p.calls)
		var outs [real + 1][]output
		var by [real + 1]int
		for i := real; i >= 0; i-- { // the real gateway first: twins use the answers of its modules
			outs[i], by[i] = p.gateways[i].filter(r, at)
		}
		for i, g := range p.gateways {
			g.dispatch(r, outs[i], by[i], at)
		}
		return nil
	}
	if p.tick == at {
		p.tick += p.dev.Send.EveryUS
		for _, g := range p.gateways {
			g.tick(at)
		}
		return nil
	}
	for _, g := range p.gateways {
		if g.next() == at {
			g.step(at)
			return nil
		}
	}
	for i, e := range p.ends {
		if e.at == at {
			p.ends = append(p.ends[:i:i], p.ends[i+1:]...)
			p.finish(e.c, at)
			return nil
		}
	}
	return nil
}

// match returns the normal message that corresponds to x and marks it as sent.
// Later copies of the same reading get the same normal message as the first.
func (p *Player) match(due int64, x gate.Packet) (orig gate.Packet, known bool) {
	id := packetID{due, x.Key(), x.Row}
	if found, ok := findPacket(p.pending, id); ok {
		orig = p.pending[found]
		p.matched[found] = orig
		delete(p.pending, found)
		delete(p.reasons, found)
		return orig, true
	}
	found, ok := findPacket(p.matched, id)
	return p.matched[found], ok
}

// findPacket looks for the message of the same reading, or else for one with
// the same moment and key.
func findPacket(in map[packetID]gate.Packet, id packetID) (best packetID, ok bool) {
	if _, ok = in[id]; ok {
		return id, true
	}
	for other := range in {
		if other.due == id.due && other.key == id.key && (!ok || other.row < best.row) {
			best, ok = other, true
		}
	}
	return best, ok
}

// publish sends a message of the real gateway and logs the command behind it.
func (p *Player) publish(x gate.Packet, due int64, cause string, beat int) {
	orig, known := p.match(due, x)
	if !p.online && p.dev.MQTT.BufferUS == 0 {
		p.sink.Log(p.withheldLine(x, due, "offline", p.cutEvent))
		return
	}
	id, class := message{due, signature(due, x)}, 0
	for i := real; i > 0; i-- {
		if twin := p.gateways[i-1]; twin.unmatched[id] == 0 {
			class = max(class, i)
		} else if twin.unmatched[id]--; twin.unmatched[id] == 0 {
			delete(twin.unmatched, id)
		}
	}
	l := &Line{Type: "message", Group: x.Group, Rows: x.Rows, TUS: &x.T, DueUS: p.start + due,
		QoS: p.dev.MQTT.QoS, Retain: p.dev.MQTT.Retain, Cause: cause}
	if x.Rows == nil {
		l.Row = &x.Row
	}
	if beat != 0 && cause == "tick" {
		l.BeatUS = p.start + p.gateways[real].at
	}
	if class > 0 {
		c := p.commands[p.eventFor(class, x, beat)]
		l.Event, l.Changed = c.Event, changedFields(x)
		if known {
			l.Changed = diffFields(orig, x)
		}
		if c.Do == "run" {
			l.Module, l.Strength = c.Name, c.Strength
		}
		touched := beat == c.Event || slices.Contains(x.By, c.Event) || p.gateways[real].lostTo(x, c.Event)
		switch {
		case !touched && !p.endedAt[c.Event].IsZero():
			l.Effect = "after"
		case x.Held != nil && x.Held.Due == due:
			l.Effect = "delayed"
		case cause == "repeat":
			l.Effect = "repeated"
		case len(l.Changed) > 0:
			l.Effect = "changed"
		default:
			l.Effect = "added"
		}
		if known && !equalValues(orig.V, x.V) {
			l.Original = p.writer.Payload(orig, p.now())
		}
	}
	p.sentSinceEnd = true
	p.send(x, l)
}

// eventFor returns the command of a class that is behind a message: the last
// one that touched it, or else the last one that changed the gateway's state.
func (p *Player) eventFor(class int, x gate.Packet, beat int) int {
	by := x.By
	if beat != 0 {
		by = append(by[:len(by):len(by)], beat)
	}
	for i := len(by) - 1; i >= 0; i-- {
		if rank(p.commands[by[i]].As) == class {
			return by[i]
		}
	}
	return cmp.Or(p.gateways[real].lastEvent[class], p.classes[class].last)
}

// holdPending sets the normal messages of a held reading aside until releasePending.
func (p *Player) holdPending(r source.Reading, due int64) {
	movePackets(p.pending, p.heldPending, r, due)
}

func (p *Player) releasePending(r source.Reading, due int64) {
	movePackets(p.heldPending, p.pending, r, due)
}

func movePackets(from, to map[packetID]gate.Packet, r source.Reading, due int64) {
	one := func(key string) {
		id := packetID{due, key, r.Row}
		if x, ok := from[id]; ok {
			to[id] = x
			delete(from, id)
		}
	}
	one(r.Group)
	for _, v := range r.V {
		one(r.Group + "/" + v.Field)
	}
}

// logWithheld logs the normal messages due by at that the real gateway will not
// send. Every normal message has to appear in the log, sent or withheld.
func (p *Player) logWithheld(at int64) {
	var unsent []packetID
	g := p.gateways[real]
	for id := range p.pending {
		if id.due > at {
			continue
		}
		waits := false
		if r := g.rate(); r != nil {
			a, ok := r.waiting[id.key]
			waits = ok && a.due == id.due && (a.row == id.row || p.dev.Send.EveryUS > 0)
		}
		if !waits {
			unsent = append(unsent, id)
		}
	}
	sort.Slice(unsent, func(i, j int) bool {
		a, b := unsent[i], unsent[j]
		if a.due != b.due {
			return a.due < b.due
		}
		return a.row < b.row || a.row == b.row && a.key < b.key
	})
	for _, id := range unsent {
		x := p.pending[id]
		why := p.reasonFor(id, x)
		delete(p.pending, id)
		p.sink.Log(p.withheldLine(x, id.due, why.reason, why.event))
	}
	if len(p.pending) == 0 {
		clear(p.reasons)
	}
	if len(g.held) == 0 {
		clear(p.matched) // no further copies can follow
	}
}

// reasonFor returns why a normal message was not sent.
func (p *Player) reasonFor(id packetID, x gate.Packet) withheld {
	g := p.gateways[real]
	if why, ok := p.reasons[id]; ok {
		return why
	}
	if why, ok := p.reasons[packetID{id.due, x.Group, x.Row}]; ok { // split: field, and the whole reading was lost
		return why
	}
	if g.pause != nil {
		return withheld{"paused", g.pause.Event}
	}
	for _, m := range p.dev.Messages { // timer: the reading it would have carried was lost earlier
		if _, in := x.Rows[m.Name]; in || m.Name == x.Group {
			if why, ok := g.lost[m.Name]; ok {
				return why
			}
		}
	}
	// The send rule did not let it through, because a command changed the values
	// the rule compares with.
	last := max(g.lastEvent[normal], g.lastEvent[fault], g.lastEvent[real])
	reason := map[string]string{"set": "set", "pause": "paused", "cut": "offline"}[p.commands[last].Do]
	return withheld{cmp.Or(reason, "module"), last}
}

// maxAfterEffect is how long a command can affect messages after its end, in µs.
const maxAfterEffect = 60 * int64(time.Second/time.Microsecond)

// rejoin ends the after-effects of commands on later readings, which can last for
// hours with a dead band. Once every command that a twin did not get has been over
// for maxAfterEffect, and a message has been sent since, the twin takes over the
// values the real gateway has sent last and the answers of its modules. For the
// baseline twin this is logged.
//
// The twin keeps its own readings. So a reading that differs because of a command
// is attributed to it for as long as it is sent.
func (p *Player) rejoin(at int64) {
	g := p.gateways[real]
	for i, twin := range p.gateways[:real] {
		if !p.diverged[i] {
			continue
		}
		ready := len(g.held) == len(twin.held) && p.sentSinceEnd
		for _, c := range p.classes[i+1:] {
			ready = ready && c.active == 0 && at >= c.settled
		}
		if !ready || (g.rate() == nil) != (twin.rate() == nil) {
			continue
		}
		twin.rule.CopySent(g.rule.Gate)
		for _, m := range twin.modules {
			m.useReal = true // the state of a module cannot be copied
		}
		clear(twin.unmatched)
		p.diverged[i] = false
		if i == baseline {
			p.sink.Log(Line{Type: "rejoin", AtUS: p.now().UnixMicro(), DueUS: p.start + at})
		}
	}
}

// forget removes the messages and reasons that no later message of the real gateway can
// refer to. Apart from what is planned for later moments, it sends only readings that a
// module holds back or that wait for a beat.
func (p *Player) forget() {
	size := func() int {
		n := len(p.matched) + len(p.reasons)
		for _, twin := range p.gateways[:real] {
			n += len(twin.unmatched)
		}
		return n
	}
	if size() <= p.limit {
		return
	}
	g, open := p.gateways[real], map[int64]bool{}
	for _, h := range g.held {
		open[h.due] = true
	}
	if r := g.rate(); r != nil {
		for _, a := range r.waiting {
			open[a.due] = true
		}
	}
	maps.DeleteFunc(p.matched, func(id packetID, _ gate.Packet) bool { return !open[id.due] })
	maps.DeleteFunc(p.reasons, func(id packetID, _ withheld) bool { return !open[id.due] })
	for _, twin := range p.gateways[:real] {
		maps.DeleteFunc(twin.unmatched, func(m message, _ int) bool { return !open[m.due] })
	}
	p.limit = 100 + 2*size()
}

func (p *Player) withheldLine(x gate.Packet, due int64, reason string, event int) Line {
	l := Line{Type: "withheld", AtUS: p.now().UnixMicro(), Group: x.Group, Rows: x.Rows,
		DueUS: p.start + due, Reason: reason, Event: event}
	if c := p.commands[event]; c.Do == "run" {
		l.Module = c.Name
	}
	if x.Rows == nil {
		l.Row = &x.Row
	}
	return l
}

func (p *Player) send(x gate.Packet, l *Line) {
	p.gateways[real].rule.Sent(x)
	text := p.writer.Payload(x, p.now())
	p.sent++
	l.N, l.Topic, l.Payload = p.sent, p.writer.Topic(x), &text
	p.LastText = text
	o := Outgoing{Topic: l.Topic, Payload: text, QoS: byte(l.QoS), Retain: l.Retain, Line: l}
	if p.online {
		p.sink.Send(o)
		return
	}
	l.Cause = "buffer"
	p.buffer = append(p.buffer, o)
	oldest := p.now().UnixMicro() - p.dev.MQTT.BufferUS
	for len(p.buffer) > 0 && p.buffer[0].Line.DueUS < oldest {
		p.sink.Log(offlineLine(p.buffer[0], p.now()))
		p.buffer = p.buffer[1:]
	}
}

// offlineLine returns the withheld line of a message that found no connection.
func offlineLine(o Outgoing, now time.Time) Line {
	l := o.Line
	return Line{Type: "withheld", AtUS: now.UnixMicro(), Group: l.Group, Row: l.Row, Rows: l.Rows,
		DueUS: l.DueUS, Reason: "offline", Event: l.Event}
}

// SetOnline tells the player that the connection was lost or restored. Going
// online sends the buffered messages in order. If a cut caused the loss, the
// twins that did not get that command stay online.
func (p *Player) SetOnline(up bool) {
	p.online = up
	from := baseline
	if !up {
		p.cutEvent = 0
	}
	if n := len(p.cuts); n > 0 {
		cut := p.cuts[n-1] // the connection can break or come back some time after its end
		if ended := p.endedAt[cut]; ended.IsZero() || p.now().Sub(ended) < 5*time.Minute {
			from, p.cutEvent = rank(p.commands[cut].As), cut
			p.gateways[real].remember(cut)
		}
	}
	for i, g := range p.gateways { // with a buffer nothing is lost, so all of them count as online
		g.online = up || i < from || p.dev.MQTT.BufferUS > 0
	}
	if up {
		for _, o := range p.buffer {
			p.sink.Send(o)
		}
		p.buffer = nil
	}
}

// Do carries out a command that arrived at the given moment.
func (p *Player) Do(c Command, at int64) error {
	g := p.gateways[real]
	made := map[int]device.Module{}
	random := false
	var every time.Duration
	switch c.Do {
	case "set":
		var err error
		if every, err = config.ParseDuration(c.Args["every"]); err != nil {
			return err
		}
		if every < time.Millisecond {
			return fmt.Errorf("every must be at least 1ms")
		}
	case "pause":
		if g.pause != nil {
			return fmt.Errorf("already paused")
		}
	case "resume":
		if g.pause == nil {
			return fmt.Errorf("not paused")
		}
		p.log("command", c)
		p.finish(*g.pause, at)
		return nil
	case "stop":
		var stop []Command
		for _, m := range g.modules {
			if c.Name == "" || m.Name == c.Name {
				stop = append(stop, m.Command)
			}
		}
		if c.Name == "" {
			for _, r := range g.rates {
				stop = append(stop, r.Command)
			}
			if g.pause != nil {
				stop = append(stop, *g.pause)
			}
		}
		if len(stop) == 0 {
			return fmt.Errorf("nothing is running")
		}
		p.log("command", c)
		for _, x := range stop {
			p.finish(x, at)
		}
		return nil
	case "run":
		for i := rank(c.As); i <= real; i++ {
			m, err := newModule(c.Name)
			if err != nil {
				return err
			}
			made[i] = m
		}
		random = p.isRandom(c)
	case "cut": // the engine takes the link down; the event is only recorded here
		p.cuts = append(p.cuts, c.Event)
	default:
		return fmt.Errorf("unknown command: %q", c.Do)
	}
	p.commands[c.Event] = c
	same := &p.classes[rank(c.As)]
	same.last, same.active = max(same.last, c.Event), same.active+1
	for i, g := range p.gateways {
		if i < rank(c.As) { // this twin does not get the command
			p.diverged[i] = true
			continue
		}
		switch c.Do {
		case "set":
			r := &rate{Command: c, every: every.Microseconds(), next: at, waiting: map[string]arrival{}}
			if below := g.rate(); below != nil { // waiting messages are sent on the new beat
				r.waiting, below.waiting = below.waiting, map[string]arrival{}
			}
			g.rates = append(g.rates, r)
		case "pause":
			g.pause = &c
		case "run":
			g.modules = append(g.modules, &module{Command: c, mod: made[i], useReal: random})
		}
	}
	p.log("command", c)
	if c.ForUS > 0 {
		p.ends = append(p.ends, end{at + c.ForUS, c})
	} else if c.Do == "set" { // without for= it ends all earlier ones of the same or a heavier class
		for _, r := range append([]*rate(nil), g.rates...) {
			if r.Event != c.Event && rank(r.As) >= rank(c.As) {
				p.finish(r.Command, at)
			}
		}
	}
	return nil
}

func newModule(name string) (m device.Module, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("module %s failed while starting: %v", name, e)
		}
	}()
	m, ok := device.NewModule(name)
	if !ok {
		return nil, fmt.Errorf("module not found: %q", name)
	}
	return m, nil
}

// nondeterministic reports whether two fresh copies of plugged-in code give
// different answers to the same test readings.
func (p *Player) nondeterministic(answer func(copy int, r source.Reading) string) bool {
	deadline := time.Now().Add(moduleTimeout)
	for n := range 64 {
		for _, group := range p.dev.Messages {
			r := source.Reading{Row: n, Group: group.Name}
			for i, f := range group.Fields {
				v := strconv.FormatFloat((f.Usual[0]+f.Usual[1])/2+float64((n+i)%5), 'f', -1, 64)
				r.V = append(r.V, source.Value{Field: f.Name, Text: v, Was: v})
			}
			if answer(0, r) != answer(1, r) {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
		}
	}
	return false
}

// isRandom reports whether a module gives random answers.
func (p *Player) isRandom(c Command) bool {
	if rank(c.As) == real {
		return false // no twin runs it
	}
	var copies [2]*module
	for i := range copies {
		m, err := newModule(c.Name)
		if err != nil {
			return false
		}
		copies[i] = &module{Command: c, mod: m}
	}
	return p.nondeterministic(func(i int, r source.Reading) string {
		out, err := apply(copies[i], device.Message{
			Device:   p.dev.Name,
			Group:    r.Group,
			Row:      r.Row,
			Time:     time.Duration(r.Row) * time.Second,
			Original: numbers(r.V),
			Values:   numbers(r.V),
			Fields:   p.fields(r.Group),
		})
		answer := fmt.Sprint(err)
		for _, x := range out {
			answer += signature(x.Delay.Microseconds(), gate.Packet{V: p.toReading(x, r, r).V})
		}
		return answer
	})
}

// finish ends a command in all gateways.
func (p *Player) finish(c Command, at int64) {
	for _, g := range p.gateways {
		g.stopRate(c.Event, at)
		if g.pause != nil && g.pause.Event == c.Event {
			g.pause = nil
			g.remember(c.Event)
		}
		for i, m := range g.modules {
			if m.Event == c.Event {
				g.modules = append(g.modules[:i:i], g.modules[i+1:]...)
				break
			}
		}
	}
	for i, e := range p.ends {
		if e.c.Event == c.Event {
			p.ends = append(p.ends[:i:i], p.ends[i+1:]...)
			break
		}
	}
	if p.endedAt[c.Event].IsZero() {
		p.endedAt[c.Event] = p.now()
		same := &p.classes[rank(c.As)]
		same.active, same.settled = same.active-1, max(same.settled, at+maxAfterEffect)
		p.sentSinceEnd = false
		p.log("command-end", c)
	}
}

// End logs what was not sent by the end of the run: messages held back by a
// module, waiting for a beat, or still in the buffer.
func (p *Player) End() {
	g := p.gateways[real]
	for _, h := range g.held {
		p.reasons[packetID{h.due, h.r.Group, h.r.Row}] = withheld{"module", h.r.Held.Event}
	}
	if r := g.rate(); r != nil {
		for key, a := range r.waiting {
			g.drop(r, key, a)
		}
	}
	g.held, g.rates = nil, nil
	for id, x := range p.heldPending {
		p.pending[id] = x
	}
	clear(p.heldPending)
	for _, o := range p.buffer {
		p.sink.Log(offlineLine(o, p.now()))
	}
	p.buffer = nil
	p.logWithheld(math.MaxInt64)
}

func (p *Player) log(kind string, c Command) {
	l := Line{Type: kind, AtUS: p.now().UnixMicro(), Event: c.Event, Text: c.Text, As: c.As}
	if c.Do == "run" {
		l.Kind = "module"
	}
	p.sink.Log(l)
}

// Doing describes what is active, for `mqttweaver ps`.
func (p *Player) Doing() string {
	g := p.gateways[real]
	var out []string
	if g.pause != nil {
		out = append(out, "paused")
	}
	if slices.ContainsFunc(p.cuts, func(e int) bool { return p.endedAt[e].IsZero() }) {
		out = append(out, "cut")
	}
	if r := g.rate(); r != nil {
		out = append(out, "every="+(time.Duration(r.every)*time.Microsecond).String())
	}
	for _, m := range g.modules {
		out = append(out, m.Name)
	}
	if len(g.held) > 0 {
		out = append(out, fmt.Sprintf("%d messages held back", len(g.held)))
	}
	return strings.Join(out, ", ")
}
