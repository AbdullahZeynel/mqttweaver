// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"fmt"
	"maps"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/gate"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Ranks of the gateways that replay the same recording side by side. A gateway
// obeys commands up to its rank: the baseline twin none, the real gateway all. A
// message that a twin sends as well is not due to a command of a higher rank
// (docs/formats.md §4). Messages of the baseline twin are called normal messages.
const (
	baseline = iota
	normal
	fault
	real
)

func rank(as string) int {
	switch as {
	case "attack":
		return real
	case "fault":
		return fault
	}
	return normal
}

// gateway is the send logic of a device: the real gateway or one of its twins.
type gateway struct {
	p         *Player
	rank      int
	rule      *rule
	modules   []*module
	pause     *Command
	rates     []*rate                   // active "set every=" commands; only the last one has an effect
	held      []held                    // readings that modules hold back
	newest    map[string]source.Reading // group -> latest reading that reached the gateway
	latest    string                    // group of the latest reading of all
	at        int64                     // moment of the current step
	online    bool
	lastEvent [real + 1]int       // rank -> last command that changed the state of this gateway
	lost      map[string]withheld // real gateway only: group -> why its latest reading was lost
	unmatched map[message]int     // twins only: messages the real gateway has not sent yet
}

// message identifies a message by its planned moment and its signature.
type message struct {
	due       int64
	signature string
}

// withheld holds the reason and event of a withheld line.
type withheld struct {
	reason string
	event  int
}

// rule is the send rule of the gateway, or the device's own behaviour if it has one.
type rule struct {
	*gate.Gate
	behaviour device.Behaviour
}

// module is a running module of one gateway. calls and seen are counted per reading.
type module struct {
	Command
	mod      device.Module
	seen     map[string]int // input -> calls with it
	calls    int
	diverged bool // twins only: it has got other readings than the real gateway's module
	useReal  bool // twins only: take the answers of the real gateway's module
	stuck    bool // a call did not return in time
}

// held is a reading that is held back until at.
type held struct {
	at, due int64
	r       source.Reading
}

// rate is an active "set every=": each beat sends the newest reading, and
// repeats the last one if there is no new one.
type rate struct {
	Command
	every, next int64
	waiting     map[string]arrival // packet key -> message that arrived since the last beat
}

// arrival is the planned moment of a message that waits for a beat, and the rows
// of its readings.
type arrival struct {
	due  int64
	row  int
	rows map[string]int // of a merged message
}

// output is a reading as a module returns it, with the delay the module asks for.
type output struct {
	r     source.Reading
	delay int64
}

func (p *Player) newGateway(rank int) (*gateway, error) {
	g := &gateway{
		p:         p,
		rank:      rank,
		rule:      &rule{Gate: gate.New(p.dev)},
		newest:    map[string]source.Reading{},
		online:    true,
		lost:      map[string]withheld{},
		unmatched: map[message]int{},
	}
	if p.dev.Behaviour != "" {
		behaviour, ok := device.NewBehaviour(p.dev.Behaviour)
		if !ok {
			return nil, fmt.Errorf("behaviour not found: %q", p.dev.Behaviour)
		}
		g.rule.behaviour = behaviour
	}
	return g, nil
}

// rate returns the "set every=" in effect, or nil.
func (g *gateway) rate() *rate {
	if n := len(g.rates); n > 0 {
		return g.rates[n-1]
	}
	return nil
}

// next returns the moment of the next beat or of the next held reading.
func (g *gateway) next() int64 {
	at := int64(math.MaxInt64)
	if r := g.rate(); r != nil {
		at = r.next
	}
	for _, h := range g.held {
		at = min(at, h.at)
	}
	return at
}

// step releases one held reading that is due, or else handles a beat.
func (g *gateway) step(at int64) {
	g.at = at
	for i, h := range g.held {
		if h.at != at {
			continue
		}
		g.held = append(g.held[:i], g.held[i+1:]...)
		if g.pause != nil && g.holdsCopy(h) {
			return // the reading is not lost yet: another copy is still held
		}
		if g.rank == real {
			g.p.releasePending(h.r, h.due)
		}
		if g.pause != nil {
			g.lose(h.r, h.due, "paused", g.pause.Event)
		} else {
			g.receive(h.r, h.due)
		}
		return
	}
	r := g.rate()
	r.next += r.every
	g.beat(r, at)
}

// holdsCopy reports whether another copy of the reading is held back.
func (g *gateway) holdsCopy(h held) bool {
	for _, o := range g.held {
		if o.due == h.due && o.r.Group == h.r.Group && o.r.Row == h.r.Row {
			return true
		}
	}
	return false
}

// dispatch passes on what the modules made of r, at once or after a delay. by is
// the command that dropped r, if outs is empty.
func (g *gateway) dispatch(r source.Reading, outs []output, by int, at int64) {
	if g.pause != nil {
		g.lose(r, at, "paused", g.pause.Event)
		return
	}
	if len(outs) == 0 {
		g.lose(r, at, "module", by)
	}
	allDelayed := len(outs) > 0
	for _, o := range outs {
		allDelayed = allDelayed && o.delay > 0
	}
	if allDelayed && g.rank == real {
		g.p.holdPending(r, at)
		g.lost[r.Group] = withheld{"module", outs[0].r.Held.Event} // until it is released
	}
	for _, o := range outs {
		if o.delay > 0 {
			o.r.Held = &source.Hold{Event: o.r.Held.Event, Due: at, For: o.delay}
			g.remember(o.r.Held.Event)
			g.held = append(g.held, held{at: at + o.delay, due: at, r: o.r})
			continue
		}
		g.receive(o.r, at)
	}
}

func (g *gateway) receive(r source.Reading, due int64) {
	g.newest[r.Group], g.latest = r, r.Group
	delete(g.lost, r.Group)
	for _, e := range r.By {
		g.remember(e)
	}
	out, set := g.offer(r), g.rate()
	if set == nil {
		for _, x := range out {
			g.emit(x, due, "reading", 0)
		}
	} else if g.p.dev.Send.EveryUS == 0 { // the next beat sends it, regardless of the send rule
		for _, x := range gate.Packets(g.p.dev, r) {
			g.keep(set, x, due)
		}
	}
}

func (g *gateway) offer(r source.Reading) []gate.Packet {
	if g.rule.behaviour == nil {
		return g.rule.Offer(r)
	}
	if g.rule.behaviour.Send(g.p.deviceReading(r)) {
		return gate.Packets(g.p.dev, r)
	}
	return nil
}

// tick handles the gateway's own timer.
func (g *gateway) tick(at int64) {
	if g.pause != nil {
		return
	}
	for _, x := range g.rule.Tick() {
		if r := g.rate(); r == nil {
			g.emit(x, at, "tick", 0)
		} else {
			g.keep(r, x, at)
		}
	}
}

// keep stores a message for the next beat. It replaces one with the same key.
func (g *gateway) keep(r *rate, x gate.Packet, due int64) {
	if old, ok := r.waiting[x.Key()]; ok {
		g.drop(r, x.Key(), old)
	}
	r.waiting[x.Key()] = arrival{due, x.Row, x.Rows}
}

// drop records why a message that waited for a beat is not sent.
func (g *gateway) drop(r *rate, key string, a arrival) {
	g.remember(r.Event)
	if g.rank == real {
		g.p.reasons[packetID{a.due, key, a.row}] = withheld{"set", r.Event}
	}
}

// current returns the newest packets of all groups, merged if the gateway does so.
func (g *gateway) current() []gate.Packet {
	all := g.rule.Newest()
	if len(all) == 0 { // no timer rule
		for _, m := range g.p.dev.Messages {
			if r, ok := g.newest[m.Name]; ok {
				all = append(all, gate.Packets(g.p.dev, r)...)
			}
		}
	}
	if g.p.dev.Send.Merge {
		return []gate.Packet{gate.Merge(all)}
	}
	return all
}

// beat handles the timer of a "set every=". It sends the messages that wait for it
// or, if there are none, repeats the last one.
func (g *gateway) beat(r *rate, at int64) {
	if g.pause != nil || g.latest == "" {
		return
	}
	g.remember(r.Event)
	sent := false
	for _, x := range g.current() {
		a, ok := r.waiting[x.Key()]
		if !ok {
			continue
		}
		delete(r.waiting, x.Key())
		sent = true
		newer := a.row != x.Row || !maps.Equal(a.rows, x.Rows)
		if newer && g.p.dev.Send.EveryUS > 0 { // it is not the message of the tick any more
			g.drop(r, x.Key(), a)
			g.emit(x, at, "repeat", r.Event)
		} else {
			g.emit(x, a.due, "tick", r.Event)
		}
	}
	if sent {
		return
	}
	last := gate.Packets(g.p.dev, g.newest[g.latest])
	if g.p.dev.Send.Merge {
		last = g.current()
	}
	for _, x := range last {
		g.emit(x, at, "repeat", r.Event)
	}
}

// stopRate ends a "set every=". If another one lies below it, that one continues
// in its old phase and takes over the waiting messages.
func (g *gateway) stopRate(event int, at int64) {
	for i, r := range g.rates {
		if r.Event != event {
			continue
		}
		top := i == len(g.rates)-1
		g.rates = append(g.rates[:i:i], g.rates[i+1:]...)
		g.remember(event)
		below := g.rate()
		if top && below != nil {
			for below.next < at {
				below.next += below.every
			}
			below.waiting = r.waiting
			return
		}
		for key, a := range r.waiting {
			g.drop(r, key, a)
		}
		return
	}
}

// emit sends a message. beat is the event of the "set every=" that sent it, or 0.
func (g *gateway) emit(x gate.Packet, due int64, cause string, beat int) {
	if g.rank == real {
		g.p.publish(x, due, cause, beat)
		return
	}
	if !g.online {
		return
	}
	g.rule.Sent(x)
	g.unmatched[message{due, signature(due, x)}]++
	if g.rank == baseline {
		g.p.pending[packetID{due, x.Key(), x.Row}] = x
	}
}

// lose records why a reading does not reach the gateway.
func (g *gateway) lose(r source.Reading, due int64, reason string, event int) {
	g.remember(event)
	if g.rank == real {
		g.p.reasons[packetID{due, r.Group, r.Row}] = withheld{reason, event}
		g.lost[r.Group] = withheld{reason, event}
	}
}

func (g *gateway) remember(event int) {
	if event != 0 {
		g.lastEvent[rank(g.p.commands[event].As)] = event
	}
}

// signature is equal for messages with the same planned moment, key and values
// that were held back for the same time.
func signature(due int64, x gate.Packet) string {
	var b strings.Builder
	b.WriteString(strconv.FormatInt(due, 10))
	b.WriteByte('|')
	b.WriteString(x.Key())
	for _, v := range x.V {
		b.WriteByte('|')
		b.WriteString(v.Field)
		b.WriteByte('=')
		b.WriteString(v.Text)
	}
	if x.Held != nil && x.Held.Due == due {
		b.WriteString("|+")
		b.WriteString(strconv.FormatInt(x.Held.For, 10))
	}
	return b.String()
}

// filter runs the modules on a reading, in the order they were started. by is the
// command that dropped it, if out is empty.
func (g *gateway) filter(r source.Reading, at int64) (out []output, by int) {
	out = []output{{r: r}}
	for _, m := range g.modules {
		m.calls, m.seen = 0, map[string]int{}
		var next []output
		for _, in := range out {
			outs := g.ask(m, in, r, at)
			if len(outs) == 0 {
				by = m.Event
			}
			next = append(next, outs...)
		}
		out = next
		if g.rank == real {
			g.p.calls[m.Event] = m.calls
		} else if m.calls != g.p.calls[m.Event] {
			m.diverged = true
		}
	}
	return out, by
}

// ask calls a module with one reading. A random module answers differently in each
// gateway, which would look like the effect of a command. The twins then use the
// answers of the real gateway's module for the same input.
func (g *gateway) ask(m *module, in output, orig source.Reading, at int64) []output {
	key := strconv.Itoa(m.Event) + "|" + signature(in.delay, gate.Packet{Group: in.r.Group, V: in.r.V})
	m.seen[key]++
	key += "|" + strconv.Itoa(m.seen[key]) // a module with state can answer a repeated input differently
	answers, err := apply(m, device.Message{
		Device:   g.p.dev.Name,
		Group:    orig.Group,
		Row:      orig.Row,
		Time:     time.Duration(at) * time.Microsecond,
		Original: numbers(orig.V),
		Values:   numbers(in.r.V),
		Fields:   g.p.fields(orig.Group),
	})
	m.calls++
	if err != nil && g.rank == real {
		g.p.sink.Log(Line{Type: "note", AtUS: g.p.now().UnixMicro(), Event: m.Event, Text: err.Error()})
	}
	var out []output
	if err != nil && answers == nil {
		out = []output{in} // pass it on unchanged
	}
	for i, x := range answers {
		o := output{r: g.p.toReading(x, in.r, orig), delay: in.delay + max(0, x.Delay.Microseconds())}
		if i > 0 || o.delay > in.delay || !equalValues(in.r.V, o.r.V) {
			o.r.By = append(o.r.By[:len(o.r.By):len(o.r.By)], m.Event)
		}
		if o.delay > in.delay {
			o.r.Held = &source.Hold{Event: m.Event}
		}
		out = append(out, o)
	}
	realOut, ok := g.p.answers[key]
	switch {
	case g.rank == real:
		g.p.answers[key] = out
	case !ok:
		m.diverged = true
	case m.useReal || !m.diverged && !equalOutputs(out, realOut):
		m.useReal = true
		return realOut
	}
	return out
}

// Limits for one call of a module.
const (
	moduleTimeout = 500 * time.Millisecond
	maxOutputs    = 1000
)

// selectedFields parses the field= argument of a run command into field names.
// It splits on commas, trims spaces and drops empty names; without field= every
// field is selected.
func selectedFields(list string) []string {
	if list == "" {
		return nil
	}
	var names []string
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// apply calls a module and recovers from a panic. A call that does not return in
// time cannot be stopped: its goroutine keeps running, and the module is not
// called again.
func apply(m *module, in device.Message) ([]device.Message, error) {
	in.Selected = selectedFields(m.Args["field"])
	if m.stuck {
		return []device.Message{in}, nil
	}
	type answer struct {
		out []device.Message
		err error
	}
	c := make(chan answer, 1)
	go func() {
		defer func() {
			if e := recover(); e != nil {
				c <- answer{nil, fmt.Errorf("module %s failed: %v", m.Name, e)}
			}
		}()
		c <- answer{m.mod.Apply(in, m.Strength), nil}
	}()
	timeout := time.NewTimer(moduleTimeout)
	defer timeout.Stop()
	select {
	case a := <-c:
		if len(a.out) > maxOutputs {
			return a.out[:maxOutputs], fmt.Errorf("module %s made %d messages of one reading; only the first %d are used", m.Name, len(a.out), maxOutputs)
		}
		return a.out, a.err
	case <-timeout.C:
		m.stuck = true
		return nil, fmt.Errorf("module %s did not answer and is switched off", m.Name)
	}
}

func equalOutputs(a, b []output) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].delay != b[i].delay || !equalValues(a[i].r.V, b[i].r.V) {
			return false
		}
	}
	return true
}

func equalValues(a, b []source.Value) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Field != b[i].Field || a[i].Text != b[i].Text {
			return false
		}
	}
	return true
}

func numbers(vs []source.Value) map[string]float64 {
	m := make(map[string]float64, len(vs))
	for _, v := range vs {
		m[v.Field], _ = strconv.ParseFloat(v.Text, 64)
	}
	return m
}

// toReading converts the message a module returned for the reading in. Unchanged
// values keep their text; the others are rounded to the decimals of the device.
func (p *Player) toReading(m device.Message, in, orig source.Reading) source.Reading {
	texts, was := map[string]string{}, map[string]string{}
	for _, v := range in.V {
		texts[v.Field] = v.Text
	}
	for _, v := range orig.V {
		was[v.Field] = v.Text
	}
	out := source.Reading{Row: in.Row, T: in.T, Group: in.Group, By: in.By, Held: in.Held}
	put := func(name string) bool {
		v, ok := m.Values[name]
		if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
		text, had := texts[name]
		if old, err := strconv.ParseFloat(text, 64); !had || err != nil || old != v {
			if d := p.info[in.Group][name].Decimals; d != nil {
				v = source.Round(v, *d)
			}
			text = strconv.FormatFloat(v, 'f', -1, 64)
		}
		out.V = append(out.V, source.Value{Field: name, Text: text, Was: was[name]})
		return true
	}
	known := map[string]bool{}
	for _, g := range p.dev.Messages {
		if g.Name == in.Group {
			for _, f := range g.Fields {
				known[f.Name] = true
				if !put(f.Name) && was[f.Name] != "" {
					out.Gone = append(out.Gone, f.Name)
				}
			}
		}
	}
	var extra []string
	for name := range m.Values {
		if !known[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		put(name)
	}
	return out
}

// lostTo reports whether the latest reading for x was lost to the command.
func (g *gateway) lostTo(x gate.Packet, event int) bool {
	for group, why := range g.lost {
		if why.event == event && (x.Group == group || x.Rows != nil) {
			return true
		}
	}
	return false
}

// diffFields lists the fields that differ from those of the normal message,
// missing and extra ones included.
func diffFields(was, x gate.Packet) (out []string) {
	texts := map[string]string{}
	for _, v := range was.V {
		texts[v.Field] = v.Text
	}
	for _, v := range x.V {
		if t, ok := texts[v.Field]; !ok || t != v.Text {
			out = append(out, v.Field)
		}
		delete(texts, v.Field)
	}
	for f := range texts {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// changedFields lists the fields that differ from the recording, those a module
// removed included.
func changedFields(x gate.Packet) []string {
	out := append([]string(nil), x.Gone...)
	for _, v := range x.V {
		if v.Text != v.Was {
			out = append(out, v.Field)
		}
	}
	sort.Strings(out)
	return out
}
