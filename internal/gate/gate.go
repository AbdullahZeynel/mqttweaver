// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gate implements the send rule of a gateway: which readings become
// messages, and what a message looks like (docs/formats.md §3). It uses no clock
// and no network, so the device, its twins and `mqttweaver plan` can share it.
package gate

import (
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Packet is one message about to be sent.
type Packet struct {
	Group string         // message group; empty when groups are merged
	Row   int            // number of the reading it came from
	Rows  map[string]int // the same per group, when groups are merged
	One   bool           // carries a single field (split: field)
	T     int64          // moment of the reading (the newest one when merged), µs
	V     []source.Value
	By    []int    // commands that touched its readings
	Gone  []string // fields a module removed from them
	Held  *source.Hold
}

// Key returns the group, or group/field. A waiting packet is replaced by one with the same key.
func (p Packet) Key() string {
	if p.One {
		return p.Group + "/" + p.V[0].Field
	}
	return p.Group
}

// Gate is the send rule of one gateway and its state.
type Gate struct {
	dev    *config.DeviceSpec
	sent   map[string]string // field -> last text sent
	newest map[string]Packet // key -> newest packet; only with a timer rule
	unsent map[string]bool   // keys of the packets that are new since the last tick
}

func New(dev *config.DeviceSpec) *Gate {
	return &Gate{dev: dev, sent: map[string]string{}, newest: map[string]Packet{}, unsent: map[string]bool{}}
}

// CopySent takes over the values that another gate has sent last.
func (g *Gate) CopySent(from *Gate) { g.sent = maps.Clone(from.sent) }

// Packets turns a reading into messages: one, or one per field.
func Packets(dev *config.DeviceSpec, r source.Reading) []Packet {
	p := Packet{Group: r.Group, Row: r.Row, T: r.T, V: r.V, By: r.By, Gone: r.Gone, Held: r.Held}
	if dev.Send.Split != "field" {
		return []Packet{p}
	}
	var out []Packet
	for _, v := range r.V {
		one := p
		one.One, one.V, one.Gone = true, []source.Value{v}, nil
		out = append(out, one)
	}
	return out
}

// Merge puts the newest packets of several groups into one message. If a module has
// added the same field to several groups, the value of the last one counts.
func Merge(ps []Packet) Packet {
	m := Packet{Rows: map[string]int{}}
	for _, p := range ps {
		m.Rows[p.Group] = p.Row
		m.T = max(m.T, p.T)
		m.By, m.Gone = append(m.By, p.By...), append(m.Gone, p.Gone...)
		for _, v := range p.V {
			if i := slices.IndexFunc(m.V, func(o source.Value) bool { return o.Field == v.Field }); i >= 0 {
				m.V[i] = v
			} else {
				m.V = append(m.V, v)
			}
		}
	}
	return m
}

// Offer applies the rule to a reading and returns the messages to send at once.
// With a timer rule there are none until Tick.
func (g *Gate) Offer(r source.Reading) []Packet {
	ps := Packets(g.dev, r)
	if g.dev.Send.EveryUS > 0 {
		for _, p := range ps {
			g.newest[p.Key()], g.unsent[p.Key()] = p, true
		}
		return nil
	}
	if g.dev.Send.When != "on-change" {
		return ps
	}
	var out []Packet
	for _, p := range ps {
		if g.changed(p.V) {
			out = append(out, p)
		}
	}
	return out
}

// Newest returns the newest packet of every key, sent or not, in the order of the
// template. Without a timer rule there are none.
func (g *Gate) Newest() []Packet {
	var keys []string
	for _, m := range g.dev.Messages {
		keys = append(keys, m.Name)
		for _, f := range m.Fields {
			keys = append(keys, m.Name+"/"+f.Name)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(g.newest)) {
		if !slices.Contains(keys, key) { // a field added by a module
			keys = append(keys, key)
		}
	}
	var out []Packet
	for _, key := range keys {
		if p, ok := g.newest[key]; ok {
			out = append(out, p)
		}
	}
	return out
}

// Tick returns what a timer rule sends on a tick: the packets that are new since
// the last one. A merged message holds the newest packets of all groups, if at
// least one of them is new.
func (g *Gate) Tick() []Packet {
	if len(g.unsent) == 0 {
		return nil
	}
	out := g.Newest()
	if g.dev.Send.Merge {
		out = []Packet{Merge(out)}
	} else {
		out = slices.DeleteFunc(out, func(p Packet) bool { return !g.unsent[p.Key()] })
	}
	clear(g.unsent)
	return out
}

// Sent records a message that was sent; "on-change" compares with its values.
func (g *Gate) Sent(p Packet) {
	for _, v := range p.V {
		g.sent[v.Field] = v.Text
	}
}

func (g *Gate) changed(vs []source.Value) bool {
	for _, v := range vs {
		old, ok := g.sent[v.Field]
		if !ok {
			return true
		}
		a, errA := strconv.ParseFloat(old, 64)
		b, errB := strconv.ParseFloat(v.Text, 64)
		if g.dev.Send.MinChange == 0 || errA != nil || errB != nil {
			if old != v.Text {
				return true
			}
		} else if math.Abs(a-b) >= g.dev.Send.MinChange-1e-9 {
			return true
		}
	}
	return false
}

// Writer turns packets into topics and payloads.
type Writer struct {
	dev    *config.DeviceSpec
	fields map[string]config.FieldSpec
}

func NewWriter(dev *config.DeviceSpec) *Writer {
	w := &Writer{dev: dev, fields: map[string]config.FieldSpec{}}
	for _, m := range dev.Messages {
		for _, f := range m.Fields {
			w.fields[f.Name] = f
		}
	}
	return w
}

func (w *Writer) Topic(p Packet) string {
	field := ""
	if p.One {
		field = w.key(p.V[0].Field)
	}
	return strings.NewReplacer(
		"{topic}", w.dev.Topic,
		"{message}", p.Group,
		"{device}", w.dev.Name,
		"{field}", field,
	).Replace(w.dev.Send.TopicForm)
}

// Topics lists the topics a device publishes to, in the order of the template.
func Topics(dev *config.DeviceSpec) []string {
	w := NewWriter(dev)
	var all []Packet
	for _, m := range dev.Messages {
		r := source.Reading{Group: m.Name}
		for _, f := range m.Fields {
			r.V = append(r.V, source.Value{Field: f.Name})
		}
		all = append(all, Packets(dev, r)...)
	}
	if dev.Send.Merge {
		all = []Packet{Merge(all)}
	}
	var out []string
	for _, p := range all {
		if t := w.Topic(p); !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func (w *Writer) key(field string) string {
	if k := w.fields[field].Key; k != "" {
		return k
	}
	return field
}

// withMissing returns the values of a packet. If the gateway has a text for
// missing values, the missing fields are added with it.
func (w *Writer) withMissing(p Packet) []source.Value {
	if w.dev.Send.Missing == nil || p.One {
		return p.V
	}
	have := map[string]source.Value{}
	for _, v := range p.V {
		have[v.Field] = v
	}
	var out []source.Value
	for _, m := range w.dev.Messages {
		if _, in := p.Rows[m.Name]; !in && m.Name != p.Group {
			continue
		}
		for _, f := range m.Fields {
			v, ok := have[f.Name]
			if !ok {
				v = source.Value{Field: f.Name, Text: *w.dev.Send.Missing}
			}
			delete(have, f.Name)
			out = append(out, v)
		}
	}
	for _, v := range p.V { // fields added by a module
		if _, extra := have[v.Field]; extra {
			out = append(out, v)
		}
	}
	return out
}

// fixed writes a value with all decimals of the device: 92 becomes 92.0. A value
// with more decimals stays as it is.
func (w *Writer) fixed(v source.Value) string {
	d := w.fields[v.Field].Decimals
	x, err := strconv.ParseFloat(v.Text, 64)
	if d == nil || err != nil {
		return v.Text
	}
	s := strconv.FormatFloat(x, 'f', *d, 64)
	if y, _ := strconv.ParseFloat(s, 64); y != x {
		return v.Text
	}
	return s
}

// Payload returns the text of a message. now is the time on the gateway's clock.
func (w *Writer) Payload(p Packet, now time.Time) string {
	switch w.dev.Send.As {
	case "number":
		return p.V[0].Text
	case "template":
		var items []string
		if w.dev.Send.Item != "" {
			for _, v := range w.withMissing(p) {
				item := strings.NewReplacer(
					"{name}", w.key(v.Field),
					"{NAME}", strings.ToUpper(w.key(v.Field)),
					"{value}", v.Text,
					"{fixed}", w.fixed(v),
					"{unit}", w.fields[v.Field].Unit,
				).Replace(w.dev.Send.Item)
				items = append(items, fill(item, w.dev, now))
			}
		}
		values := []string{"{items}", strings.Join(items, ","), "{json}", w.json(p)}
		for _, v := range p.V {
			values = append(values, "{"+w.key(v.Field)+"}", v.Text)
		}
		if len(p.V) == 1 {
			values = append(values, "{value}", p.V[0].Text, "{fixed}", w.fixed(p.V[0]), "{name}", w.key(p.V[0].Field))
		}
		// Fields without a value. For two pairs with the same name NewReplacer uses the first.
		missing := "null"
		if w.dev.Send.Missing != nil {
			missing = *w.dev.Send.Missing
		}
		for _, m := range w.dev.Messages {
			for _, f := range m.Fields {
				values = append(values, "{"+w.key(f.Name)+"}", missing)
			}
		}
		return fill(strings.NewReplacer(values...).Replace(w.dev.Send.Template), w.dev, now)
	}
	return w.json(p)
}

func (w *Writer) json(p Packet) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, v := range w.withMissing(p) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Quote(w.key(v.Field)))
		b.WriteByte(':')
		b.WriteString(v.Text)
	}
	b.WriteByte('}')
	return b.String()
}

// fill replaces the placeholders for names and the time.
func fill(s string, dev *config.DeviceSpec, now time.Time) string {
	s = strings.NewReplacer("{device}", dev.Name, "{topic}", dev.Topic, "{client}", dev.Client,
		"{unix}", strconv.FormatInt(now.Unix(), 10), "{unix_ms}", strconv.FormatInt(now.UnixMilli(), 10)).Replace(s)
	for {
		i := strings.Index(s, "{now:")
		if i < 0 {
			return s
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			return s
		}
		s = s[:i] + now.Format(s[i+5:i+j]) + s[i+j+1:]
	}
}
