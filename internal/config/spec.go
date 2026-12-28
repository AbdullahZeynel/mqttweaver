// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Spec is the resolved description of a run, written to run.json. All later steps
// use it instead of the YAML files.
type Spec struct {
	Run       string         `json:"run"`
	Project   string         `json:"project"`
	Tool      string         `json:"tool"`
	Engine    string         `json:"engine,omitempty"`
	StartUS   int64          `json:"start_us"`
	EndUS     int64          `json:"end_us"`
	Speed     float64        `json:"speed"`
	Seed      uint64         `json:"seed"`
	SpreadUS  int64          `json:"spread_us"`
	Window    Window         `json:"window"`
	Data      DataSpec       `json:"data"`
	Network   NetworkSpec    `json:"network"`
	Broker    BrokerSpec     `json:"broker"`
	Record    string         `json:"record"`
	Broken    string         `json:"broken,omitempty"` // reason if the run ended early
	Devices   []DeviceSpec   `json:"devices"`
	Listeners []ListenerSpec `json:"listeners"`
	Machines  []MachineSpec  `json:"machines"`
}

// Window is in the time of the data.
type Window struct {
	FromUS int64 `json:"from_us"`
	ToUS   int64 `json:"to_us"`
}

type DataSpec struct {
	Dir     string        `json:"dir"`
	Layout  string        `json:"layout"`
	File    string        `json:"file,omitempty"`
	Comma   string        `json:"delimiter"`
	Time    TimeSpecified `json:"time"`
	Sensor  string        `json:"sensor,omitempty"`
	Value   string        `json:"value,omitempty"`
	Missing []string      `json:"missing"`
	From    string        `json:"from,omitempty"`
	To      string        `json:"to,omitempty"`
}

type TimeSpecified struct {
	Column  string `json:"column,omitempty"`
	Unit    string `json:"unit"`
	Format  string `json:"format,omitempty"`
	MergeUS int64  `json:"merge_us"`
}

type NetworkSpec struct {
	Name   string `json:"name"`
	Bridge string `json:"bridge"`
	Subnet string `json:"subnet"`
	MTU    int    `json:"mtu"`
}

type BrokerSpec struct {
	Image string `json:"image"`
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	Port  int    `json:"port"`
	WS    int    `json:"ws_port,omitempty"` // additional port for MQTT over WebSocket
	TLS   bool   `json:"tls"`
	Login string `json:"login"`
	ACL   string `json:"acl"`
}

type DeviceSpec struct {
	Name        string            `json:"name"`
	Title       string            `json:"title"`
	Kind        string            `json:"kind"`
	Via         string            `json:"via,omitempty"`
	IP          string            `json:"ip"`
	MAC         string            `json:"mac"`
	Client      string            `json:"client"`
	Topic       string            `json:"topic"`
	TickPhaseUS int64             `json:"tick_phase_us"`
	ConnectAtUS int64             `json:"connect_at_us"`
	Where       map[string]string `json:"where,omitempty"`
	NoValue     NoValue           `json:"no_value"`
	Behaviour   string            `json:"behaviour,omitempty"`
	Send        SendSpec          `json:"send"`
	MQTT        MQTTSpec          `json:"mqtt"`
	Status      StatusSpec        `json:"status"`
	Net         Net               `json:"net"`
	Link        LinkSpec          `json:"link"`
	Messages    []GroupSpec       `json:"messages"`
	Absent      []string          `json:"absent,omitempty"` // template fields that are not in the data
	Warning     string            `json:"warning,omitempty"`
}

type SendSpec struct {
	When      string  `json:"when"`
	EveryUS   int64   `json:"every_us"`
	MinChange float64 `json:"min_change"`
	Merge     bool    `json:"merge"`
	Split     string  `json:"split"`
	As        string  `json:"as"`
	Template  string  `json:"template"`
	Item      string  `json:"item,omitempty"`
	Missing   *string `json:"missing"`
	TopicForm string  `json:"topic_form"`
}

type MQTTSpec struct {
	QoS          int    `json:"qos"`
	Retain       bool   `json:"retain"`
	KeepAliveS   int    `json:"keepalive_s"`
	CleanSession bool   `json:"clean_session"`
	Connection   string `json:"connection"`
	Transport    string `json:"transport"`
	RetryUS      int64  `json:"retry_us"`
	BufferUS     int64  `json:"buffer_us"`
}

type StatusSpec struct {
	Enabled bool   `json:"enabled"`
	Topic   string `json:"topic,omitempty"`
	Online  string `json:"online,omitempty"`
	Offline string `json:"offline,omitempty"`
	QoS     int    `json:"qos"`
	Retain  bool   `json:"retain"`
}

type LinkSpec struct {
	DelayUS  int64   `json:"delay_us,omitempty"`
	JitterUS int64   `json:"jitter_us,omitempty"`
	Loss     float64 `json:"loss_percent,omitempty"`
	Rate     string  `json:"rate,omitempty"`
}

type GroupSpec struct {
	Name     string      `json:"name"`
	WithinUS int64       `json:"within_us"`
	Fields   []FieldSpec `json:"fields"`
}

type FieldSpec struct {
	Name     string     `json:"name"`
	Key      string     `json:"key"`
	Unit     string     `json:"unit,omitempty"`
	Decimals *int       `json:"decimals"`
	Usual    [2]float64 `json:"usual"`
	Limits   [2]float64 `json:"limits"`
	Source   string     `json:"source"`
	ShiftUS  int64      `json:"shift_us"`
	Missing  []string   `json:"missing,omitempty"`
}

type ListenerSpec struct {
	Name   string   `json:"name"`
	IP     string   `json:"ip"`
	MAC    string   `json:"mac"`
	Client string   `json:"client"`
	Topics []string `json:"topics"`
	QoS    int      `json:"qos"`
}

type MachineSpec struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
}

// Catalog describes the contents of a dataset.
type Catalog interface {
	Has(ref string) bool                      // whether a column, sensor or file with this name exists
	Distinct(column string) ([]string, error) // distinct values of a column
}

const (
	brokerHost   = 2
	listenerHost = 3
	deviceHost   = 11
	machineHost  = 200
	macLocal     = "02:00:00" // for templates without mac_prefix
)

// Resolve returns the Spec of the project. The same project and seed always give
// the same addresses, client identifiers and timer phases.
func (p *Project) Resolve(data Catalog) (*Spec, error) {
	s := &Spec{
		Project: p.Name, Speed: p.Speed, Seed: p.Seed, SpreadUS: p.Start.Spread.Micro(), Record: p.Record,
		Data: DataSpec{
			Dir: p.Data.Dir, Layout: p.Data.Layout, File: p.Data.File, Comma: p.Data.Comma,
			Time:   TimeSpecified{Column: p.Data.Time.Column, Unit: p.Data.Time.Unit, Format: p.Data.Time.Format},
			Sensor: p.Data.Sensor, Value: p.Data.Value,
			Missing: append([]string{}, p.Data.Missing...), From: p.Data.From, To: p.Data.To,
		},
		Network: NetworkSpec{Subnet: p.Network.Subnet, MTU: 1500},
	}
	switch {
	case p.Data.Time.Merge != nil:
		s.Data.Time.MergeUS = p.Data.Time.Merge.Micro()
	case p.Data.Layout == "files":
		s.Data.Time.MergeUS = 15000
	}
	net, err := newAddresses(p.Network.Subnet)
	if err != nil {
		return nil, err
	}

	s.Broker = BrokerSpec{Image: p.Broker.Image, Port: 1883, TLS: p.Record != "plain", Login: p.Broker.Login, ACL: p.Broker.ACL}
	if s.Broker.TLS {
		s.Broker.Port = 8883
	}
	if s.Broker.IP, err = net.take("", brokerHost); err != nil {
		return nil, err
	}
	s.Broker.MAC = p.mac("broker", p.Broker.MACPrefix)

	entries, err := p.expandEach(data)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{"broker": true}
	unique := func(name string) error {
		if !safeName.MatchString(name) {
			return fmt.Errorf("not a valid name: %q (lower-case letters, digits and - _ .)", name)
		}
		if names[name] {
			return fmt.Errorf("the name %q is used twice", name)
		}
		names[name] = true
		return nil
	}

	for i, l := range p.Listeners {
		if err := unique(l.Name); err != nil {
			return nil, err
		}
		q := 1
		if l.QoS != nil {
			q = *l.QoS
		}
		if len(l.Topics) == 0 {
			return nil, fmt.Errorf("%s: topics is required", l.Name)
		}
		for i, a := range l.Topics {
			for _, b := range l.Topics[:i] {
				if overlap(a, b) {
					return nil, fmt.Errorf("%s: %q and %q overlap, so the broker would deliver a message twice. If you need both, use two listeners", l.Name, b, a)
				}
			}
		}
		ip, err := net.take(l.IP, listenerHost+i)
		if err != nil {
			return nil, err
		}
		s.Listeners = append(s.Listeners, ListenerSpec{Name: l.Name, IP: ip, MAC: p.mac(l.Name, l.MACPrefix), Client: l.Name, Topics: l.Topics, QoS: q})
	}
	for i, e := range entries {
		if err := unique(e.Name); err != nil {
			return nil, err
		}
		d, err := p.device(e, data)
		if err != nil {
			return nil, err
		}
		if d.MQTT.Transport == "websocket" {
			s.Broker.WS = 9001
			if s.Broker.TLS {
				s.Broker.WS = 9883
			}
		}
		for j := range d.Messages {
			if g := &d.Messages[j]; g.WithinUS < 0 {
				g.WithinUS = s.Data.Time.MergeUS
			}
		}
		if d.IP, err = net.take(e.IP, deviceHost+i); err != nil {
			return nil, err
		}
		s.Devices = append(s.Devices, *d)
	}
	for i, m := range p.Machines {
		if err := unique(m.Name); err != nil {
			return nil, err
		}
		ip, err := net.take(m.IP, max(machineHost, deviceHost+len(entries))+i)
		if err != nil {
			return nil, err
		}
		s.Machines = append(s.Machines, MachineSpec{Name: m.Name, IP: ip, MAC: p.mac(m.Name, m.MACPrefix)})
	}
	clients := map[string]string{}
	for _, d := range s.Devices {
		if other, taken := clients[d.Client]; taken {
			return nil, fmt.Errorf("%s and %s use the same client name: %q", other, d.Name, d.Client)
		}
		clients[d.Client] = d.Name
	}
	return s, nil
}

// overlap reports whether some topic matches both filters.
func overlap(a, b string) bool {
	x, y := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; ; i++ {
		switch {
		case i < len(x) && x[i] == "#", i < len(y) && y[i] == "#":
			return true
		case i == len(x) || i == len(y):
			return len(x) == len(y)
		case x[i] != y[i] && x[i] != "+" && y[i] != "+":
			return false
		}
	}
}

// expandEach replaces entries with "each: column" by one entry per value of that
// column.
func (p *Project) expandEach(data Catalog) ([]DeviceEntry, error) {
	var out []DeviceEntry
	for _, e := range p.Devices {
		if e.Each == "" {
			out = append(out, e)
			continue
		}
		values, err := data.Distinct(e.Each)
		if err != nil {
			return nil, err
		}
		if e.Name == "" {
			e.Name = "{" + e.Each + "}"
		}
		if !strings.Contains(e.Name, "{"+e.Each+"}") {
			return nil, fmt.Errorf("each: name must contain {%s}", e.Each)
		}
		for _, v := range values {
			one := e
			one.Name = strings.ToLower(expand(e.Name, "{"+e.Each+"}", v))
			one.Topic = expand(e.Topic, "{"+e.Each+"}", v)
			one.Where = map[string]string{e.Each: v}
			for k, w := range e.Where {
				one.Where[k] = w
			}
			out = append(out, one)
		}
	}
	return out, nil
}

func (p *Project) device(e DeviceEntry, data Catalog) (*DeviceSpec, error) {
	k, err := p.kind(e.Kind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	g, err := p.settings(e, k)
	if err != nil {
		return nil, err
	}
	if e.Topic == "" {
		return nil, fmt.Errorf("%s: topic is required", e.Name)
	}
	rng := p.rng(e.Name)
	d := &DeviceSpec{
		Name: e.Name, Title: k.Device, Kind: e.Kind, Via: e.Via, Topic: e.Topic, Where: e.Where,
		NoValue: k.NoValue, Behaviour: k.Behaviour, Net: g.Network,
		MAC: e.MAC,
		Send: SendSpec{
			When: g.Send.When, EveryUS: g.Send.Every.Micro(), MinChange: g.Send.MinChange,
			Merge: g.Send.Merge, Split: g.Send.Split, TopicForm: g.TopicForm.Pattern,
			As: g.Send.As, Template: g.Send.Template, Item: g.Send.Item, Missing: g.Send.Missing,
		},
		MQTT: MQTTSpec{
			QoS: g.QoS.Value, Retain: g.MQTT.Retain, CleanSession: g.MQTT.CleanSession,
			KeepAliveS: int(time.Duration(g.MQTT.KeepAlive).Seconds()),
			Connection: g.MQTT.Connection, Transport: g.Transport.Value,
			RetryUS: g.Reconnect.Retry.Micro(), BufferUS: g.Buffer.Seconds.micro(),
		},
		Link: LinkSpec{DelayUS: e.Link.Delay.Micro(), JitterUS: e.Link.Jitter.Micro(), Loss: e.Link.Loss, Rate: e.Link.Rate},
	}
	if d.MAC == "" {
		d.MAC = p.mac(e.Name, g.Network.MACPrefix)
	}
	if d.Send.EveryUS > 0 {
		d.TickPhaseUS = rng.Int64N(d.Send.EveryUS)
	}
	if e.Via != "" && !g.reads(k.Speaks.Protocol) {
		speaks := k.Speaks.Protocol
		if speaks == "" {
			speaks = "a protocol of its own"
		}
		d.Warning = fmt.Sprintf("%s cannot read this device: it supports %s, the device uses %s", e.Via, strings.Join(g.Reads, ", "), speaks)
	}
	hex := fmt.Sprintf("%08x", rng.Uint32())
	guid := fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x",
		rng.Uint32(), rng.Uint32()&0xffff, rng.Uint32()&0xfff, rng.Uint32()&0xfff, rng.Uint64()&0xffffffffffff)
	bareMAC := strings.ToUpper(strings.ReplaceAll(d.MAC, ":", ""))
	d.Client = expand(g.Client.ID, "{device}", e.Name, "{topic}", e.Topic, "{mac}", bareMAC, "{random}", hex, "{guid}", guid)
	if st := g.Status; st.Enabled {
		d.Status = StatusSpec{
			Enabled: true, Topic: expand(st.Topic, "{topic}", e.Topic, "{device}", e.Name),
			Online: st.Online, Offline: st.Offline, QoS: st.QoS, Retain: st.Retain,
		}
	}
	return d, p.fields(d, e, k, data)
}

// fields maps every template field to the data. An explicit name must exist; a
// name from a pattern may be missing and is then listed in Absent.
func (p *Project) fields(d *DeviceSpec, e DeviceEntry, k *Kind, data Catalog) error {
	left := map[string]bool{}
	for f := range e.From.Fields {
		left[f] = true
	}
	for f := range e.Shift {
		if f != "*" && !k.has(f) {
			return fmt.Errorf("%s: shift: template %s has no field %q", d.Name, d.Kind, f)
		}
	}
	found := 0
	for _, g := range k.Messages {
		gs := GroupSpec{Name: g.Name, WithinUS: -1} // -1 stands for data.time.merge of the project
		if g.Within != nil {
			gs.WithinUS = g.Within.Micro()
		}
		for _, f := range g.Fields {
			ref, byHand := e.From.Fields[f.Name], true
			if ref == "" && e.From.Pattern != "" {
				ref, byHand = expand(e.From.Pattern, "{field}", f.Name, "{FIELD}", strings.ToUpper(f.Name)), false
			}
			delete(left, f.Name)
			if ref == "" || !data.Has(ref) {
				if ref != "" && byHand {
					return fmt.Errorf("%s: %q is not in the data (field %s). Names must match exactly", d.Name, ref, f.Name)
				}
				d.Absent = append(d.Absent, f.Name)
				continue
			}
			key := f.Name
			if n := e.Names[f.Name]; n != "" {
				key = n
			}
			shift := e.Shift[f.Name]
			if shift == "" {
				shift = e.Shift["*"]
			}
			var move time.Duration
			if shift != "" {
				var err error
				if move, err = ParseDuration(shift); err != nil {
					return fmt.Errorf("%s: shift: %w", d.Name, err)
				}
			}
			gs.Fields = append(gs.Fields, FieldSpec{
				Name: f.Name, Key: key, Unit: f.Unit, Decimals: f.Decimals, Usual: f.Usual, Limits: f.Limits,
				Source: ref, ShiftUS: move.Microseconds(), Missing: f.Missing,
			})
			found++
		}
		if len(gs.Fields) > 0 {
			d.Messages = append(d.Messages, gs)
		}
	}
	taken := map[string]string{} // most JSON parsers keep only the last of two equal keys
	for _, g := range d.Messages {
		if !d.Send.Merge {
			clear(taken)
		}
		for _, f := range g.Fields {
			if other, ok := taken[f.Key]; ok {
				return fmt.Errorf("%s: %s and %s carry the same name in one message: %q (see names)", d.Name, other, f.Name, f.Key)
			}
			taken[f.Key] = f.Name
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("%s: template %s has no field: %s", d.Name, d.Kind, strings.Join(sortedKeys(left), ", "))
	}
	for f := range e.Names {
		if !k.has(f) {
			return fmt.Errorf("%s: names: template %s has no field %q", d.Name, d.Kind, f)
		}
	}
	if found == 0 {
		return fmt.Errorf("%s: none of the template's fields is in the data; see from", d.Name)
	}
	return nil
}

// reads reports whether the gateway can read a protocol.
func (g Gateway) reads(protocol string) bool {
	if len(g.Reads) == 0 {
		return true // not specified in the template
	}
	for _, r := range g.Reads {
		if r == "any" || strings.EqualFold(r, protocol) {
			return true
		}
	}
	return false
}

func (k *Kind) has(field string) bool {
	for _, g := range k.Messages {
		for _, f := range g.Fields {
			if f.Name == field {
				return true
			}
		}
	}
	return false
}

// rng depends only on the seed and the name, so that adding a device does not
// change the others.
func (p *Project) rng(name string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(name))
	return rand.New(rand.NewPCG(p.Seed, h.Sum64()))
}

// Offset returns a time within period that depends only on the seed and the name.
func Offset(seed uint64, name string, period int64) int64 {
	if period <= 0 {
		return 0
	}
	return (&Project{Seed: seed}).rng("offset/" + name).Int64N(period)
}

func (p *Project) mac(name, prefix string) string {
	if prefix == "" {
		prefix = macLocal
	}
	n := p.rng("mac/" + name).Uint32()
	return strings.ToLower(fmt.Sprintf("%s:%02x:%02x:%02x", prefix, byte(n>>16), byte(n>>8), byte(n)))
}

type addresses struct {
	net   netip.Prefix
	taken map[netip.Addr]bool
}

func newAddresses(subnet string) (*addresses, error) {
	n, err := netip.ParsePrefix(subnet)
	if err != nil || !n.Addr().Is4() {
		return nil, fmt.Errorf("cannot read network.subnet: %q (example: 10.77.0.0/24)", subnet)
	}
	return &addresses{net: n.Masked(), taken: map[netip.Addr]bool{}}, nil
}

// take reserves the address want or, if it is empty, the first free one from host
// number n on.
func (a *addresses) take(want string, n int) (string, error) {
	if want != "" {
		ip, err := netip.ParseAddr(want)
		if err != nil || !a.net.Contains(ip) {
			return "", fmt.Errorf("address outside the network: %q", want)
		}
		if a.taken[ip] {
			return "", fmt.Errorf("address given twice: %s", want)
		}
		a.taken[ip] = true
		return want, nil
	}
	ip := a.net.Addr()
	for range n {
		ip = ip.Next()
	}
	for a.taken[ip] {
		ip = ip.Next()
	}
	if !a.net.Contains(ip.Next()) { // the last address is the broadcast address
		return "", fmt.Errorf("no address left in %s; use a wider subnet", a.net)
	}
	a.taken[ip] = true
	return ip.String(), nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
