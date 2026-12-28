// SPDX-License-Identifier: AGPL-3.0-or-later

// Package export joins the capture and the logs of a run into messages.csv, a
// table with one labelled row per MQTT packet (docs/formats.md §7). The labels
// are derived from the logged commands and the capture; plugged-in code cannot
// set them.
package export

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/pcap"
)

var header = strings.Split("frame,time,src,dst,conn,name,role,dir,type,topic,qos,retain,dup,id,len,payload,group,row,due,late_ms,original,changed,module,strength,event,cause,effect,attack,affected,fault", ",")

const (
	lateUS  = 250_000    // more than this above the usual lateness is late
	afterUS = 10_000_000 // an attack can delay messages for this long after its end
	cutTail = 60_000_000 // a cut can have effects for this long after its end
)

// Summary holds the counts that are printed after a run.
type Summary struct {
	Packets, Sent, Attack, Affected, Fault, Lost int
	pcap.Report
}

type label struct{ attack, affected, fault bool }

func classLabel(as string) label { return label{attack: as == "attack", fault: as == "fault"} }

// Run writes messages.csv into the run folder.
func Run(dir string) (Summary, error) {
	t := &table{spec: &config.Spec{}, capture: filepath.Join(dir, "capture.pcap")}
	raw, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		return t.sum, err
	}
	if err := json.Unmarshal(raw, t.spec); err != nil {
		return t.sum, err
	}
	if t.spec.Broker.TLS {
		if t.keys, err = pcap.LoadKeys(filepath.Join(dir, "keys.log")); err != nil {
			return t.sum, err
		}
	}
	defer t.close()
	if err := t.load(dir); err != nil {
		return t.sum, err
	}
	f, err := os.Create(filepath.Join(dir, "messages.csv"))
	if err != nil {
		return t.sum, err
	}
	defer f.Close()
	t.out = csv.NewWriter(bufio.NewWriterSize(f, 1<<20))
	if err := t.out.Write(header); err != nil {
		return t.sum, err
	}
	if err := t.measure(); err != nil {
		return t.sum, err
	}
	if err := t.read(t.row); err != nil {
		return t.sum, err
	}
	t.out.Flush()
	return t.sum, t.out.Error()
}

// Ports returns the ports of the broker in this run.
func Ports(s *config.Spec) pcap.Ports { return pcap.Ports{MQTT: s.Broker.Port, WebSocket: s.Broker.WS} }

type table struct {
	spec      *config.Spec
	capture   string
	keys      pcap.Keys
	peers     map[string]*peer // by address
	events    map[int]*event
	attacks   []period  // in which an attack can delay messages; in order and without overlaps
	clients   []*client // by the number of the connection
	originals originals
	out       *csv.Writer
	sum       Summary
}

type period struct{ from, to int64 }

// client is the other end of a connection to the broker.
type client struct {
	*peer
	role   string
	number int   // of the connection in the log of the device
	mark   label // of every packet, if it is a program or an external machine
}

// load reads the commands, and the connections in the logs of the devices.
func (t *table) load(dir string) error {
	events, err := loadEvents(dir, t.spec)
	if err != nil {
		return err
	}
	t.peers = map[string]*peer{}
	byName := map[string]*peer{}
	add := func(ip, name, role string) *peer {
		p := &peer{name: name, role: role, ports: map[int][]int{}, conns: map[int]*connection{}}
		p.path = filepath.Join(dir, role+"s", name, "log.jsonl")
		t.peers[ip], byName[name] = p, p
		return p
	}
	var logs []*peer
	for _, d := range t.spec.Devices {
		p := add(d.IP, d.Name, "device")
		p.perMessage = d.MQTT.Connection == "per-message"
		logs = append(logs, p)
	}
	for _, l := range t.spec.Listeners {
		add(l.IP, l.Name, "listener")
	}
	for _, x := range t.spec.Machines {
		p := add(x.IP, x.Name, "machine")
		if slices.ContainsFunc(events, func(e *event) bool { return e.device == x.Name }) { // otherwise it was not started
			logs = append(logs, p)
		}
	}
	var wait sync.WaitGroup
	errs := make([]error, len(logs))
	for i, p := range logs {
		wait.Go(func() { errs[i] = p.load(events) })
	}
	wait.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	for _, p := range logs {
		for _, c := range p.conns {
			t.sum.Lost += c.messages // until their packets are found
		}
	}

	t.events = map[int]*event{}
	for _, e := range events {
		if !e.executed {
			continue
		}
		t.events[e.id] = e
		p := byName[e.device]
		if e.verb == "cut" {
			p.cuts = append(p.cuts, e)
		} else if e.verb == "run" && !e.module {
			p.programs = append(p.programs, e)
		}
		if e.as == "attack" {
			t.attacks = append(t.attacks, period{e.start, e.end + afterUS})
		}
	}
	t.attacks = joined(t.attacks)
	return nil
}

// joined sorts periods and joins those that overlap.
func joined(ps []period) (out []period) {
	slices.SortFunc(ps, func(a, b period) int { return cmp.Compare(a.from, b.from) })
	for _, p := range ps {
		if n := len(out); n > 0 && p.from <= out[n-1].to {
			out[n-1].to = max(out[n-1].to, p.to)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func (t *table) close() {
	for _, p := range t.peers {
		if p.log != nil {
			p.log.Close()
		}
	}
}

// read calls visit for every MQTT packet in the capture.
func (t *table) read(visit func(pcap.Packet) error) (err error) {
	for _, p := range t.peers {
		if p.role == "device" {
			if err := p.restart(); err != nil {
				return err
			}
		}
	}
	t.sum.Report, err = pcap.Read(t.capture, Ports(t.spec), t.keys, visit)
	return err
}

// measure is the first pass over the capture. It finds the copies of old messages, and
// the usual lateness of each device: behind a slow link, or with a new connection for
// every message, a device is always late; that must not be labelled as the effect of
// an attack.
func (t *table) measure() error {
	t.originals.start()
	calm := map[*peer][]int64{}
	err := t.read(func(p pcap.Packet) error {
		if p.Type != 3 {
			return nil
		}
		id := content{p.Topic, p.Payload}
		if !p.Up {
			t.originals.note(id, p.AtUS)
			return nil
		}
		if !p.Conn.Closed {
			t.originals.add(id, &published{at: p.AtUS})
		}
		c := t.client(p.Conn)
		if c.role != "device" {
			return nil
		}
		l, err := c.match(c.number, p)
		if l != nil && l.Event == 0 && l.DueUS > 0 && !t.disturbed(c.peer, l.DueUS, p.AtUS) {
			calm[c.peer] = append(calm[c.peer], p.AtUS-l.Planned())
		}
		return err
	})
	for p, late := range calm {
		slices.Sort(late)
		p.usual = max(0, late[(len(late)-1)*95/100])
	}
	t.originals.start()
	return err
}

// disturbed reports whether an attack on any device, or a cut of this one, may
// have delayed a message.
func (t *table) disturbed(p *peer, due, at int64) bool {
	return t.attacked(at) || slices.ContainsFunc(p.cuts, func(e *event) bool {
		return due >= e.start-1_000_000 && due <= e.end+cutTail
	})
}

// attacked reports whether an attack may delay a message at this time.
func (t *table) attacked(at int64) bool {
	i := sort.Search(len(t.attacks), func(i int) bool { return t.attacks[i].to >= at })
	return i < len(t.attacks) && t.attacks[i].from <= at
}

// client returns the client of a connection.
func (t *table) client(c *pcap.Conn) *client {
	for len(t.clients) <= c.ID {
		t.clients = append(t.clients, nil)
	}
	if t.clients[c.ID] == nil {
		x := &client{peer: t.peers[c.Client]}
		if x.peer == nil {
			x.peer = &peer{name: "?", role: "unknown"}
		}
		if x.role = x.peer.role; x.role == "device" {
			if x.number = x.connNumber(c); x.number == 0 {
				x.role = "program" // a connection the device itself did not open
			}
		}
		if x.role == "program" || x.role == "machine" {
			x.mark = x.programLabel(c.AtUS)
		}
		t.clients[c.ID] = x
	}
	return t.clients[c.ID]
}

func (t *table) row(p pcap.Packet) error {
	c := t.client(p.Conn)
	mark := c.mark
	var msg *published
	if c.role == "device" {
		if p.Up && p.Type == 3 {
			l, err := c.match(c.number, p)
			if err != nil {
				return err
			}
			if l != nil {
				t.sum.Lost--
				mark = t.messageLabel(c, l, p.AtUS)
				msg = &published{line: l, mark: mark}
			}
		} else {
			var err error
			if mark, err = c.handshakeLabel(p); err != nil {
				return err
			}
		}
	}
	if p.Type == 3 {
		id := content{p.Topic, p.Payload}
		if p.Up {
			if msg == nil {
				msg = &published{mark: mark}
			}
			msg.at = p.AtUS
			if !p.Conn.Closed { // otherwise the broker never read it, and there are no copies
				t.originals.add(id, msg)
			}
		} else if msg = t.originals.find(c.name, id, p.AtUS); msg != nil && c.role != "program" && c.role != "machine" {
			mark = msg.mark // programs and machines keep the class of their command
		}
	}
	t.count(p, mark)
	return t.out.Write(t.cells(p, c.name, c.role, msg, mark))
}

func (t *table) count(p pcap.Packet, m label) {
	t.sum.Packets++
	if p.Type != 3 || !p.Up {
		return
	}
	t.sum.Sent++
	switch {
	case m.attack:
		t.sum.Attack++
	case m.affected:
		t.sum.Affected++
	case m.fault:
		t.sum.Fault++
	}
}

// messageLabel labels a message of a device by rules 2, 4 and 5 of §7.
func (t *table) messageLabel(c *client, l *agent.Line, at int64) label {
	if e := t.events[l.Event]; e != nil {
		if l.Effect == "after" && e.as == "attack" {
			return label{affected: true}
		}
		// A message of a normal command can still be late because of a cut or an attack.
		if m := classLabel(e.as); m != (label{}) {
			return m
		}
	}
	if l.Cause == "status" {
		return c.reconnectLabel()
	}
	if l.DueUS <= 0 || at-l.Planned() <= lateUS+c.usual {
		return label{}
	}
	if m := c.cutDelayLabel(l.DueUS, at); m != (label{}) {
		return m
	}
	return label{affected: t.attacked(at)}
}

// cutDelayLabel labels a late message whose planned moment is close enough to a
// cut of the device to be delayed by it.
func (p *peer) cutDelayLabel(due, at int64) label {
	for _, e := range p.cuts {
		if due >= e.start-1_000_000 && due <= e.end+cutTail && e.covers(at, cutTail) {
			return cutLabel(e.as)
		}
	}
	return label{}
}

// handshakeLabel labels CONNECT and CONNACK. Other packets that are not messages
// have no label.
func (c *client) handshakeLabel(p pcap.Packet) (label, error) {
	if p.Type != 1 && p.Type != 2 {
		return label{}, nil
	}
	if !c.perMessage || c.number < 0 {
		return c.reconnectLabel(), nil
	}
	// With a connection per message, the handshake is as late as the message.
	l, err := c.first(c.number)
	if l != nil && p.AtUS-l.Planned() > lateUS+c.usual {
		return c.cutDelayLabel(l.DueUS, p.AtUS), nil
	}
	return label{}, err
}

// reconnectLabel labels the first connection a device opens after the start of a
// cut, and the failed attempts before it.
func (c *client) reconnectLabel() label {
	before := c.conns[c.number-1]
	for _, e := range c.cuts {
		if !e.covers(c.conns[c.number].opened, cutTail) {
			continue
		}
		if c.number < 0 || before != nil && before.opened > 0 && before.opened < e.start {
			return cutLabel(e.as)
		}
	}
	return label{}
}

func cutLabel(as string) label {
	return label{affected: as == "attack", fault: as == "fault"}
}

// programLabel labels the traffic of a program or an external machine by the
// command that was the latest to start when the connection was opened.
func (p *peer) programLabel(opened int64) (m label) {
	for _, e := range p.programs {
		if opened >= e.start-100_000 && opened <= e.end+5_000_000 {
			m = classLabel(e.as)
		}
	}
	return m
}

func (t *table) cells(p pcap.Packet, name, role string, msg *published, m label) []string {
	bit := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	seconds := func(us int64) string { return strconv.FormatFloat(float64(us-t.spec.StartUS)/1e6, 'f', 6, 64) }
	src, dst, dir := p.Conn.Client, p.Conn.Server, "up"
	if !p.Up {
		src, dst, dir = dst, src, "down"
	}
	c := []string{
		strconv.Itoa(p.Frame), seconds(p.AtUS), src, dst, strconv.Itoa(p.Conn.ID), name, role, dir, p.Name(), p.Topic,
		"", "", "", "", // qos, retain, dup, id
		strconv.Itoa(p.Len), p.Payload,
		"", "", "", "", "", "", "", "", "", "", "", // group to effect, from the log line
		bit(m.attack), bit(m.affected), bit(m.fault),
	}
	if p.Type == 3 {
		c[10], c[11], c[12] = strconv.Itoa(int(p.QoS)), bit(p.Retain), bit(p.Dup)
	}
	if p.ID > 0 {
		c[13] = strconv.Itoa(p.ID)
	}
	if msg == nil || msg.line == nil {
		return c
	}
	l := msg.line
	c[16] = l.Group
	if l.Row != nil {
		c[17] = strconv.Itoa(*l.Row)
	} else if l.Rows != nil {
		var rows []string
		for g, r := range l.Rows {
			rows = append(rows, g+":"+strconv.Itoa(r))
		}
		sort.Strings(rows)
		c[17] = strings.Join(rows, "|")
	}
	if l.DueUS > 0 {
		c[18], c[19] = seconds(l.DueUS), strconv.FormatFloat(float64(p.AtUS-l.DueUS)/1000, 'f', 3, 64)
	}
	c[20], c[21], c[22] = l.Original, strings.Join(l.Changed, "|"), l.Module
	if l.Strength != 0 {
		c[23] = strconv.FormatFloat(l.Strength, 'g', -1, 64)
	}
	if l.Event != 0 {
		c[24] = strconv.Itoa(l.Event)
	}
	c[25], c[26] = l.Cause, l.Effect
	return c
}
