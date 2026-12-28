// SPDX-License-Identifier: AGPL-3.0-or-later

package export

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/pcap"
)

type event struct {
	id         int
	device     string
	verb, as   string
	module     bool // a module opens no connections
	start, end int64
	executed   bool // the log of the device has the command
}

func (e *event) covers(t, tail int64) bool { return t >= e.start && t <= e.end+tail }

// loadEvents reads the commands. Their exact times are in the logs of the devices.
func loadEvents(dir string, spec *config.Spec) ([]*event, error) {
	f, err := os.Open(filepath.Join(dir, "commands.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []*event
	for d := json.NewDecoder(f); d.More(); {
		var c struct {
			AtUS   int64  `json:"at_us"`
			Event  int    `json:"event"`
			Device string `json:"device"`
			Text   string `json:"text"`
			As     string `json:"as"`
		}
		if err := d.Decode(&c); err != nil {
			return nil, err
		}
		verb, _, _ := strings.Cut(c.Text, " ")
		out = append(out, &event{id: c.Event, device: c.Device, verb: verb, as: c.As, start: c.AtUS, end: spec.EndUS})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out, nil
}

// peer is a client of the broker: a device, a listener or an external machine.
type peer struct {
	name, role string
	perMessage bool                // opens a connection for every message
	ports      map[int][]int       // local port -> connection numbers
	conns      map[int]*connection // by the number in the log
	cuts       []*event
	programs   []*event
	usual      int64 // usual lateness of its messages, µs

	path  string
	log   *os.File
	lines *bufio.Scanner
	next  *agent.Line // the first message that has not been read; nil at the end
}

// connection is a connection in the log of a device. The messages are read together
// with the capture, so that only a few of them are in memory.
type connection struct {
	opened   int64 // 0 if the log has no address
	messages int
	unread   int           // of the messages
	waiting  []*agent.Line // messages that have been read, but have no packet yet
}

// load reads the connections and the commands from the log.
func (p *peer) load(events []*event) (err error) {
	if p.log, err = os.Open(p.path); err != nil {
		return err
	}
	if err := p.rewind(); err != nil {
		return err
	}
	failed := 0
	for {
		l, err := p.line()
		if l == nil {
			return err
		}
		switch l.Type {
		case "connect", "connect-failed":
			n := l.Conn
			if l.Type == "connect-failed" { // has no number in the log: -1, -2, ...
				failed--
				n = failed
			}
			if i := strings.LastIndexByte(l.Local, ':'); i >= 0 {
				port, _ := strconv.Atoi(l.Local[i+1:])
				p.ports[port] = append(p.ports[port], n)
				p.connection(n).opened = l.AtUS
			}
		case "message":
			p.connection(l.Conn).messages++
		case "command", "command-end":
			for _, e := range events {
				if e.id != l.Event || e.device != p.name {
					continue
				}
				if l.Type == "command" { // commands.jsonl has the time after the device's answer
					e.executed = true
					e.start = min(e.start, l.AtUS)
					e.module = l.Kind == "module"
				} else {
					e.end = l.AtUS
				}
			}
		}
	}
}

func (p *peer) connection(number int) *connection {
	c := p.conns[number]
	if c == nil {
		c = &connection{}
		p.conns[number] = c
	}
	return c
}

func (p *peer) rewind() error {
	_, err := p.log.Seek(0, io.SeekStart)
	p.lines = bufio.NewScanner(p.log)
	p.lines.Buffer(make([]byte, 1<<16), 1<<30)
	return err
}

// line returns the next line of the log, or nil at the end.
func (p *peer) line() (*agent.Line, error) {
	if !p.lines.Scan() {
		return nil, p.lines.Err()
	}
	l := &agent.Line{}
	if err := json.Unmarshal(p.lines.Bytes(), l); err != nil {
		return nil, fmt.Errorf("%s: %w", p.path, err)
	}
	return l, nil
}

// restart goes back to the first message for another pass over the capture.
func (p *peer) restart() error {
	for _, c := range p.conns {
		c.unread, c.waiting = c.messages, nil
	}
	if err := p.rewind(); err != nil {
		return err
	}
	return p.advance()
}

func (p *peer) advance() (err error) {
	for {
		if p.next, err = p.line(); p.next == nil || p.next.Type == "message" {
			return err
		}
	}
}

// read passes the next message on to its connection.
func (p *peer) read() error {
	c := p.conns[p.next.Conn]
	c.waiting = append(c.waiting, p.next)
	c.unread--
	return p.advance()
}

// match finds the log line of a published packet, or returns nil. Lines and packets of
// one connection are in the same order; lines without a packet are skipped. The time
// of a line is taken before the message is sent, so later lines are not searched.
func (p *peer) match(number int, x pcap.Packet) (*agent.Line, error) {
	const clockStep = 1_000_000 // in case the clock has been set back in between
	c := p.conns[number]
	for i := 0; ; i++ {
		for i == len(c.waiting) {
			if p.next == nil || p.next.AtUS > x.AtUS+clockStep {
				return nil, nil
			}
			if err := p.read(); err != nil {
				return nil, err
			}
		}
		if l := c.waiting[i]; l.Topic == x.Topic && l.Payload != nil && *l.Payload == x.Payload {
			c.waiting = c.waiting[i+1:]
			return l, nil
		}
	}
}

// first returns the first message of a connection that has no packet yet, or nil.
func (p *peer) first(number int) (*agent.Line, error) {
	c := p.conns[number]
	for len(c.waiting) == 0 {
		if c.unread == 0 {
			return nil, nil
		}
		if err := p.read(); err != nil {
			return nil, err
		}
	}
	return c.waiting[0], nil
}

// connNumber returns the number a connection has in the log of the device, or 0
// if the device did not open it. A gateway that connects for every message
// reuses its ports, so the time has to fit as well.
func (p *peer) connNumber(c *pcap.Conn) int {
	best, off := 0, int64(20_000_000)
	for _, n := range p.ports[c.Port] {
		d := c.AtUS - p.conns[n].opened
		if d < 0 {
			d = -d
		}
		if d < off {
			best, off = n, d
		}
	}
	return best
}
