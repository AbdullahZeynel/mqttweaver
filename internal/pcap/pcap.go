// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pcap reads a capture and returns its MQTT packets in the order they
// were completed on the wire. It reassembles TCP streams, so a packet that was
// split, retransmitted or reordered is seen exactly once. It also writes
// decrypted copies of TLS captures.
package pcap

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"unicode/utf8"
)

// Ports are the broker's listening ports: plain MQTT and MQTT over WebSocket.
type Ports struct{ MQTT, WebSocket int }

func (p Ports) has(port int) bool { return port != 0 && (port == p.MQTT || port == p.WebSocket) }

// Conn is one TCP connection to the broker.
type Conn struct {
	ID     int   // 1, 2, ... in the order they appear
	AtUS   int64 // capture time of its first frame
	Client string
	Port   int // client port
	Server string
	Closed bool // the broker has sent FIN or RST, so later client data is not read
	up     stream
	down   stream
	tls    *session // nil when the network is not encrypted
	broken bool     // cannot be decrypted
}

// Report counts what could not be read from a capture.
type Report struct {
	Unread int // connections that could not be decrypted
	Holes  int // gaps in a TCP stream where frames are missing
}

// Packet is one MQTT control packet.
type Packet struct {
	Frame   int   // frame that carried its last byte, from 1
	AtUS    int64 // capture time of that frame
	Conn    *Conn
	Up      bool // from the client to the broker
	Type    byte
	Topic   string
	Payload string
	QoS     byte
	Retain  bool
	Dup     bool
	ID      int
	Len     int
	Client  string // CONNECT only
}

var names = [...]string{
	"", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
	"SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH",
}

// Name is the packet type as in the MQTT specification.
func (p Packet) Name() string { return names[p.Type] }

// stream is one direction of a connection.
type stream struct {
	next    uint32            // next expected sequence number
	known   bool              // next has been initialised
	pending map[uint32][]byte // out-of-order segments by sequence number
	raw     partial           // reassembled bytes not yet decrypted; TLS only
	ws      *wsStream         // set for MQTT over WebSocket
	buf     partial           // MQTT bytes not yet split into packets
	lost    bool              // after a gap: discard until a segment looks like a packet
	broken  bool              // not valid MQTT
}

// partial holds the first bytes of a TLS record, WebSocket frame or MQTT packet until
// the others arrive.
type partial []byte

// with returns the bytes held so far, followed by b.
func (p *partial) with(b []byte) []byte {
	if len(*p) == 0 {
		return b
	}
	*p = append(*p, b...)
	return *p
}

// keep holds what follows the first n bytes of all, the result of with.
func (p *partial) keep(all []byte, n int) {
	switch {
	case n == len(all):
		*p = nil
	case len(*p) == 0:
		*p = bytes.Clone(all[n:])
	case n > 0:
		*p = append((*p)[:0], all[n:]...)
	}
}

// key identifies a TCP connection to the broker.
type key struct {
	client, server         [4]byte
	clientPort, serverPort uint16
}

// Read calls visit for every MQTT packet. keys is nil if the capture is not encrypted.
func Read(path string, ports Ports, keys Keys, visit func(Packet) error) (Report, error) {
	conns := map[key]*Conn{}
	count := 0
	var rep Report
	var text []byte // decrypted data of one frame
	err := frames(path, func(frame int, at int64, data []byte) error {
		s, ok := segmentOf(data)
		if !ok || !ports.has(s.dstPort) && !ports.has(s.srcPort) {
			return nil
		}
		k, up := connKey(s, ports)
		c := conns[k]
		if c == nil || up && s.syn && !s.ack {
			if c != nil && c.up.known && s.seq+1 == c.up.next {
				return nil // retransmitted SYN
			}
			count++
			c = &Conn{ID: count, AtUS: at, Client: net.IP(k.client[:]).String(), Port: int(k.clientPort), Server: net.IP(k.server[:]).String()}
			if keys != nil {
				c.tls = &session{keys: keys}
			}
			if int(k.serverPort) == ports.WebSocket {
				c.up.ws, c.down.ws = &wsStream{}, &wsStream{}
			}
			conns[k] = c
		}
		c.Closed = c.Closed || !up && (s.fin || s.rst)
		dir, other := &c.down, &c.up
		if up {
			dir, other = other, dir
		}
		if s.ack && other.skipGap(s.ackNum) {
			if rep.Holes++; c.tls != nil && !c.broken {
				c.fail() // TLS records cannot be decrypted past a gap
				rep.Unread++
			}
		}
		b := dir.add(s)
		if c.broken {
			return nil
		}
		if c.tls != nil {
			text = text[:0]
			err := dir.decrypt(c.tls, !up, b, func(_ int, plain []byte) error {
				text = append(text, plain...)
				return nil
			})
			if err != nil {
				c.fail() // skip this connection, keep reading the others
				rep.Unread++
				return nil
			}
			b = text
		}
		err := dir.packets(b, func(p Packet) error {
			p.Frame, p.AtUS, p.Conn, p.Up = frame, at, c, up
			return visit(p)
		})
		if dir.finished(s) {
			dir.raw, dir.buf = nil, nil
			if c.tls != nil {
				c.tls.forget(!up)
			}
		}
		return err
	})
	return rep, err
}

// fail marks a connection that cannot be decrypted, and frees its memory.
func (c *Conn) fail() {
	c.broken, c.tls = true, nil
	c.up.raw, c.up.buf, c.down.raw, c.down.buf = nil, nil, nil, nil
}

// packets calls visit for every MQTT packet that is complete with the bytes b.
func (d *stream) packets(b []byte, visit func(Packet) error) error {
	if len(b) == 0 || d.broken {
		return nil
	}
	if d.ws != nil {
		b = d.ws.unwrap(b)
	}
	if d.lost && len(b) > 0 {
		if !looksLikePacket(b) {
			return nil
		}
		d.lost = false
	}
	all, n := d.buf.with(b), 0
	for {
		p, size := d.packet(all[n:])
		if size == 0 {
			break
		}
		n += size
		if err := visit(p); err != nil {
			return err
		}
	}
	if d.buf.keep(all, n); d.broken {
		d.buf = nil
	}
	return nil
}

// decrypt calls onRecord for every TLS record that is complete with the bytes b, with
// the length of the record and its application data. The data is decrypted in place.
func (d *stream) decrypt(s *session, server bool, b []byte, onRecord func(size int, plain []byte) error) error {
	all, n := d.raw.with(b), 0
	for len(all)-n >= 5 {
		size := 5 + int(binary.BigEndian.Uint16(all[n+3:]))
		if len(all)-n < size {
			break
		}
		plain, err := s.record(server, all[n:n+5], all[n+5:n+size])
		if err == nil {
			err = onRecord(size, plain)
		}
		if err != nil {
			return err
		}
		n += size
	}
	d.raw.keep(all, n)
	return nil
}

// frames calls visit for every frame of a pcap file. data is valid until visit
// returns, and visit can overwrite it.
func frames(path string, visit func(frame int, atUS int64, data []byte) error) error {
	c, err := openCapture(path)
	if err != nil {
		return err
	}
	defer c.Close()
	for frame := 1; ; frame++ {
		at, data, err := c.next()
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = visit(frame, at, data)
		}
		if err != nil {
			return err
		}
	}
}

// capture reads the frames of a pcap file.
type capture struct {
	*os.File
	r     *bufio.Reader
	order binary.ByteOrder
	unit  int64 // time stamps in a microsecond
	data  []byte
}

func openCapture(path string) (*capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	c := &capture{File: f, r: bufio.NewReaderSize(f, 1<<20)}
	if err := c.header(); err != nil {
		f.Close()
		return nil, err
	}
	return c, nil
}

func (c *capture) header() error {
	var head [24]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return fmt.Errorf("the capture is empty: %w", err)
	}
	c.order, c.unit = binary.LittleEndian, 1
	switch binary.LittleEndian.Uint32(head[:]) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		c.unit = 1000
	case 0xd4c3b2a1:
		c.order = binary.BigEndian
	case 0x4d3cb2a1:
		c.order, c.unit = binary.BigEndian, 1000
	default:
		return errors.New("not a pcap file")
	}
	if link := c.order.Uint32(head[20:]); link != 1 {
		return fmt.Errorf("expected an Ethernet capture, got link type %d", link)
	}
	return nil
}

// next returns the next frame, or io.EOF at the end. data is valid until the next
// call. The last record may be truncated; it is not returned.
func (c *capture) next() (atUS int64, data []byte, err error) {
	head, err := c.r.Peek(16)
	if err != nil {
		return 0, nil, err
	}
	at, size := int64(c.order.Uint32(head))*1e6+int64(c.order.Uint32(head[4:]))/c.unit, int(c.order.Uint32(head[8:]))
	c.r.Discard(16)
	c.data = slices.Grow(c.data[:0], size)[:size]
	if _, err := io.ReadFull(c.r, c.data); err != nil {
		return 0, nil, io.EOF
	}
	return at, c.data, nil
}

// skipGap detects that the peer acknowledged data which is not in the capture,
// and moves the stream past the missing bytes.
func (d *stream) skipGap(acked uint32) bool {
	if !d.known || int32(acked-d.next) <= 0 {
		return false
	}
	next, found := acked, false
	for seq := range d.pending {
		if int32(seq-d.next) > 0 && int32(next-seq) > 0 {
			next, found = seq, true
		}
	}
	if !found && int32(acked-d.next) == 1 {
		d.next = acked // a FIN takes one sequence number
		return false
	}
	d.next, d.raw, d.buf, d.lost = next, nil, nil, true
	if d.ws != nil {
		d.ws.rest = nil
	}
	return true
}

// looksLikePacket reports whether b plausibly starts an MQTT packet. After a gap
// the stream may resume inside a payload, where any byte can pass for a packet
// type, so the body is checked too.
func looksLikePacket(b []byte) bool {
	size, n := 0, 1
	for ; ; n++ {
		if n >= len(b) || n > 4 {
			return false
		}
		if size |= int(b[n]&127) << (7 * (n - 1)); b[n]&128 == 0 {
			break
		}
	}
	body := b[n+1:]
	if len(body) > size {
		body = body[:size]
	}
	starts := func(s string) bool { return strings.HasPrefix(string(body[:min(len(body), len(s))]), s) }
	switch b[0] {
	case 0x10: // CONNECT
		return starts("\x00\x04MQTT") || starts("\x00\x06MQIsdp")
	case 0x20, 0x40, 0x50, 0x62, 0x70, 0xb0: // CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK
		return size == 2
	case 0x82, 0x90, 0xa2: // SUBSCRIBE, SUBACK, UNSUBSCRIBE
		return size > 2 && size < 1<<16
	case 0xc0, 0xd0, 0xe0: // PINGREQ, PINGRESP, DISCONNECT
		return size == 0
	}
	if b[0]>>4 != 3 || b[0]&6 == 6 || len(body) < 3 { // PUBLISH; QoS 3 is invalid
		return false
	}
	topic := int(binary.BigEndian.Uint16(body))
	return topic > 0 && 2+topic <= size && utf8.Valid(body[2:min(2+topic, len(body))]) && !bytes.ContainsAny(body[2:min(2+topic, len(body))], "\x00+#")
}

// wsStream extracts the MQTT bytes from one direction of a WebSocket connection.
type wsStream struct {
	upgraded bool // past the HTTP upgrade exchange
	broken   bool // not valid WebSocket
	rest     partial
}

func (w *wsStream) unwrap(b []byte) (out []byte) {
	if w.broken {
		return nil
	}
	all, n := w.rest.with(b), 0
	if !w.upgraded {
		if i := bytes.Index(all, []byte("\r\n\r\n")); i >= 0 {
			w.upgraded, n = true, i+4
		}
	}
	for w.upgraded {
		data, size := w.frame(all[n:])
		if size == 0 {
			break
		}
		out = append(out, data...)
		n += size
	}
	if w.rest.keep(all, n); w.broken {
		w.rest = nil
	}
	return out
}

// frame returns the MQTT bytes of the WebSocket frame at the start of b, and the
// length of the frame, or 0 if it is not complete.
func (w *wsStream) frame(b []byte) (data []byte, length int) {
	if len(b) < 2 {
		return nil, 0
	}
	size, n := int(b[1]&127), 2
	switch size {
	case 126:
		if len(b) < 4 {
			return nil, 0
		}
		size, n = int(binary.BigEndian.Uint16(b[2:])), 4
	case 127:
		if len(b) < 10 {
			return nil, 0
		}
		size, n = int(min(binary.BigEndian.Uint64(b[2:]), 1<<40)), 10
	}
	if size > 1<<28 {
		w.broken = true
		return nil, 0
	}
	var mask []byte
	if b[1]&128 != 0 {
		if len(b) < n+4 {
			return nil, 0
		}
		mask, n = b[n:n+4], n+4
	}
	if len(b) < n+size {
		return nil, 0
	}
	if b[0]&15 > 2 { // a control frame, not a continuation, text or binary
		return nil, n + size
	}
	data = b[n : n+size]
	if mask != nil {
		for i := range data {
			data[i] ^= mask[i%4]
		}
	}
	return data, n + size
}

type segment struct {
	src, dst           [4]byte
	srcPort, dstPort   int
	seq, ackNum        uint32
	syn, ack, fin, rst bool
	data               []byte
}

func segmentOf(b []byte) (s segment, ok bool) {
	if len(b) < 34 || b[12] != 8 || b[13] != 0 { // IPv4
		return s, false
	}
	ip := b[14:]
	head, total := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:]))
	if ip[9] != 6 || len(ip) < total || total < head+20 { // TCP
		return s, false
	}
	tcp := ip[head:total]
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return s, false
	}
	return segment{
		src:     [4]byte(ip[12:]),
		dst:     [4]byte(ip[16:]),
		srcPort: int(binary.BigEndian.Uint16(tcp)),
		dstPort: int(binary.BigEndian.Uint16(tcp[2:])),
		seq:     binary.BigEndian.Uint32(tcp[4:]),
		ackNum:  binary.BigEndian.Uint32(tcp[8:]),
		syn:     tcp[13]&2 != 0,
		ack:     tcp[13]&16 != 0,
		fin:     tcp[13]&1 != 0,
		rst:     tcp[13]&4 != 0,
		data:    tcp[off:],
	}, true
}

// add reassembles a segment: retransmitted bytes are dropped and out-of-order
// segments are buffered. It returns the new in-order bytes, which can be those of s.
func (d *stream) add(s segment) (fresh []byte) {
	if s.syn {
		d.next, d.known = s.seq+1, true
		return nil
	}
	if len(s.data) == 0 {
		return nil
	}
	if !d.known { // the capture began after the SYN
		d.next, d.known = s.seq, true
	}
	if s.seq == d.next && len(d.pending) == 0 {
		d.next += uint32(len(s.data))
		return s.data
	}
	if d.pending == nil {
		d.pending = map[uint32][]byte{}
	}
	if old, ok := d.pending[s.seq]; !ok || len(old) < len(s.data) {
		d.pending[s.seq] = bytes.Clone(s.data)
	}
	for again := true; again; {
		again = false
		for seq, data := range d.pending {
			skip := int32(d.next - seq) // bytes already delivered
			if skip < 0 {
				continue
			}
			delete(d.pending, seq)
			if int(skip) < len(data) {
				fresh = append(fresh, data[skip:]...)
				d.next += uint32(len(data)) - uint32(skip)
				again = true
			}
		}
	}
	if len(d.pending) == 0 {
		d.pending = nil
	}
	return fresh
}

// finished reports whether s ends the stream and nothing before it is missing.
func (d *stream) finished(s segment) bool { return s.fin && d.next == s.seq+uint32(len(s.data)) }

// packet returns the MQTT packet at the start of b and its length, or 0 if it is not
// complete.
func (d *stream) packet(b []byte) (p Packet, length int) {
	if len(b) < 2 {
		return p, 0
	}
	size, n, shift := 0, 1, 0
	for {
		if n >= len(b) {
			return p, 0
		}
		size |= int(b[n]&127) << shift
		n++
		if b[n-1]&128 == 0 {
			break
		}
		if shift += 7; shift > 21 {
			d.broken = true // not MQTT
			return p, 0
		}
	}
	if len(b) < n+size {
		return p, 0
	}
	p.Type, p.Len = b[0]>>4, n+size
	if p.Type == 0 {
		d.broken = true
		return p, 0
	}
	body := b[n : n+size]
	text := func() string {
		if len(body) < 2 || len(body) < 2+int(binary.BigEndian.Uint16(body)) {
			body = nil
			return ""
		}
		l := int(binary.BigEndian.Uint16(body))
		s := string(body[2 : 2+l])
		body = body[2+l:]
		return s
	}
	switch p.Type {
	case 1:
		text() // protocol name
		if len(body) >= 4 {
			body = body[4:] // level, flags, keep alive
			p.Client = text()
		}
	case 3:
		p.QoS, p.Retain, p.Dup = b[0]>>1&3, b[0]&1 != 0, b[0]&8 != 0
		p.Topic = text()
		if p.QoS > 0 && len(body) >= 2 {
			p.ID = int(binary.BigEndian.Uint16(body))
			body = body[2:]
		}
		p.Payload = string(body)
	case 4, 5, 6, 7, 8, 9, 10, 11:
		if len(body) >= 2 {
			p.ID = int(binary.BigEndian.Uint16(body))
		}
	}
	return p, p.Len
}
