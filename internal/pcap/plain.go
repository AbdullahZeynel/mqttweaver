// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
)

// Plain writes a decrypted copy of an encrypted capture. Frames keep their
// timestamps but carry the plaintext, use the broker ports in plainPorts, and
// have lengths, sequence numbers and checksums to match. Frames that only
// carried TLS data are left out, as are connections that cannot be decrypted;
// the Report counts the latter.
//
// The capture is read twice: first to find the TLS records and the connections that
// cannot be decrypted, then to write the copy. The plaintext of a long capture would
// not fit in memory, so it is decrypted both times.
func Plain(from, to string, ports, plainPorts Ports, keys Keys) (Report, error) {
	length := 0 // in frames; the capture may still be growing
	index := &follower{ports: ports, keys: keys, latest: map[key]*plainConn{}, record: func(c *plainConn, up bool, size int, plain []byte) error {
		return c.flow(up).index(size, len(plain))
	}}
	err := frames(from, func(frame int, _ int64, data []byte) error {
		length = frame
		index.frame(segmentOf(data))
		return nil
	})
	if err != nil {
		return index.report, err
	}

	out, err := os.Create(to)
	if err != nil {
		return index.report, err
	}
	defer out.Close()
	w := bufio.NewWriterSize(out, 1<<20)
	var head [24]byte
	binary.LittleEndian.PutUint32(head[0:], 0xa1b2c3d4) // microseconds, little endian
	binary.LittleEndian.PutUint16(head[4:], 2)
	binary.LittleEndian.PutUint16(head[6:], 4)
	binary.LittleEndian.PutUint32(head[8:], 0)
	binary.LittleEndian.PutUint32(head[12:], 0)
	binary.LittleEndian.PutUint32(head[16:], 262144)
	binary.LittleEndian.PutUint32(head[20:], 1)
	w.Write(head[:])

	reader := &follower{ports: ports, keys: keys, latest: map[key]*plainConn{}, record: func(c *plainConn, up bool, _ int, plain []byte) error {
		if c := index.conns[c.number]; !c.broken {
			f := c.flow(up)
			f.plain = append(f.plain, plain...)
		}
		return nil
	}}
	var queue []queued // frames that wait for the end of a TLS record
	err = frames(from, func(frame int, at int64, data []byte) error {
		if frame > length {
			return io.EOF
		}
		q := queued{at: at}
		if s, ok := segmentOf(data); ok && (ports.has(s.dstPort) || ports.has(s.srcPort)) {
			c, up := reader.frame(s, true)
			if c == nil || index.conns[c.number].broken {
				return nil
			}
			q.segment, q.conn, q.up = s, index.conns[c.number], up
		}
		q.data = bytes.Clone(data)
		for queue = append(queue, q); len(queue) > 0 && queue[0].ready(); queue = queue[1:] {
			at, data := queue[0].at, queue[0].data
			if queue[0].conn != nil {
				if data = queue[0].rewrite(ports, plainPorts); data == nil {
					continue
				}
			}
			var rec [16]byte
			binary.LittleEndian.PutUint32(rec[0:], uint32(at/1e6))
			binary.LittleEndian.PutUint32(rec[4:], uint32(at%1e6))
			binary.LittleEndian.PutUint32(rec[8:], uint32(len(data)))
			binary.LittleEndian.PutUint32(rec[12:], uint32(len(data)))
			w.Write(rec[:])
			if _, err := w.Write(data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && err != io.EOF {
		return index.report, err
	}
	if len(queue) > 0 {
		return index.report, fmt.Errorf("%s has changed while it was being decrypted", from)
	}
	return index.report, errors.Join(w.Flush(), out.Close())
}

// flow is one direction of a connection, with the mapping from TLS stream
// offsets to plaintext offsets.
type flow struct {
	stream
	isn  uint32
	ends []uint32 // TLS stream offset at the end of each record
	data []uint32 // plaintext offset at the same point
	top  uint32   // sequence number after the last byte seen
	back uint32   // how far before top a segment may begin, because of retransmissions

	// The rest is only used while the copy is written.
	plain   []byte // plaintext that may still be needed, starting at offset first
	first   uint32
	done    uint32 // plaintext offset after the last byte written
	written bool   // at least one frame has been written
	lastAck uint32 // last acknowledgement number written, in plaintext space
	finSent bool
}

// index adds a TLS record.
func (f *flow) index(size, plain int) error {
	var e, d uint32
	if n := len(f.ends); n > 0 {
		e, d = f.ends[n-1], f.data[n-1]
	}
	if e+uint32(size) < e {
		return errors.New("more than 4 GB in one direction of a connection")
	}
	f.ends, f.data = append(f.ends, e+uint32(size)), append(f.data, d+uint32(plain))
	return nil
}

// track updates isn, top and back. It has to be called before add.
func (f *flow) track(s segment) {
	if s.syn {
		f.isn, f.top = s.seq, s.seq+1
		return
	}
	if len(s.data) == 0 {
		return
	}
	if !f.known { // the SYN is not in the capture
		f.isn, f.top = s.seq-1, s.seq
	}
	if n := int32(f.top - s.seq); n > 0 {
		f.back = max(f.back, uint32(n))
	}
	if end := s.seq + uint32(len(s.data)); int32(end-f.top) > 0 {
		f.top = end
	}
}

// forget is called when plaintext up to the given offset is written. It drops what no
// later frame can need.
func (f *flow) forget(end uint32) {
	f.done = max(f.done, end)
	if f.done > f.first+f.back {
		n := f.done - f.back - f.first
		f.plain, f.first = f.plain[n:], f.first+n
	}
}

// plainOffset converts a TLS stream offset to a plaintext offset. Within a
// record, plaintext bytes map one to one to the bytes after the 5-byte header,
// so no rewritten frame is longer than the original.
func (f *flow) plainOffset(n uint32) uint32 {
	i := sort.Search(len(f.ends), func(i int) bool { return f.ends[i] > n })
	var end, data uint32
	if i > 0 {
		end, data = f.ends[i-1], f.data[i-1]
	}
	if i == len(f.ends) || n < end+5 {
		return data
	}
	return min(data+n-end-5, f.data[i])
}

// plainSeq converts a sequence number of the encrypted stream.
func (f *flow) plainSeq(n uint32) uint32 { return f.isn + 1 + f.plainOffset(n-f.isn-1) }

// rewriteSACK converts the block edges of any SACK option in the TCP options o,
// in place. Blocks that become empty are replaced by NOPs. It reports whether a
// block remains.
func (f *flow) rewriteSACK(o []byte) (left bool) {
	for len(o) >= 2 && o[0] != 0 {
		if o[0] == 1 { // NOP
			o = o[1:]
			continue
		}
		size := int(o[1])
		if size < 2 || size > len(o) {
			break
		}
		if o[0] == 5 {
			n := 2
			for b := o[2:size]; len(b) >= 8; b = b[8:] {
				from, to := f.plainSeq(binary.BigEndian.Uint32(b)), f.plainSeq(binary.BigEndian.Uint32(b[4:]))
				if from != to { // empty: the block held only TLS overhead
					binary.BigEndian.PutUint32(o[n:], from)
					binary.BigEndian.PutUint32(o[n+4:], to)
					n += 8
				}
			}
			if o[1] = byte(n); n == 2 {
				n = 0
			}
			for i := n; i < size; i++ {
				o[i] = 1
			}
			left = left || n > 0
		}
		o = o[size:]
	}
	return left
}

type plainConn struct {
	number   int // in order of appearance
	tls      *session
	up, down flow
	broken   bool // cannot be decrypted
}

func (c *plainConn) flow(up bool) *flow {
	if up {
		return &c.up
	}
	return &c.down
}

// connKey identifies the connection of a segment; up means client to broker.
func connKey(s segment, ports Ports) (k key, up bool) {
	if ports.has(s.dstPort) {
		return key{s.src, s.dst, uint16(s.srcPort), uint16(s.dstPort)}, true
	}
	return key{s.dst, s.src, uint16(s.dstPort), uint16(s.srcPort)}, false
}

// follower decrypts the connections of a capture, one frame at a time.
type follower struct {
	ports  Ports
	keys   Keys
	conns  []*plainConn
	latest map[key]*plainConn // the last connection of each address pair
	record func(c *plainConn, up bool, size int, plain []byte) error
	report Report
}

// frame reads the segment of the next frame and calls record for every TLS record that
// it completes. It returns the connection, or nil if there is none to follow.
func (r *follower) frame(s segment, ok bool) (c *plainConn, up bool) {
	if !ok || !r.ports.has(s.dstPort) && !r.ports.has(s.srcPort) {
		return nil, false
	}
	k, up := connKey(s, r.ports)
	c = r.latest[k]
	if up && s.syn && !s.ack && (c == nil || c.up.isn != s.seq) {
		c = &plainConn{number: len(r.conns), tls: &session{keys: r.keys}}
		r.conns, r.latest[k] = append(r.conns, c), c
	}
	if c == nil {
		return nil, up // no SYN in the capture, so it cannot be decrypted
	}
	if s.ack && c.flow(!up).skipGap(s.ackNum) {
		if r.report.Holes++; !c.broken {
			c.broken = true
			r.report.Unread++
		}
	}
	f := c.flow(up)
	f.track(s)
	fresh := f.add(s)
	if c.broken {
		return c, up
	}
	if err := f.decrypt(c.tls, !up, fresh, func(size int, plain []byte) error { return r.record(c, up, size, plain) }); err != nil {
		c.broken = true
		r.report.Unread++
	}
	if f.finished(s) {
		c.tls.forget(!up)
	}
	return c, up
}

// queued is a frame that has not been written yet. conn is nil if it does not belong to
// a connection to the broker and is copied as it is.
type queued struct {
	at      int64
	data    []byte
	segment segment
	conn    *plainConn
	up      bool
}

// ready reports whether all of the plaintext of the frame has been decrypted.
func (q *queued) ready() bool {
	if q.conn == nil || len(q.segment.data) == 0 {
		return true
	}
	f := q.conn.flow(q.up)
	return f.plainOffset(q.segment.seq+uint32(len(q.segment.data))-f.isn-1) <= f.first+uint32(len(f.plain))
}

// rewrite returns the plaintext version of the frame, or nil if it is to be left out.
func (q *queued) rewrite(ports, plainPorts Ports) []byte {
	frame, s, up := q.data, q.segment, q.up
	me, peer := q.conn.flow(up), q.conn.flow(!up)
	head := 14 + int(frame[14]&15)*4
	tcp := head + int(frame[head+12]>>4)*4
	flags := frame[head+13]
	const fin, syn, rst, push, ack = 1, 2, 4, 8, 16

	var body []byte
	seq := s.seq
	if flags&syn == 0 {
		from := s.seq - me.isn - 1
		a, b := me.plainOffset(from), me.plainOffset(from+uint32(len(s.data)))
		if b > a {
			body = me.plain[a-me.first : b-me.first]
			me.forget(b)
		}
		seq = me.isn + 1 + a
		if from > 0 && flags&fin == 0 && len(s.data) == 0 && from == me.length()+1 {
			seq++ // sent after this side's FIN
		}
	}
	ackNum := binary.BigEndian.Uint32(frame[head+8:])
	if flags&ack != 0 {
		n := ackNum - peer.isn - 1
		extra := uint32(0)
		if ackNum != peer.isn+1 && n == peer.length()+1 { // acknowledges the FIN
			n, extra = n-1, 1
		}
		ackNum = peer.isn + 1 + peer.plainOffset(n) + extra
	}
	out := append([]byte(nil), frame[:tcp]...)
	sacked := peer.rewriteSACK(out[head+20:])
	if len(body) == 0 && flags&(syn|fin|rst) == 0 && me.written && ackNum == me.lastAck && !sacked {
		return nil // carried or acknowledged only TLS data
	}
	if flags&rst != 0 && me.finSent {
		return nil // RST sent for a TLS close_notify that arrived on a closed socket
	}
	me.written, me.lastAck, me.finSent = true, ackNum, me.finSent || flags&fin != 0

	out = append(out, body...)
	port, portAt := s.srcPort, head
	if up {
		port, portAt = s.dstPort, head+2
	}
	if port == ports.MQTT {
		port = plainPorts.MQTT
	} else {
		port = plainPorts.WebSocket
	}
	binary.BigEndian.PutUint16(out[portAt:], uint16(port))
	binary.BigEndian.PutUint32(out[head+4:], seq)
	binary.BigEndian.PutUint32(out[head+8:], ackNum)
	if len(body) == 0 {
		out[head+13] &^= push
	}
	binary.BigEndian.PutUint16(out[16:], uint16(len(out)-14))
	binary.BigEndian.PutUint16(out[24:], 0)
	binary.BigEndian.PutUint16(out[24:], ^checksum(out[14:head], 0))
	binary.BigEndian.PutUint16(out[head+16:], 0)
	pseudo := uint32(6) + uint32(len(out)-head)
	for i := 26; i < 34; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(out[i:]))
	}
	binary.BigEndian.PutUint16(out[head+16:], ^checksum(out[head:], pseudo))
	return out
}

// length is the number of TLS stream bytes seen in this direction.
func (f *flow) length() uint32 {
	if !f.known {
		return 0
	}
	return f.next - f.isn - 1
}

// checksum adds b to the partial sum s and returns the 16-bit one's complement
// sum (RFC 1071), not yet inverted.
func checksum(b []byte, s uint32) uint16 {
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
