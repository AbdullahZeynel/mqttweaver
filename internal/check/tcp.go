// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"encoding/binary"
	"slices"
)

// TCP flags.
const (
	flagFIN = 1 << iota
	flagSYN
	flagRST
	_
	flagACK
)

// address is an IPv4 address and a TCP port.
type address struct {
	ip   [4]byte
	port uint16
}

// segment is one TCP segment.
type segment struct {
	src, dst address
	seq, ack uint32
	flags    byte
	data     []byte
}

// parseSegment reads the TCP segment in an Ethernet frame. ok is false for
// anything else, for fragments of IP packets and for truncated frames.
func parseSegment(frame []byte) (s segment, ok bool) {
	be := binary.BigEndian
	if len(frame) < 14+20 || be.Uint16(frame[12:]) != 0x0800 {
		return s, false
	}
	packet := frame[14:]
	head, size := int(packet[0]&15)*4, int(be.Uint16(packet[2:]))
	const fragment = 0x3fff // more fragments, or an offset
	if packet[0]>>4 != 4 || head < 20 || packet[9] != 6 || be.Uint16(packet[6:])&fragment != 0 ||
		size > len(packet) || size < head+20 {
		return s, false
	}
	tcp := packet[head:size] // without the padding of short frames
	start := int(tcp[12]>>4) * 4
	if start < 20 || start > len(tcp) {
		return s, false
	}
	return segment{
		src:   address{[4]byte(packet[12:]), be.Uint16(tcp)},
		dst:   address{[4]byte(packet[16:]), be.Uint16(tcp[2:])},
		seq:   be.Uint32(tcp[4:]),
		ack:   be.Uint32(tcp[8:]),
		flags: tcp[13],
		data:  tcp[start:],
	}, true
}

// direction puts the data that one end of a TCP connection sends in order
// (RFC 9293). Sequence numbers wrap around, so only their differences count.
type direction struct {
	begun  bool
	closed bool   // it has sent FIN
	lost   bool   // a part is missing in the capture, so the rest cannot be read
	first  uint32 // sequence number before the first byte: that of the SYN
	next   uint32 // sequence number of the next byte in order
	last   uint32 // sequence number of the FIN
	early  []earlySegment
}

// finished reports whether everything up to the FIN has been read.
func (d *direction) finished() bool { return d.closed && d.next == d.last }

// earlySegment is data after a gap, until the gap is filled.
type earlySegment struct {
	seq  uint32
	at   int64
	data []byte
}

// receive takes the data of a segment and calls each for what is in order now.
func (d *direction) receive(at int64, seq uint32, data []byte, each func([]byte)) {
	if d.lost || len(data) == 0 {
		return
	}
	if int32(seq-d.next) > 0 {
		i, _ := slices.BinarySearchFunc(d.early, seq, func(e earlySegment, seq uint32) int { return int(int32(e.seq - seq)) })
		d.early = slices.Insert(d.early, i, earlySegment{seq, at, slices.Clone(data)})
		return
	}
	for {
		if known := int(d.next - seq); known < len(data) { // the rest is a retransmission
			d.next += uint32(len(data) - known)
			each(data[known:])
		}
		if len(d.early) == 0 || int32(d.early[0].seq-d.next) > 0 {
			return
		}
		seq, data = d.early[0].seq, d.early[0].data
		d.early = d.early[1:]
	}
}

// gapTimeout is how long data after a gap is kept once the gap is acknowledged.
const gapTimeout = 60 * second

// acknowledge takes an acknowledgement of the other end. What it has received is
// not sent again, so if a gap before it stays open, the recorder has missed a frame.
func (d *direction) acknowledge(at int64, ack uint32) {
	if len(d.early) > 0 && int32(ack-d.early[0].seq) >= 0 && at-d.early[0].at > gapTimeout {
		d.lost, d.early = true, nil
	}
}
