// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"testing"
)

// This file builds captures byte by byte: Ethernet, IPv4, TCP and MQTT. The
// test traffic is therefore independent of the player.

type endpoint struct {
	mac  [6]byte
	ip   [4]byte
	port uint16
}

type frame struct {
	at   int64 // µs, Unix
	data []byte
}

// wire collects frames; ids counts the IP packets of each sender.
type wire struct {
	frames []*frame
	ids    map[[4]byte]uint16
}

const (
	fin = 1
	syn = 2
	rst = 4
	psh = 8
	ack = 16
)

func (w *wire) tcp(at int64, from, to endpoint, seq, acked uint32, flags byte, payload []byte) *frame {
	if w.ids == nil {
		w.ids = map[[4]byte]uint16{}
	}
	w.ids[from.ip]++
	segment := binary.BigEndian.AppendUint16(nil, from.port)
	segment = binary.BigEndian.AppendUint16(segment, to.port)
	segment = binary.BigEndian.AppendUint32(segment, seq)
	segment = binary.BigEndian.AppendUint32(segment, acked)
	segment = append(segment, 5<<4, flags, 0xfa, 0xf0, 0, 0, 0, 0)
	segment = append(segment, payload...)
	pseudo := slices.Concat(from.ip[:], to.ip[:], []byte{0, 6}, binary.BigEndian.AppendUint16(nil, uint16(len(segment))))
	binary.BigEndian.PutUint16(segment[16:], checksum(append(pseudo, segment...)))

	header := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0}
	binary.BigEndian.PutUint16(header[2:], uint16(20+len(segment)))
	binary.BigEndian.PutUint16(header[4:], w.ids[from.ip])
	header = slices.Concat(header, from.ip[:], to.ip[:])
	binary.BigEndian.PutUint16(header[10:], checksum(header))
	return w.add(at, slices.Concat(to.mac[:], from.mac[:], []byte{8, 0}, header, segment))
}

func (w *wire) arp(at int64, from endpoint, target [4]byte) *frame {
	return w.add(at, slices.Concat(bytes.Repeat([]byte{0xff}, 6), from.mac[:], []byte{8, 6},
		[]byte{0, 1, 8, 0, 6, 4, 0, 1}, from.mac[:], from.ip[:], make([]byte, 6), target[:]))
}

func (w *wire) add(at int64, data []byte) *frame {
	f := &frame{at, data}
	w.frames = append(w.frames, f)
	return f
}

func checksum(b []byte) uint16 {
	sum := uint32(0)
	for i, c := range b {
		sum += uint32(c) << (8 * (1 - i%2))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// inOrder sorts the frames by time and returns them.
func (w *wire) inOrder() []*frame {
	slices.SortStableFunc(w.frames, func(a, b *frame) int { return int(a.at - b.at) })
	return w.frames
}

func (w *wire) save(t *testing.T, path string) {
	t.Helper()
	le := binary.LittleEndian
	out := le.AppendUint32(nil, 0xa1b2c3d4)
	out = append(out, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	out = le.AppendUint32(out, 262144)
	out = le.AppendUint32(out, 1)
	for _, f := range w.inOrder() {
		out = le.AppendUint32(out, uint32(f.at/1e6))
		out = le.AppendUint32(out, uint32(f.at%1e6))
		out = le.AppendUint32(out, uint32(len(f.data)))
		out = le.AppendUint32(out, uint32(len(f.data)))
		out = append(out, f.data...)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// wireConn is a TCP connection. It keeps the sequence numbers of both sides.
type wireConn struct {
	w              *wire
	client, server endpoint
	sent, received uint32 // next sequence number of the client and of the server
}

func (w *wire) dial(at int64, client, server endpoint) *wireConn {
	start := uint32(at / 1000) // differs between connections
	l := &wireConn{w, client, server, start, start + 1e6}
	w.tcp(at, client, server, l.sent, 0, syn, nil)
	l.sent++
	w.tcp(at+20, server, client, l.received, l.sent, syn|ack, nil)
	l.received++
	w.tcp(at+40, client, server, l.sent, l.received, ack, nil)
	return l
}

func (l *wireConn) up(at int64, data []byte) *frame {
	f := l.w.tcp(at, l.client, l.server, l.sent, l.received, psh|ack, data)
	l.sent += uint32(len(data))
	return f
}

func (l *wireConn) down(at int64, data []byte) *frame {
	f := l.w.tcp(at, l.server, l.client, l.received, l.sent, psh|ack, data)
	l.received += uint32(len(data))
	return f
}

func (l *wireConn) close(at int64) {
	l.w.tcp(at, l.client, l.server, l.sent, l.received, fin|ack, nil)
	l.w.tcp(at+20, l.server, l.client, l.received, l.sent+1, fin|ack, nil)
	l.w.tcp(at+40, l.client, l.server, l.sent+1, l.received+1, ack, nil)
}

// MQTT 3.1.1 packets.

func mqttPacket(first byte, parts ...[]byte) []byte {
	body := slices.Concat(parts...)
	out := []byte{first}
	for n := len(body); ; {
		digit := byte(n % 128)
		if n /= 128; n > 0 {
			digit |= 128
		}
		out = append(out, digit)
		if n == 0 {
			return append(out, body...)
		}
	}
}

func mqttString(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

func connectPacket(h connectData) []byte {
	flags := byte(0)
	if h.clean {
		flags |= 2
	}
	var will []byte
	if h.will {
		flags |= 4 | h.willQoS<<3
		will = append(mqttString(h.willTopic), mqttString(h.willPayload)...)
	}
	if h.willRetain {
		flags |= 0x20
	}
	return mqttPacket(0x10, mqttString("MQTT"), []byte{4, flags},
		binary.BigEndian.AppendUint16(nil, uint16(h.keepalive)), mqttString(h.client), will)
}

func publishPacket(topic, payload string, qos byte, id int, retain, dup bool) []byte {
	first := 0x30 | qos<<1
	if retain {
		first |= 1
	}
	if dup {
		first |= 8
	}
	var number []byte
	if qos > 0 {
		number = binary.BigEndian.AppendUint16(nil, uint16(id))
	}
	return mqttPacket(first, mqttString(topic), number, []byte(payload))
}

func pubackPacket(id int) []byte { return []byte{0x40, 2, byte(id >> 8), byte(id)} }

func subscribePacket(id int, topic string, qos byte) []byte {
	return mqttPacket(0x82, binary.BigEndian.AppendUint16(nil, uint16(id)), mqttString(topic), []byte{qos})
}

func subackPacket(id int, qos byte) []byte { return []byte{0x90, 3, byte(id >> 8), byte(id), qos} }

var (
	connackPacket    = []byte{0x20, 2, 0, 0}
	pingreqPacket    = []byte{0xc0, 0}
	pingrespPacket   = []byte{0xd0, 0}
	disconnectPacket = []byte{0xe0, 0}
)
