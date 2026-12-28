// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
)

// SACK blocks in the plain copy must refer to sequence numbers that exist in it.
func TestPlainCopySACK(t *testing.T) {
	var secrets bytes.Buffer
	chunks := tlsExchange(t, basicExchange, &secrets)
	c := newCapture()
	k := c.open(4000, 8883, 1000, 9000)
	for i, x := range chunks {
		if i == len(chunks)-1 { // the broker sends a SACK for the client's last 20 bytes
			o := []byte{5, 10, 0, 0, 0, 0, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(o[2:], k.up-20)
			binary.BigEndian.PutUint32(o[6:], k.up)
			c.add(k.frame(false, k.down, k.up-40, 16, o, nil))
		}
		c.send(k, x.up, x.data)
	}
	plain := filepath.Join(t.TempDir(), "p.pcap")
	if _, err := Plain(c.save(t), plain, Ports{MQTT: 8883}, Ports{MQTT: 1883}, loadKeys(t, &secrets)); err != nil {
		t.Fatal(err)
	}
	top := uint32(0)
	frames(plain, func(n int, _ int64, b []byte) error {
		s, _ := segmentOf(b)
		if s.dstPort == 1883 {
			top = max(top, s.seq+uint32(len(s.data)))
		}
		tcp := b[34:]
		for o := tcp[20 : int(tcp[12]>>4)*4]; len(o) >= 2 && s.srcPort == 1883; {
			if o[0] == 1 {
				o = o[1:]
				continue
			}
			if o[0] == 5 {
				if right := binary.BigEndian.Uint32(o[6:]); right > top {
					t.Errorf("frame %d of the plain copy: SACK edge %d is beyond the last client byte %d", n, right, top)
				}
			}
			o = o[max(2, int(o[1])):]
		}
		return nil
	})
}

// No frame of the plain copy may exceed the Ethernet frame size.
func TestPlainCopyFrameLength(t *testing.T) {
	var secrets bytes.Buffer
	big := publish("or/1/monitor", strings.Repeat("x", 3000), 1) // spans several segments
	chunks := tlsExchange(t, []chunk{
		{true, connect("d1")},
		{false, []byte{0x20, 2, 0, 0}},
		{true, big},
		{false, []byte{0x40, 2, 0, 1}},
	}, &secrets)
	c := newCapture()
	k := c.open(4000, 8883, 1000, 9000)
	for _, x := range chunks {
		c.send(k, x.up, x.data)
	}
	plain := filepath.Join(t.TempDir(), "p.pcap")
	if _, err := Plain(c.save(t), plain, Ports{MQTT: 8883}, Ports{MQTT: 1883}, loadKeys(t, &secrets)); err != nil {
		t.Fatal(err)
	}
	longest := 0
	frames(plain, func(_ int, _ int64, data []byte) error { longest = max(longest, len(data)); return nil })
	if longest > 1514 {
		t.Errorf("longest frame of the plain copy: %d bytes, Ethernet allows 1514", longest)
	}
}

// The plain copy is also right if the capture lacks the SYN of the broker.
func TestPlainCopyWithoutBrokerSYN(t *testing.T) {
	var secrets bytes.Buffer
	c := newCapture()
	k := &testConn{port: 4000, server: 8883, up: 1000, down: 9000}
	c.add(k.frame(true, k.up, 0, 2, nil, nil))
	k.up, k.down = k.up+1, k.down+1
	for _, x := range tlsExchange(t, basicExchange, &secrets) {
		c.send(k, x.up, x.data)
	}
	c.close(k)
	plain := filepath.Join(t.TempDir(), "p.pcap")
	if _, err := Plain(c.save(t), plain, Ports{MQTT: 8883}, Ports{MQTT: 1883}, loadKeys(t, &secrets)); err != nil {
		t.Fatal(err)
	}
	got, err := packets(plain, Ports{MQTT: 1883}, nil)
	if want := "1>CONNECT d1= 1<CONNACK = 1>PUBLISH a/b=5 1<PUBACK ="; err != nil || strings.Join(got, " ") != want {
		t.Errorf("%v\ngot  %s\nwant %s", err, strings.Join(got, " "), want)
	}
}
