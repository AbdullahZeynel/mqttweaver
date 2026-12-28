// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestStreamReassembly(t *testing.T) {
	c := newCapture()
	k := c.open(4000, 1883, 1000, 0xffffff00) // the broker's sequence numbers wrap around
	c.send(k, true, connect("d1"))            // frame 4
	c.send(k, false, []byte{0x20, 2, 0, 0})
	long := publish("a/b", strings.Repeat("x", 300), 1)
	two := append(append([]byte{}, long...), publish("a/c", "2", 0)...) // more than one packet in the same bytes
	first, second, third := two[:100], two[100:250], two[250:]
	at := k.up
	c.add(k.frame(true, at+100, k.down, 24, nil, second)) // 8: out of order
	c.add(k.frame(true, at, k.down, 24, nil, first))      // 9
	c.add(k.frame(true, at, k.down, 24, nil, first))      // 10: retransmission
	c.add(k.frame(true, at+250, k.down, 24, nil, third))  // 11: completes both
	k.up += uint32(len(two))
	c.send(k, false, []byte{0x40, 2, 0, 1}) // 12
	want := "4>CONNECT d1\n6<CONNACK\n11>PUBLISH a/b=" + strings.Repeat("x", 300) + "\n11>PUBLISH a/c=2\n12<PUBACK"
	if got := transcript(t, c.save(t), Ports{MQTT: 1883}, nil); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestWebSocket(t *testing.T) {
	c := newCapture()
	k := c.open(4000, 9001, 1000, 0xffffff00)
	masked := func(b []byte) []byte {
		mask := []byte{1, 2, 3, 4}
		out := []byte{0x82, 128 | 126, byte(len(b) >> 8), byte(len(b))}
		out = append(out, mask...)
		for i, x := range b {
			out = append(out, x^mask[i%4])
		}
		return out
	}
	c.send(k, true, []byte("GET /mqtt HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"))
	c.send(k, false, []byte("HTTP/1.1 101 Switching Protocols\r\n\r\n\x82\x04\x20\x02\x00\x00")) // upgrade response and first frame in one segment
	p := masked(publish("a/b", "5.2", 1))
	c.send(k, true, p[:7]) // a frame split across segments
	c.send(k, true, p[7:])
	c.send(k, false, []byte{0x89, 0, 0x82, 4, 0x40, 2, 0, 1}) // the ping frame is skipped
	want := "6<CONNACK\n10>PUBLISH a/b=5.2\n12<PUBACK"
	if got := transcript(t, c.save(t), Ports{WebSocket: 9001}, nil); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// The encrypted capture read with the keys, and its plain copy read without
// them, must both give the packets that were sent.
func TestTLS(t *testing.T) {
	var secrets bytes.Buffer
	chunks := tlsExchange(t, []chunk{
		{true, connect("d1")},
		{false, []byte{0x20, 2, 0, 0}},
		{true, publish("a/b", `{"temp":5.2}`, 1)},
		{false, []byte{0x40, 2, 0, 1}},
	}, &secrets)
	c := newCapture()
	k := c.open(4000, 8883, 1000, 0xffffff00)
	for _, x := range chunks {
		for len(x.data) > 200 { // split large writes over several segments
			c.send(k, x.up, x.data[:200])
			x.data = x.data[200:]
		}
		c.send(k, x.up, x.data)
	}
	path := c.save(t)
	keys := loadKeys(t, &secrets)
	strip := func(s string) string { // the copy has other frame numbers
		var out []string
		for _, l := range strings.Split(s, "\n") {
			out = append(out, strings.TrimLeft(l, "0123456789"))
		}
		return strings.Join(out, "\n")
	}
	want := ">CONNECT d1\n<CONNACK\n>PUBLISH a/b={\"temp\":5.2}\n<PUBACK"
	if got := strip(transcript(t, path, Ports{MQTT: 8883}, keys)); got != want {
		t.Errorf("encrypted: got\n%s\nwant\n%s", got, want)
	}
	plain := filepath.Join(t.TempDir(), "plain.pcap")
	if _, err := Plain(path, plain, Ports{MQTT: 8883}, Ports{MQTT: 1883}, keys); err != nil {
		t.Fatal(err)
	}
	if got := strip(transcript(t, plain, Ports{MQTT: 1883}, nil)); got != want {
		t.Errorf("plain copy: got\n%s\nwant\n%s", got, want)
	}
	if rep, err := Read(path, Ports{MQTT: 8883}, Keys{}, func(Packet) error { return nil }); err != nil || rep.Unread != 1 {
		t.Errorf("missing key: want one unread connection, got %+v, error %v", rep, err)
	}
}

// A connection that fails its handshake (here TLS 1.2 is rejected) has no keys
// in the log. The other connections must still be read.
func TestFailedHandshakeDoesNotStopReading(t *testing.T) {
	var secrets bytes.Buffer
	good := tlsExchange(t, basicExchange, &secrets)
	keys := loadKeys(t, &secrets)
	// a second exchange whose secrets are not loaded
	var other bytes.Buffer
	bad := tlsExchange(t, basicExchange, &other)
	c := newCapture()
	k := c.open(4000, 8883, 1000, 9000)
	for _, x := range good {
		c.send(k, x.up, x.data)
	}
	k2 := c.open(4001, 8883, 5000, 7000)
	c.send(k2, true, bad[0].data)                      // ClientHello
	c.send(k2, false, []byte{0x15, 3, 3, 0, 2, 2, 70}) // fatal alert: protocol_version
	c.close(k2)
	k3 := c.open(4002, 8883, 1000, 9000)
	for _, x := range good {
		c.send(k3, x.up, x.data)
	}
	path := c.save(t)
	got, err := packets(path, Ports{MQTT: 8883}, keys)
	if err != nil || len(got) != 8 {
		t.Errorf("%d of 8 packets, error: %v", len(got), err)
	}
	if _, err := Plain(path, filepath.Join(t.TempDir(), "p.pcap"), Ports{MQTT: 8883}, Ports{MQTT: 1883}, keys); err != nil {
		t.Errorf("Plain: %v", err)
	}
}

// Invalid TLS records on the TLS port.
func TestInvalidTLSRecords(t *testing.T) {
	var secrets bytes.Buffer
	good := tlsExchange(t, basicExchange, &secrets)
	keys := loadKeys(t, &secrets)
	c := newCapture()
	k := c.open(4001, 8883, 5000, 7000)
	c.send(k, true, append([]byte{0x17, 3, 3, 0, 32}, make([]byte, 32)...))
	c.close(k)
	k = c.open(4000, 8883, 1000, 9000)
	for _, x := range good {
		c.send(k, x.up, x.data)
	}
	if got, err := packets(c.save(t), Ports{MQTT: 8883}, keys); err != nil || len(got) != 4 {
		t.Errorf("%d of 4 packets, error: %v", len(got), err)
	}
}

// A WebSocket frame with an absurd payload length must not crash Read.
func TestOversizedWebSocketFrame(t *testing.T) {
	defer func() {
		if e := recover(); e != nil {
			t.Errorf("Read panics: %v", e)
		}
	}()
	c := newCapture()
	k := c.open(4000, 9001, 1000, 9000)
	c.send(k, true, []byte("GET /mqtt HTTP/1.1\r\n\r\n"))
	c.send(k, true, []byte{0x82, 127, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 1, 2, 3, 4, 5, 6})
	packets(c.save(t), Ports{WebSocket: 9001}, nil)
}

// One frame is missing from the capture. The packets after it must still be read.
func TestMissingFrame(t *testing.T) {
	c := newCapture()
	k := c.open(4000, 1883, 1000, 9000)
	c.send(k, true, connect("d1"))
	c.send(k, false, []byte{0x20, 2, 0, 0})
	for i := range 100 {
		p := publish("a/b", fmt.Sprint(i), byte(i+1))
		if i == 10 { // left out of the capture, but acknowledged by the broker
			k.up += uint32(len(p))
			c.add(k.frame(false, k.down, k.up, 16, nil, nil))
		} else {
			c.send(k, true, p)
		}
		c.send(k, false, []byte{0x40, 2, 0, byte(i + 1)})
	}
	got, err := packets(c.save(t), Ports{MQTT: 1883}, nil)
	n := 0
	for _, g := range got {
		if strings.Contains(g, "PUBLISH") {
			n++
		}
	}
	if n < 99 {
		t.Errorf("one of 100 PUBLISH frames missing: %d read, error: %v", n, err)
	}
}

// The first segment of a PUBLISH that needs three is missing. Every packet read
// after the gap must be one that was sent.
func TestMissingSegmentOfLongPacket(t *testing.T) {
	spurious, lost, runs := 0, 0, 0
	bad := ""
	for start := range 40 { // the data after the gap starts at a different byte each time
		body := strings.Repeat(`{"Timestamp":"27-12-2026 14:54:46.281","PhysioID":"TEMP","Value":"26.3","DeviceID":"pc"},`, 40)[start:]
		sent := map[string]bool{}
		c := newCapture()
		k := c.open(4000, 1883, 1000, 9000)
		send := func(p []byte, name string, drop bool) {
			sent[name] = true
			if drop { // leave the first segment out of the capture
				k.up += 1448
				p = p[1448:]
			}
			c.send(k, true, p)
		}
		send(connect("d1"), "CONNECT d1=", false)
		for i := range 30 {
			payload := fmt.Sprint(i) + body[:3000]
			send(publish("a/b", payload, byte(i+1)), "PUBLISH a/b="+payload, i == 5)
			c.send(k, false, []byte{0x40, 2, 0, byte(i + 1)})
		}
		got := 0
		_, err := Read(c.save(t), Ports{MQTT: 1883}, nil, func(p Packet) error {
			if !p.Up {
				return nil
			}
			name := fmt.Sprintf("%s %s%s=%s", p.Name(), p.Client, p.Topic, p.Payload)
			if sent[name] {
				got++
			} else {
				spurious++
				if bad == "" {
					bad = fmt.Sprintf("%s topic %.30q payload %.50q", p.Name(), p.Topic, p.Payload)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		runs++
		lost += 30 - got // 31 client packets sent, one cannot be read
	}
	if spurious > 0 || lost > 0 {
		t.Errorf("%d captures with one missing frame: %d packets read that were never sent (%s), %d sent packets lost after the gap", runs, spurious, bad, lost)
	}
}
