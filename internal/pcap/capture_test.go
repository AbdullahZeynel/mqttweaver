// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCapture builds a pcap file with any number of connections.
type testCapture struct {
	b bytes.Buffer
	n int
}

func newCapture() *testCapture {
	c := &testCapture{}
	head := make([]byte, 24)
	binary.LittleEndian.PutUint32(head, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(head[4:], 2)
	binary.LittleEndian.PutUint16(head[6:], 4)
	binary.LittleEndian.PutUint32(head[16:], 262144)
	binary.LittleEndian.PutUint32(head[20:], 1)
	c.b.Write(head)
	return c
}

// add appends a frame, one millisecond after the previous one.
func (c *testCapture) add(f []byte) {
	rec := make([]byte, 16)
	c.n++
	binary.LittleEndian.PutUint32(rec, uint32(1700000000+c.n/1000))
	binary.LittleEndian.PutUint32(rec[4:], uint32(c.n%1000*1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(f)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(f)))
	c.b.Write(rec)
	c.b.Write(f)
}

func (c *testCapture) save(t testing.TB) string {
	path := filepath.Join(t.TempDir(), "c.pcap")
	if err := os.WriteFile(path, c.b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// testConn is one TCP connection to the broker.
type testConn struct {
	port, server int
	up, down     uint32
}

func (k *testConn) frame(up bool, seq, ack uint32, flags byte, opts, data []byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 1)
	}
	f := make([]byte, 54, 54+len(opts)+len(data))
	f[12], f[14], f[22], f[23] = 8, 0x45, 64, 6
	src, dst, sp, dp := []byte{10, 0, 0, 9}, []byte{10, 0, 0, 2}, k.port, k.server
	if !up {
		src, dst, sp, dp = dst, src, dp, sp
	}
	copy(f[26:], src)
	copy(f[30:], dst)
	binary.BigEndian.PutUint16(f[16:], uint16(40+len(opts)+len(data)))
	binary.BigEndian.PutUint16(f[34:], uint16(sp))
	binary.BigEndian.PutUint16(f[36:], uint16(dp))
	binary.BigEndian.PutUint32(f[38:], seq)
	binary.BigEndian.PutUint32(f[42:], ack)
	f[46], f[47] = byte((20+len(opts))/4)<<4, flags
	binary.BigEndian.PutUint16(f[48:], 64240)
	binary.BigEndian.PutUint16(f[24:], ^checksum(f[14:34], 0))
	f = append(append(f, opts...), data...)
	pseudo := uint32(6) + uint32(len(f)-34)
	for i := 26; i < 34; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(f[i:]))
	}
	binary.BigEndian.PutUint16(f[50:], ^checksum(f[34:], pseudo))
	return f
}

// open adds the three-way handshake of a new connection.
func (c *testCapture) open(port, server int, isnUp, isnDown uint32) *testConn {
	k := &testConn{port: port, server: server, up: isnUp, down: isnDown}
	c.add(k.frame(true, k.up, 0, 2, nil, nil))
	k.up++
	c.add(k.frame(false, k.down, k.up, 18, nil, nil))
	k.down++
	c.add(k.frame(true, k.up, k.down, 16, nil, nil))
	return k
}

// send adds data in MSS-sized segments, each acknowledged by the peer.
func (c *testCapture) send(k *testConn, up bool, data []byte) {
	for len(data) > 0 {
		n := min(1448, len(data))
		if up {
			c.add(k.frame(true, k.up, k.down, 24, nil, data[:n]))
			k.up += uint32(n)
			c.add(k.frame(false, k.down, k.up, 16, nil, nil))
		} else {
			c.add(k.frame(false, k.down, k.up, 24, nil, data[:n]))
			k.down += uint32(n)
			c.add(k.frame(true, k.up, k.down, 16, nil, nil))
		}
		data = data[n:]
	}
}

func (c *testCapture) close(k *testConn) {
	c.add(k.frame(true, k.up, k.down, 17, nil, nil))
	k.up++
	c.add(k.frame(false, k.down, k.up, 17, nil, nil))
	k.down++
	c.add(k.frame(true, k.up, k.down, 16, nil, nil))
}

func mqttString(s string) []byte { return append([]byte{0, byte(len(s))}, s...) }

func packet(kind byte, body []byte) []byte {
	out := []byte{kind}
	for n := len(body); ; {
		b := byte(n & 127)
		if n >>= 7; n == 0 {
			return append(append(out, b), body...)
		}
		out = append(out, b|128)
	}
}

func connect(id string) []byte {
	return packet(0x10, append(append(mqttString("MQTT"), 4, 2, 0, 60), mqttString(id)...))
}

func publish(topic, payload string, id byte) []byte {
	if id == 0 {
		return packet(0x30, append(mqttString(topic), payload...))
	}
	return packet(0x32, append(append(mqttString(topic), 0, id), payload...))
}

// tap is a net.Conn that reports a copy of everything written to it.
type tap struct {
	net.Conn
	note func([]byte)
}

func (c tap) Write(b []byte) (int, error) {
	c.note(append([]byte(nil), b...))
	return c.Conn.Write(b)
}

type chunk struct {
	up   bool
	data []byte
}

// tlsExchange sends lines over a real TLS 1.3 connection and returns the bytes
// each side wrote. A line with up set is sent by the client. Secrets go to keys.
func tlsExchange(t testing.TB, lines []chunk, keys *bytes.Buffer) []chunk {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"b"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chunks := make(chan chunk, 100000)
	a, b := net.Pipe()
	client := tls.Client(tap{a, func(x []byte) { chunks <- chunk{true, x} }}, &tls.Config{
		InsecureSkipVerify:     true,
		KeyLogWriter:           keys,
		SessionTicketsDisabled: true,
	})
	server := tls.Server(tap{b, func(x []byte) { chunks <- chunk{false, x} }}, &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	done := make(chan bool)
	go func() {
		for _, l := range lines {
			if l.up {
				buf := make([]byte, len(l.data))
				for n := 0; n < len(buf); {
					k, err := server.Read(buf[n:])
					if err != nil {
						break
					}
					n += k
				}
			} else {
				server.Write(l.data)
			}
		}
		done <- true
	}()
	for _, l := range lines {
		if l.up {
			client.Write(l.data)
		} else {
			buf := make([]byte, len(l.data))
			for n := 0; n < len(buf); {
				k, err := client.Read(buf[n:])
				if err != nil {
					break
				}
				n += k
			}
		}
	}
	<-done
	close(chunks)
	var out []chunk
	for c := range chunks {
		out = append(out, c)
	}
	return out
}

func loadKeys(t testing.TB, b *bytes.Buffer) Keys {
	path := filepath.Join(t.TempDir(), "keys.log")
	os.WriteFile(path, b.Bytes(), 0o600)
	k, err := LoadKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var basicExchange = []chunk{
	{true, connect("d1")},
	{false, []byte{0x20, 2, 0, 0}},
	{true, publish("a/b", "5", 1)},
	{false, []byte{0x40, 2, 0, 1}},
}

// transcript reads a capture and returns one line per packet, with its frame number.
func transcript(t *testing.T, path string, ports Ports, keys Keys) string {
	t.Helper()
	var out []string
	_, err := Read(path, ports, keys, func(p Packet) error {
		arrow := ">"
		if !p.Up {
			arrow = "<"
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d%s%s %s%s%s", p.Frame, arrow, p.Name(), p.Client, p.Topic, map[bool]string{true: "=" + string(p.Payload)}[p.Type == 3])))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

// packets is like transcript, with the connection number instead of the frame.
func packets(path string, ports Ports, keys Keys) (out []string, err error) {
	_, err = Read(path, ports, keys, func(p Packet) error {
		arrow := ">"
		if !p.Up {
			arrow = "<"
		}
		out = append(out, fmt.Sprintf("%d%s%s %s%s=%s", p.Conn.ID, arrow, p.Name(), p.Client, p.Topic, p.Payload))
		return nil
	})
	return out, err
}
