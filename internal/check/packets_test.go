// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// decode saves a capture, reads it with readPackets and returns one line per
// packet: frame, direction and content.
func decode(t *testing.T, r *run, w *wire) []string {
	t.Helper()
	if r.dir == "" {
		r.dir = t.TempDir()
	}
	r.Broker.IP = "10.77.0.2"
	w.save(t, filepath.Join(r.dir, "capture.pcap"))
	if err := r.readPackets(); err != nil {
		t.Fatal(err)
	}
	compareWithTshark(t, r)
	var out []string
	for _, p := range r.packets.all() {
		way := "<"
		if p.up {
			way = ">"
		}
		text := fmt.Sprintf("%d %s %s", p.frame, way, typeNames[p.kind()])
		if p.id > 0 {
			text += fmt.Sprintf(" #%d", p.id)
		}
		if p.kind() == typePublish {
			text += " " + p.topic + " " + p.payload
		}
		if p.kind() == typeConnect {
			text += " " + p.conn.connect.client
		}
		out = append(out, text)
	}
	return out
}

var (
	thermometer = endpoint{[6]byte{2, 0, 0, 0, 0, 11}, [4]byte{10, 77, 0, 11}, 40001}
	broker      = hosts["broker"]
)

func plainRun() *run {
	r := &run{}
	r.Broker.Port = 1883
	return r
}

func publishOne(payload string, id int) []byte {
	return publishPacket("a", payload, 1, id, false, false)
}

func TestPacketsFromFrames(t *testing.T) {
	t.Parallel()
	w := &wire{}
	k := w.dial(clockAt(0), thermometer, broker) // frames 1 to 3
	k.up(clockAt(1), connectPacket(connectData{
		client: "a", keepalive: 60, clean: true,
		will: true, willTopic: "a/will", willPayload: "none", willQoS: 1, willRetain: true,
	}))
	k.down(clockAt(1.1), connackPacket)
	// Several packets in one frame.
	k.up(clockAt(2), slices.Concat(publishOne("20", 1), publishOne("21", 2), pingreqPacket))
	k.down(clockAt(2.1), slices.Concat(pubackPacket(1), publishPacket("b", "extra", 0, 0, false, false), pubackPacket(2), pingrespPacket))
	// One packet in two frames. The second one counts.
	p := publishOne("22", 3)
	k.up(clockAt(3), p[:6])
	k.up(clockAt(3.1), p[6:])
	k.up(clockAt(4), publishPacket("é", "", 0, 0, false, false)) // an empty payload
	k.up(clockAt(5), []byte{0xe0, 0})
	other := thermometer
	other.port = 40002
	k = w.dial(clockAt(6), other, broker) // a client that does not speak MQTT
	k.up(clockAt(7), []byte{0, 0, 0, 0})
	k.up(clockAt(8), pingreqPacket)
	r := plainRun()
	compareLines(t, decode(t, r, w), []string{
		"4 > CONNECT a", "5 < CONNACK",
		"6 > PUBLISH #1 a 20", "6 > PUBLISH #2 a 21", "6 > PINGREQ",
		"7 < PUBACK #1", "7 < PUBLISH b extra", "7 < PUBACK #2", "7 < PINGRESP",
		"9 > PUBLISH #3 a 22", "10 > PUBLISH é ", "11 > DISCONNECT",
	})
	want := connectData{
		client: "a", keepalive: 60, clean: true,
		will: true, willTopic: "a/will", willPayload: "none", willQoS: 1, willRetain: true,
	}
	if got := *r.conns[0].connect; got != want {
		t.Errorf("CONNECT has %+v, want %+v", got, want)
	}
	if k := r.conns[0]; k.ip != "10.77.0.11" || k.port != "40001" || k.opened != clockAt(0) || r.packets.at(0).at != clockAt(1) {
		t.Errorf("connection from %s:%s opened %d, first packet %d", k.ip, k.port, k.opened, r.packets.at(0).at)
	}
}

// If a frame ends between the two bytes of a packet's length, tshark's own MQTT
// dissector reports wrong packets until the end of the connection.
func TestLengthSplitBetweenFrames(t *testing.T) {
	t.Parallel()
	w := &wire{}
	k := w.dial(clockAt(0), thermometer, broker)
	long := publishOne(strings.Repeat("7", 200), 2)
	k.up(clockAt(1), slices.Concat(publishOne("20", 1), long[:2]))
	k.up(clockAt(1.1), long[2:])
	k.up(clockAt(2), publishOne("21", 3))
	k.up(clockAt(3), long[:1]) // a frame that ends before the length
	k.up(clockAt(3.1), long[1:])
	compareLines(t, decode(t, plainRun(), w), []string{
		"4 > PUBLISH #1 a 20", "5 > PUBLISH #2 a " + strings.Repeat("7", 200), "6 > PUBLISH #3 a 21",
		"8 > PUBLISH #2 a " + strings.Repeat("7", 200),
	})
}

// Retransmitted data counts once.
func TestRetransmissions(t *testing.T) {
	t.Parallel()
	a, b, c := publishOne("20", 1), publishOne("21", 2), publishOne("22", 3)
	n := uint32(len(a))
	for name, play := range map[string]func(*wireConn){
		"whole segment": func(k *wireConn) {
			k.up(clockAt(1), a)
			k.sent -= n
			k.up(clockAt(1.3), a)
			k.up(clockAt(2), slices.Concat(b, c))
		},
		"together with new data": func(k *wireConn) {
			k.up(clockAt(1), a)
			k.sent -= n
			k.up(clockAt(1.3), slices.Concat(a, b))
			k.up(clockAt(2), c)
		},
		"after a lost frame": func(k *wireConn) { // the second message arrives before the first
			k.sent += n
			k.up(clockAt(1), b)
			k.sent -= 2 * n
			k.up(clockAt(1.3), a)
			k.sent += n
			k.up(clockAt(2), c)
		},
		"in two segments": func(k *wireConn) {
			k.up(clockAt(1), a[:5])
			k.up(clockAt(1.1), a[5:])
			k.sent -= n
			k.up(clockAt(1.3), a[:5])
			k.up(clockAt(1.4), a[5:])
			k.up(clockAt(2), slices.Concat(b, c))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &wire{}
			play(w.dial(clockAt(0), thermometer, broker))
			var got []string
			for _, p := range decode(t, plainRun(), w) {
				_, p, _ = strings.Cut(p, " ") // the frame numbers differ between the cases
				got = append(got, p)
			}
			compareLines(t, got, []string{"> PUBLISH #1 a 20", "> PUBLISH #2 a 21", "> PUBLISH #3 a 22"})
		})
	}
}

// Connections from the same port are matched with their own log lines, even if
// they are eight seconds apart and a slow link delays them.
func TestPortReuse(t *testing.T) {
	t.Parallel()
	w := &wire{}
	r := plainRun()
	d := &device{host: host{Name: "a", IP: "10.77.0.11", Client: "a"}}
	r.Devices = []*device{d}
	for _, at := range []float64{0, 100, 200, 208.156, 216} {
		k := w.dial(clockAt(at), thermometer, broker)
		k.up(clockAt(at+0.1), slices.Concat(connectPacket(connectData{client: "a"}), publishPacket("a", "20", 0, 0, false, false)))
		k.close(clockAt(at + 0.2))
	}
	decode(t, r, w)
	logLine := func(kind string, number int32, at float64) line {
		return line{Type: kind, Local: "10.77.0.11:40001", Conn: number, At: clockAt(at)}
	}
	for _, c := range []struct {
		name    string
		log     []line
		numbers []int32 // of the five connections; -1 for not in the log
	}{
		{"no delay", []line{logLine("connect", 1, 0), logLine("connect", 2, 100), logLine("connect", 3, 200),
			logLine("connect", 4, 208.156), logLine("connect", 5, 216)}, []int32{1, 2, 3, 4, 5}},
		{"slow link", []line{logLine("connect", 1, -1.1), logLine("connect", 2, 98.9), logLine("connect", 3, 198.9),
			logLine("connect", 4, 207), logLine("connect", 5, 214.9)}, []int32{1, 2, 3, 4, 5}},
		{"missing line", []line{logLine("connect", 1, 0), logLine("connect", 2, 100), logLine("connect", 3, 199.9),
			logLine("connect", 5, 215.9)}, []int32{1, 2, 3, -1, 5}},
		{"failed attempt", []line{logLine("connect", 1, 0.1), logLine("connect-failed", 0, 100.1), logLine("connect", 3, 200.1)},
			[]int32{1, 0, 3, -1, -1}},
		{"too far apart", []line{logLine("connect", 1, 20), logLine("connect", 2, 79.9)}, []int32{1, -1, -1, -1, -1}},
	} {
		for _, k := range r.conns {
			k.logNumber, k.logged = 0, false
		}
		r.writeLog(d, c.log...)
		d.published = list[outgoing]{}
		r.identify()
		var numbers []int32
		for _, k := range r.conns {
			if !k.logged {
				k.logNumber = -1
			}
			numbers = append(numbers, k.logNumber)
		}
		if !slices.Equal(numbers, c.numbers) {
			t.Errorf("%s: connections are numbered %v, want %v", c.name, numbers, c.numbers)
		}
	}
}

// recordingConn passes a copy of everything that is written to it to record.
type recordingConn struct {
	net.Conn
	record func([]byte)
}

func (p *recordingConn) Write(b []byte) (int, error) {
	p.record(slices.Clone(b))
	return p.Conn.Write(b)
}

// The packets are the same inside TLS, inside WebSocket and inside both.
func TestTLSAndWebSocket(t *testing.T) {
	webSocket := func(from byte, data []byte) []byte { // one binary frame
		mask := []byte{0, 0, 0, 0}
		head := []byte{0x82, from | byte(len(data))}
		if len(data) > 125 {
			head = []byte{0x82, from | 126, byte(len(data) >> 8), byte(len(data))}
		}
		if from != 0 { // frames from a client are masked
			mask = []byte{7, 1, 9, 3}
			head = append(head, mask...)
		}
		for i, b := range data {
			head = append(head, b^mask[i%4])
		}
		return head
	}
	const client, server = 0x80, 0
	long := publishOne(strings.Repeat("7", 200), 2)
	want := []string{
		"> CONNECT a", "< CONNACK",
		"> PUBLISH #1 a 20", "> PUBLISH #2 a " + strings.Repeat("7", 200),
		"< PUBACK #1", "< PUBACK #2",
	}

	for _, layers := range []string{"tls", "websocket", "tls websocket"} {
		t.Run(layers, func(t *testing.T) {
			t.Parallel()
			r := &run{dir: t.TempDir()}
			r.Broker.Port, r.Broker.TLS = 8884, strings.Contains(layers, "tls")
			web := strings.Contains(layers, "websocket")
			to := broker
			to.port = 8884
			if web {
				r.Broker.WSPort = 9443
				to.port = 9443
			}
			w := &wire{}
			k := w.dial(clockAt(0), thermometer, to)
			now := clockAt(1)
			tick := func() int64 { now += 1000; return now }
			up := func(b []byte) { k.up(tick(), b) }
			down := func(b []byte) { k.down(tick(), b) }
			if r.Broker.TLS {
				var end func()
				up, down, end = overTLS(t, filepath.Join(r.dir, "keys.log"), up, down)
				defer end()
			}
			wrap := func(_ byte, b []byte) []byte { return b }
			if web {
				wrap = webSocket
				up([]byte("GET /mqtt HTTP/1.1\r\nHost: broker\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"))
				down([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"))
			}
			up(wrap(client, connectPacket(connectData{client: "a", keepalive: 15, clean: true})))
			down(wrap(server, connackPacket))
			// The second packet is cut within its length.
			up(slices.Concat(wrap(client, publishOne("20", 1)), wrap(client, long[:2])))
			up(wrap(client, long[2:]))
			down(slices.Concat(wrap(server, pubackPacket(1)), wrap(server, pubackPacket(2))))
			if web {
				up([]byte{0x88, 0x82, 0, 0, 0, 0, 3, 0xe8}) // WebSocket close frame, code 1000
			}
			w.tcp(tick(), to, thermometer, k.received, k.sent, fin|ack, nil)
			var got []string
			for _, p := range decode(t, r, w) {
				_, p, _ = strings.Cut(p, " ")
				got = append(got, p)
			}
			compareLines(t, got, want)
			if n := int(r.conns[0].closed); n != len(w.frames) {
				t.Errorf("closed in frame %d, want %d", n, len(w.frames))
			}
		})
	}
}

// Only a FIN or RST from the broker counts as closing a connection. If the
// client closes it first, the broker has read all its packets.
func TestBrokerClosesConnection(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		flags      byte   // of the frame from the broker between the two messages
		closed     uint32 // the frame that closes the connection
		afterClose bool   // for the second message
	}{
		{"FIN", fin | ack, 6, true},
		{"RST", rst, 6, true},
		{"ACK", ack, 8, false},
	} {
		w := &wire{}
		k := w.dial(clockAt(0), thermometer, broker) // frames 1 to 3
		k.up(clockAt(1), connectPacket(connectData{client: "a"}))
		k.up(clockAt(2), publishPacket("a", "20", 0, 0, false, false))
		w.tcp(clockAt(3), broker, thermometer, k.received, k.sent, c.flags, nil)
		k.up(clockAt(4), publishPacket("a", "21", 0, 0, false, false))
		w.tcp(clockAt(4)+100, broker, thermometer, k.received+1, k.sent, rst, nil) // the answer to it
		r := plainRun()
		decode(t, r, w)
		first, second := r.packets.at(1).afterClose(), r.packets.at(2).afterClose()
		if n := r.conns[0].closed; n != c.closed || first || second != c.afterClose {
			t.Errorf("%s: closed in frame %d, want %d; messages after it: %v %v", c.name, n, c.closed, first, second)
		}
	}
	w := &wire{} // closed by the client
	k := w.dial(clockAt(0), thermometer, broker)
	k.up(clockAt(1), slices.Concat(connectPacket(connectData{client: "a"}), publishPacket("a", "20", 0, 0, false, false), disconnectPacket))
	k.close(clockAt(2))
	r := plainRun()
	decode(t, r, w)
	if n := r.conns[0].closed; n != 6 || r.packets.at(r.packets.n-1).afterClose() {
		t.Errorf("closed in frame %d, want 6, with no packet after it", n)
	}
}

// overTLS returns functions that send data through a TLS session, whose records
// are passed to up and down. The keys are written to a file.
func overTLS(t *testing.T, keys string, up, down func([]byte)) (func([]byte), func([]byte), func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"broker"}}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(keys)
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	client := tls.Client(&recordingConn{near, up}, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: log})
	server := tls.Server(&recordingConn{far, down}, &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
		SessionTicketsDisabled: true,
	})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	send := func(from, to net.Conn) func([]byte) {
		return func(b []byte) {
			go from.Write(b)
			if _, err := to.Read(make([]byte, len(b))); err != nil {
				t.Error(err)
			}
		}
	}
	return send(client, server), send(server, client), func() { log.Close() }
}

// Equal frames are a capture fault only within duplicateWindow, and only if
// they have data, SYN or FIN.
func TestDuplicateFrames(t *testing.T) {
	w := &wire{}
	first := w.arp(clockAt(0), thermometer, broker.ip)
	w.add(clockAt(1), first.data) // repeated ARP request
	k := w.dial(clockAt(2), thermometer, broker)
	k.up(clockAt(3), publishOne("20", 1))
	w.add(clockAt(4)+50, w.tcp(clockAt(4), thermometer, broker, 9, 0, rst, nil).data)      // repeated RST
	w.add(clockAt(4.1)+500, w.tcp(clockAt(4.1), thermometer, broker, 9, 9, ack, nil).data) // repeated ACK
	w.add(clockAt(4.2)+1000, k.up(clockAt(4.2), publishOne("21", 2)).data)                 // retransmission
	guest := hosts["guest"]
	repeated := w.tcp(clockAt(5), guest, broker, 1, 0, syn, nil) // an external machine may repeat frames
	w.add(clockAt(5)+10, repeated.data)
	k.close(clockAt(6))
	r := &run{dir: t.TempDir(), Devices: []*device{{host: host{Name: "a", IP: "10.77.0.11", MAC: "02:00:00:00:00:0B"}}},
		Machines: []*host{{Name: "guest", IP: "10.77.0.200", MAC: "02:00:00:00:00:c8"}}}
	r.Broker.IP, r.Broker.MAC = "10.77.0.2", "02:00:00:00:00:02"
	path := filepath.Join(r.dir, "capture.pcap")
	w.save(t, path)
	if err := r.readFrames(); err != nil {
		t.Fatal(err)
	}
	if f := r.frames; f.total != 17 || len(f.doubled)+len(f.long)+len(f.clipped)+len(f.unknown)+len(f.mismatched) > 0 {
		t.Errorf("a clean capture gives %+v", f)
	}
	for _, f := range w.frames { // SYN and SYN-ACK, data, and FIN from both sides
		w.add(f.at+999, f.data)
	}
	w.save(t, path)
	if err := r.readFrames(); err != nil {
		t.Fatal(err)
	}
	if n := len(r.frames.doubled); n != 2+4+2 { // the retransmission now follows a duplicate within the window, too
		t.Errorf("%d frames found doubled, want 8", n)
	}
	data, _ := os.ReadFile(path)
	data[24+12]++ // the first frame was one byte longer than its data in the file
	os.WriteFile(path, data, 0o644)
	if err := r.readFrames(); err != nil || !slices.Equal(r.frames.clipped, []int{1}) {
		t.Errorf("clipped frames %v, want the first (%v)", r.frames.clipped, err)
	}
	os.WriteFile(path, data[:len(data)-3], 0o644)
	if err := r.readFrames(); err == nil || !strings.Contains(err.Error(), "breaks off") {
		t.Errorf("a truncated capture gives %v", err)
	}
}
