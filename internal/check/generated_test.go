// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This file generates captures with random connections and compares what the
// decoder reads with what was sent and with what tshark reads.

func TestGeneratedCaptures(t *testing.T) {
	for _, c := range []struct {
		name string
		traffic
	}{
		{"plain", traffic{connections: 40}},
		{"plain, loss", traffic{connections: 40, faults: true}},
		{"plain, missing frames", traffic{connections: 40, faults: true, gaps: true}},
		{"plain, many connections", traffic{connections: 4000}},
		{"TLS", traffic{connections: 40, tls: true}},
		{"TLS, loss", traffic{connections: 40, tls: true, faults: true}},
		{"TLS, missing frames", traffic{connections: 40, tls: true, faults: true, gaps: true}},
		{"TLS, odd clients", traffic{connections: 40, tls: true, odd: true}},
		{"TLS, many connections", traffic{connections: 2000, tls: true}},
		{"WebSocket", traffic{connections: 40, web: true}},
		{"WebSocket, loss", traffic{connections: 40, web: true, faults: true}},
		{"WebSocket in TLS", traffic{connections: 40, web: true, tls: true}},
		{"WebSocket in TLS, loss", traffic{connections: 40, web: true, tls: true, faults: true}},
	} {
		for seed := range uint64(3) {
			t.Run(fmt.Sprintf("%s/%d", c.name, seed), func(t *testing.T) {
				t.Parallel()
				g := c.traffic
				g.Rand, g.free = rand.New(rand.NewPCG(seed, 1)), map[endpoint]int64{}
				for i := range g.connections {
					g.connection(i)
				}
				r := &run{dir: t.TempDir()}
				r.Broker.IP, r.Broker.TLS, r.Broker.Port = "10.77.0.2", g.tls, 1883
				if g.web {
					r.Broker.Port, r.Broker.WSPort = 8883, 1883
				}
				g.save(t, filepath.Join(r.dir, "capture.pcap"))
				writeFile(t, r.dir, "keys.log", g.keys.String())
				if err := r.readPackets(); err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, p := range r.packets.all() {
					if p.kind() == typePublish {
						got = append(got, p.topic+" "+p.payload)
					}
				}
				slices.Sort(got)
				slices.Sort(g.sent)
				if !g.gaps && !slices.Equal(got, g.sent) {
					t.Errorf("%d publications read, %d sent", len(got), len(g.sent))
				}
				if _, err := exec.LookPath("tshark"); err != nil {
					t.Skip("tshark is not installed")
				}
				compareWithTshark(t, r)
			})
		}
	}
}

// traffic generates connections to the broker.
type traffic struct {
	connections int
	tls, web    bool
	faults      bool // segments are lost, repeated and reordered
	gaps        bool // the recorder misses some of them
	odd         bool // every second client does something unusual

	wire
	*rand.Rand
	free map[endpoint]int64 // when a port can be used again
	keys strings.Builder
	sent []string // topic and payload of every publication that can be read
}

// dialog is one connection.
type dialog struct {
	*traffic
	now  int64
	ends [2]endpoint
	seq  [2]uint32 // of the next byte from each end
}

func (g *traffic) connection(i int) {
	from := thermometer
	from.ip[3], from.port = byte(11+g.IntN(4)), uint16(40001+g.IntN(4))
	if g.connections > 1000 {
		from.port = uint16(40001 + g.IntN(20000))
	}
	begin := len(g.frames)
	k := &dialog{traffic: g, ends: [2]endpoint{from, broker}, seq: [2]uint32{g.Uint32(), g.Uint32()}}
	k.now = max(clockAt(float64(i)*0.05), g.free[from]+1000)
	if g.IntN(4) == 0 { // the sequence numbers wrap around soon
		k.seq = [2]uint32{-g.Uint32N(5000), -g.Uint32N(5000)}
	}
	k.segment(client, k.seq[client], syn, nil)
	k.seq[client]++
	k.segment(server, k.seq[server], syn|ack, nil)
	k.seq[server]++

	behaviour := "usual"
	if g.odd && i%2 == 0 {
		behaviour = []string{"no TLS", "refuses the certificate", "breaks off", "no keys", "begun earlier", "out of turn"}[i/2%6]
	}
	send, readable := k.send, behaviour == "usual"
	if g.tls && behaviour != "no TLS" {
		s := newTLSWriter(g.Rand)
		if behaviour != "no keys" {
			g.keys.WriteString(s.keyLog())
		}
		flights := s.handshake(!g.gaps && g.IntN(4) == 0)
		switch behaviour {
		case "refuses the certificate":
			flights[len(flights)-1] = s.seal(client, 21, []byte{2, 42}, 0)
		case "breaks off":
			flights = [][]byte{flights[0][:g.IntN(len(flights[0]))]}
		case "out of turn":
			flights = [][]byte{append(plainRecord(recordHandshake, handshakeMessage(finished, s.random)),
				plainRecord(recordHandshake, handshakeMessage(keyUpdate, []byte{0}))...)}
		}
		for i, flight := range flights {
			k.send(i%2, flight)
			if i == 0 && behaviour == "begun earlier" { // the recorder has missed everything so far
				g.frames = g.frames[:begin]
			}
		}
		if len(flights) == 1 || behaviour == "refuses the certificate" {
			k.close()
			return
		}
		send = func(from int, data []byte) {
			if g.IntN(9) == 0 {
				k.send(from, s.updateKeys(from))
			}
			cut := g.IntN(len(data)) // two records, of which the first can be empty
			k.send(from, append(s.seal(from, 23, data[:cut], g.IntN(3)), s.seal(from, 23, data[cut:], 0)...))
		}
	}
	message := send
	if g.web {
		send(client, []byte("GET /mqtt HTTP/1.1\r\nHost: broker\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"))
		send(server, []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"))
		message = func(from int, data []byte) {
			if cut := g.IntN(len(data)); cut > 0 && g.IntN(3) == 0 { // in two parts, with a ping between them
				send(from, k.webFrame(from, 0x02, data[:cut]))
				send(from, k.webFrame(from, 0x89, []byte("ping")))
				send(from, k.webFrame(from, 0x80, data[cut:]))
			} else {
				send(from, k.webFrame(from, 0x82, data))
			}
		}
	}
	message(client, connectPacket(connectData{client: fmt.Sprint("client-", i), keepalive: 60, clean: true}))
	if behaviour == "no TLS" { // the broker does not understand it
		k.close()
		return
	}
	message(server, connackPacket)
	for range g.IntN(8) {
		size := g.IntN(80)
		if g.IntN(6) == 0 {
			size = g.IntN(9000)
		}
		// tshark takes some publications with QoS 0 in WebSocket for another protocol.
		topic, payload, qos := fmt.Sprint("t/", i), strings.Repeat(fmt.Sprint(g.IntN(10)), size), byte(1+g.IntN(2))
		if !g.web {
			qos = byte(g.IntN(3))
		}
		message(g.IntN(2), publishPacket(topic, payload, qos, 1+g.IntN(60000), g.IntN(2) == 0, g.IntN(5) == 0))
		if readable {
			g.sent = append(g.sent, topic+" "+payload)
		}
	}
	k.close()
}

func (k *dialog) segment(from int, seq uint32, flags byte, data []byte) {
	k.now += 20 + k.Int64N(200)
	k.tcp(k.now, k.ends[from], k.ends[1-from], seq, k.seq[1-from], flags, data)
	k.free[k.ends[client]] = k.now
}

// send sends data in segments of random size. They have at least 14 bytes, because
// tshark takes a repeated segment of one byte for a keep-alive and does not
// understand a WebSocket frame whose header is cut.
func (k *dialog) send(from int, data []byte) {
	type part struct{ from, to int }
	var parts []part
	for at := 0; at < len(data); {
		to := min(at+1460, at+14+k.IntN(3000))
		if len(data)-to < 14 {
			to = min(len(data), at+1460)
		}
		parts = append(parts, part{at, to})
		at = to
	}
	if k.faults {
		for range 1 + len(parts)/3 {
			i := k.IntN(len(parts))
			p, later := parts[i], i+k.IntN(len(parts)-i)
			switch k.IntN(4) {
			case 0: // lost, and sent again after others
				parts = slices.Insert(slices.Delete(parts, i, i+1), later, p)
			case 1: // sent twice
				parts = slices.Insert(parts, later+1, p)
			case 2: // sent again together with other data
				p.to = min(len(data), p.from+1460)
				parts = slices.Insert(parts, later+1, p)
			}
		}
	}
	if k.gaps && k.IntN(12) == 0 {
		parts = slices.Delete(parts, 0, 1)
	}
	for _, p := range parts {
		k.segment(from, k.seq[from]+uint32(p.from), psh|ack, data[p.from:p.to])
	}
	k.seq[from] += uint32(len(data))
	k.segment(1-from, k.seq[1-from], ack, nil)
}

// close closes the connection from a random end, with FIN or RST.
func (k *dialog) close() {
	first := k.IntN(2)
	if k.IntN(4) == 0 {
		k.segment(first, k.seq[first], rst, nil)
		return
	}
	for _, from := range []int{first, 1 - first} {
		k.segment(from, k.seq[from], fin|ack, nil)
		k.seq[from]++
	}
	k.segment(first, k.seq[first], ack, nil)
}

// webFrame returns a WebSocket frame. Those of the client are masked.
func (k *dialog) webFrame(from int, first byte, data []byte) []byte {
	out, masked := []byte{first}, byte(0)
	if from == client {
		masked = 128
	}
	if len(data) < 126 {
		out = append(out, masked|byte(len(data)))
	} else {
		out = binary.BigEndian.AppendUint16(append(out, masked|126), uint16(len(data)))
	}
	if from == server {
		return append(out, data...)
	}
	mask := binary.BigEndian.AppendUint32(nil, k.Uint32())
	out = append(out, mask...)
	for i, b := range data {
		out = append(out, b^mask[i%4])
	}
	return out
}

// tlsWriter writes the records of a TLS 1.3 connection. Its secrets are random: with
// a key log, a decoder needs no key exchange.
type tlsWriter struct {
	*rand.Rand
	random  []byte // of the client
	number  uint16 // of the cipher suite
	suite   *cipherSuite
	secrets trafficSecrets
	ends    [2]tlsEnd
}

func newTLSWriter(r *rand.Rand) *tlsWriter {
	s := &tlsWriter{Rand: r, number: 0x1301 + uint16(r.IntN(2))}
	s.random, s.suite = s.bytes(32), cipherSuites[s.number]
	for i := range s.ends {
		s.secrets.handshake[i], s.secrets.application[i] = s.bytes(s.suite.hash().Size()), s.bytes(s.suite.hash().Size())
		s.ends[i].protect(s.suite, s.secrets.handshake[i])
	}
	return s
}

func (s *tlsWriter) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(s.Uint32())
	}
	return b
}

func (s *tlsWriter) keyLog() string {
	text := "# a comment\n"
	for label, secret := range map[string][]byte{
		"CLIENT_HANDSHAKE_TRAFFIC_SECRET": s.secrets.handshake[client],
		"SERVER_HANDSHAKE_TRAFFIC_SECRET": s.secrets.handshake[server],
		"CLIENT_TRAFFIC_SECRET_0":         s.secrets.application[client],
		"SERVER_TRAFFIC_SECRET_0":         s.secrets.application[server],
		"EXPORTER_SECRET":                 s.random,
	} {
		text += label + " " + hex.EncodeToString(s.random) + " " + hex.EncodeToString(secret) + "\n"
	}
	return text
}

// sized puts the length of the content in front of it, in the given number of bytes.
func sized(width int, content ...[]byte) []byte {
	all := slices.Concat(content...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(all)))[4-width:], all...)
}

func handshakeMessage(kind byte, content ...[]byte) []byte {
	return append([]byte{kind}, sized(3, content...)...)
}

func plainRecord(kind byte, content []byte) []byte {
	return append([]byte{kind, 3, 3}, sized(2, content)...)
}

// seal returns an encrypted record with some padding.
func (s *tlsWriter) seal(from int, kind byte, content []byte, padding int) []byte {
	e := &s.ends[from]
	inner := slices.Concat(content, []byte{kind}, make([]byte, padding))
	header := binary.BigEndian.AppendUint16([]byte{23, 3, 3}, uint16(len(inner)+e.cipher.Overhead()))
	nonce := binary.BigEndian.AppendUint64(make([]byte, 4), e.number)
	for i := range nonce {
		nonce[i] ^= e.iv[i]
	}
	e.number++
	return append(header, e.cipher.Seal(nil, nonce, inner, header)...)
}

// handshake returns what the client and the server send in turn. With retry, the
// server asks for a second ClientHello.
func (s *tlsWriter) handshake(retry bool) [][]byte {
	extension := func(kind byte, content ...[]byte) []byte { return append([]byte{0, kind}, sized(2, content...)...) }
	hello := func() []byte { // sometimes in two records
		share := s.bytes([]int{32, 1216}[s.IntN(2)]) // with a post-quantum key, it does not fit into one segment
		m := handshakeMessage(clientHello, []byte{3, 3}, s.random, sized(1, s.bytes(32)), []byte{0, 4, 0x13, 1, 0x13, 2, 1, 0},
			sized(2, extension(43, []byte{2, 3, 4}), extension(51, sized(2, []byte{0, 29}, sized(2, share)))))
		cut := s.IntN(len(m)-1) + 1
		return append(plainRecord(recordHandshake, m[:cut]), plainRecord(recordHandshake, m[cut:])...)
	}
	answer := func(random []byte) []byte {
		return plainRecord(recordHandshake, handshakeMessage(serverHello, []byte{3, 3}, random, sized(1, s.bytes(32)),
			binary.BigEndian.AppendUint16(nil, s.number), []byte{0},
			sized(2, extension(43, []byte{3, 4}), extension(51, []byte{0, 29}, sized(2, s.bytes(32))))))
	}
	changeCipherSpec := plainRecord(recordChangeCipherSpec, []byte{1})
	flights := [][]byte{hello()}
	if retry {
		flights = append(flights, append(answer(helloRetryRequest[:]), changeCipherSpec...), hello())
	}
	verify := s.bytes(s.suite.hash().Size())
	rest := slices.Concat(handshakeMessage(8, []byte{0, 0}), handshakeMessage(11, s.bytes(700)),
		handshakeMessage(15, s.bytes(76)), handshakeMessage(finished, verify))
	cut := s.IntN(len(rest)-1) + 1
	flights = append(flights, slices.Concat(answer(s.bytes(32)), changeCipherSpec,
		s.seal(server, recordHandshake, rest[:cut], 0), s.seal(server, recordHandshake, rest[cut:], 9)))
	flights = append(flights, append(changeCipherSpec, s.seal(client, recordHandshake, handshakeMessage(finished, verify), 0)...))
	for i := range s.ends {
		s.ends[i].protect(s.suite, s.secrets.application[i])
	}
	ticket := handshakeMessage(4, s.bytes(120))
	return append(flights, s.seal(server, recordHandshake, append(ticket, ticket...), 0))
}

// updateKeys returns a KeyUpdate message. After it, the end uses new keys.
func (s *tlsWriter) updateKeys(from int) []byte {
	record := s.seal(from, recordHandshake, handshakeMessage(keyUpdate, []byte{0}), 0)
	s.ends[from].protect(s.suite, s.suite.expand(s.ends[from].secret, "traffic upd", s.suite.hash().Size()))
	return record
}
