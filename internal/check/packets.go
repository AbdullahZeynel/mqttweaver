// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
)

// MQTT packet types.
const (
	typeConnect = 1 + iota
	typeConnack
	typePublish
	typePuback
	typePubrec
	typePubrel
	typePubcomp
	typeSubscribe
	typeSuback
	typeUnsubscribe
	typeUnsuback
	typePingreq
	typePingresp
	typeDisconnect
)

var typeNames = [16]string{"", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
	"SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH"}

// packet is one MQTT packet of the capture.
type packet struct {
	*content // nil unless it is a PUBLISH
	conn     *conn
	original *outgoing // of a PUBLISH to the broker; for a copy sent to a listener, that of the original
	at       int64     // time of the frame with its last byte
	frame    uint32    // number of that frame
	id       uint16
	head     byte // its first byte: the type and, for a PUBLISH, dup, QoS and retain
	up       bool // from the client to the broker
}

func (p *packet) kind() byte   { return p.head >> 4 }
func (p *packet) dup() bool    { return p.head&8 != 0 }
func (p *packet) qos() byte    { return p.head >> 1 & 3 }
func (p *packet) retain() bool { return p.head&1 != 0 }

// afterClose reports whether a packet was sent after the broker had closed the
// connection. This happens after a cut: once the link is back, the kernel of
// the device sends what is left in its buffer, and the broker answers with RST.
func (p *packet) afterClose() bool { return p.conn.closed != 0 && p.conn.closed < p.frame }

// outgoing is a PUBLISH packet from a client. All but the first field are only
// set for devices, in link.go.
type outgoing struct {
	*packet
	row     *logRow  // its line in the log of the device
	want    *message // the expected message it matches
	reached uint32   // number of the last listener that got a copy, see checkDelivery
	status  bool     // the online or offline message of a device
	resent  bool     // a repeat of the packet that is matched with the log line
	free    bool     // a measurement that no command accounts for
	acked   bool
}

// connectData holds the fields of a CONNECT packet.
type connectData struct {
	client      string
	keepalive   int
	clean       bool
	will        bool
	willTopic   string
	willPayload string
	willQoS     byte
	willRetain  bool
}

// stream is a TCP connection of the capture.
type stream struct {
	opened int64        // time of its first frame
	ends   [2]direction // what the client sends, what the server sends
	over   bool         // one end has closed the connection
	tls    *tlsSession  // nil if the broker does not use TLS
	web    *webSocket   // nil for MQTT directly over TCP
	mqtt   [2][]byte    // the start of an incomplete packet, from and to the broker
	conn   *conn        // nil before the first MQTT packet
}

// decoder extracts the MQTT packets from the frames of the capture.
type decoder struct {
	r       *run
	broker  [4]byte
	keys    map[[32]byte]*trafficSecrets
	streams map[[2]address]*stream // by the addresses of the client and of the server

	// The segment that is being decoded.
	segment
	*stream
	frame int
	at    int64
	from  int  // client or server
	up    bool // sent to the broker
}

// readPackets extracts the MQTT packets from the capture.
func (r *run) readPackets() error {
	d := &decoder{r: r, streams: map[[2]address]*stream{}}
	if ip, err := netip.ParseAddr(r.Broker.IP); err == nil && ip.Is4() {
		d.broker = ip.As4()
	}
	if r.Broker.TLS {
		var err error
		if d.keys, err = readKeys(filepath.Join(r.dir, "keys.log")); err != nil {
			return errors.New("no keys.log, the encrypted capture cannot be opened")
		}
	}
	err := eachFrame(filepath.Join(r.dir, "capture.pcap"), func(n int, at int64, _ int, data []byte) {
		if s, ok := parseSegment(data); ok {
			d.frame, d.at, d.segment = n, at, s
			d.decode()
		}
	})
	if err != nil {
		return err
	}
	if r.packets.n == 0 {
		return errors.New("no readable MQTT packet in the capture")
	}
	return nil
}

// decode takes one segment. Data counts for the frame that completes it: a packet
// belongs to the frame after which all its bytes are known.
func (d *decoder) decode() {
	fromServer := d.isBroker(d.src.port) && (d.src.ip == d.broker || !d.isBroker(d.dst.port))
	if !fromServer && !d.isBroker(d.dst.port) {
		return
	}
	d.from, d.up = client, d.dst.ip == d.broker
	key := [2]address{d.src, d.dst}
	if fromServer {
		d.from, d.up, key = server, false, [2]address{d.dst, d.src}
	}

	syn, answer := d.flags&flagSYN != 0, d.flags&flagACK != 0
	d.stream = d.streams[key]
	if s := d.stream; s == nil || syn && !s.expects(d.from, d.seq, answer) {
		d.stream = &stream{opened: d.at}
		if d.r.Broker.TLS {
			d.tls = &tlsSession{keys: d.keys}
		}
		if int(key[server].port) == d.r.Broker.WSPort {
			d.web = &webSocket{}
		}
		d.streams[key] = d.stream
	}
	if answer {
		d.ends[1-d.from].acknowledge(d.at, d.ack)
	}
	end := &d.ends[d.from]
	if syn {
		d.seq++ // it has a number of its own
	}
	if !end.begun && (syn || len(d.data) > 0) {
		end.begun, end.first, end.next = true, d.seq-1, d.seq
	}
	if d.flags&flagRST == 0 { // otherwise the data is an error text
		end.receive(d.at, d.seq, d.data, d.readTCP)
	}
	if d.flags&(flagFIN|flagRST) != 0 {
		d.over = true
		if fromServer && d.conn != nil && d.conn.closed == 0 {
			d.conn.closed = uint32(d.frame)
		}
	}
	if d.flags&flagFIN != 0 {
		end.closed, end.last = true, d.seq+uint32(len(d.data))
	}
	if d.ends[client].finished() && d.ends[server].finished() {
		d.tls, d.web, d.mqtt = nil, nil, [2][]byte{} // only retransmissions can follow
		d.ends[client].lost, d.ends[server].lost = true, true
	}
}

// expects reports whether a SYN belongs to the connection: it is a retransmission,
// or the first answer to the SYN of the other end. Otherwise it opens a new
// connection between the same ports.
func (s *stream) expects(from int, seq uint32, answer bool) bool {
	if e := &s.ends[from]; e.begun {
		return e.first == seq && !s.over
	}
	return answer
}

func (d *decoder) isBroker(port uint16) bool {
	return int(port) == d.r.Broker.Port || d.r.Broker.WSPort != 0 && int(port) == d.r.Broker.WSPort
}

func (d *decoder) readTCP(data []byte) {
	if d.tls != nil {
		d.tls.read(d.from, data, d.readTLS)
	} else {
		d.readTLS(data)
	}
}

func (d *decoder) readTLS(data []byte) {
	if d.web != nil {
		d.web.read(d.from, data, d.readMQTT)
	} else {
		d.readMQTT(data)
	}
}

// readMQTT cuts the packets out of the data of one direction.
func (d *decoder) readMQTT(data []byte) {
	rest := &d.mqtt[0]
	if d.up {
		rest = &d.mqtt[1]
	}
	if len(*rest) > 0 {
		*rest = append(*rest, data...)
		data = *rest
	}
	for {
		p, size := firstPacket(data)
		if size == 0 {
			break
		}
		d.add(p)
		data = data[size:]
	}
	if len(data) == 0 {
		*rest = nil
	} else {
		*rest = append((*rest)[:0], data...)
	}
}

// add stores a packet and, with the first one, its connection.
func (d *decoder) add(p wirePacket) {
	if d.conn == nil {
		from := d.src
		if !d.up {
			from = d.dst
		}
		d.conn = &conn{
			n: len(d.r.conns) + 1, opened: d.opened,
			ip: netip.AddrFrom4(from.ip).String(), port: strconv.Itoa(int(from.port)),
		}
		d.r.conns = append(d.r.conns, d.conn)
	}
	k := d.conn
	if k.connect == nil {
		k.connect = p.connect
	}
	k.accepted = k.accepted || p.head>>4 == typeConnack && !p.refused
	if k.closed == 0 {
		k.lastUse = max(k.lastUse, d.at)
	}
	stored := packet{conn: k, at: d.at, frame: uint32(d.frame), id: p.id, head: p.head, up: d.up}
	if stored.kind() == typePublish {
		stored.content = d.r.contents.add(p.topic, p.payload)
	}
	d.r.packets.add(stored)
}

// wirePacket is a decoded MQTT packet. The slices are only valid until the next
// one is decoded.
type wirePacket struct {
	head           byte
	id             uint16
	topic, payload []byte       // only in PUBLISH
	connect        *connectData // only in CONNECT
	refused        bool         // only in CONNACK
}

// firstPacket decodes the packet at the start of b and returns its length. The
// length is 0 if the packet is incomplete or the bytes are not MQTT.
func firstPacket(b []byte) (p wirePacket, size int) {
	head := 0
	for i := 1; head == 0; i++ { // remaining length: seven bits per byte, at most four bytes
		if i >= len(b) || i > 4 {
			return p, 0
		}
		size |= int(b[i]&127) << (7 * (i - 1))
		if b[i] < 128 {
			head = i + 1
		}
	}
	size += head
	if size > len(b) || b[0]>>4 == 0 {
		return p, 0
	}
	in := reader(b[head:size])
	p.head = b[0]
	switch p.head >> 4 {
	case typeConnect:
		in.text()  // protocol name
		in.next(1) // protocol level
		flags := in.byte()
		p.connect = &connectData{keepalive: in.number(), client: string(in.text())}
		p.connect.clean, p.connect.will = flags&0x02 != 0, flags&0x04 != 0
		if p.connect.will {
			p.connect.willQoS, p.connect.willRetain = flags>>3&3, flags&0x20 != 0
			p.connect.willTopic = string(in.text())
			p.connect.willPayload = string(in.text())
		}
	case typePublish:
		p.topic = in.text()
		if p.head>>1&3 > 0 {
			p.id = uint16(in.number())
		}
		p.payload = in
	case typeConnack:
		in.next(1)
		p.refused = in.byte() != 0
	case typePingreq, typePingresp, typeDisconnect:
	default:
		p.id = uint16(in.number())
	}
	return p, size
}

// reader reads the fields of a packet. Past the end it returns zero values.
type reader []byte

func (r *reader) next(n int) []byte {
	n = min(n, len(*r))
	field := (*r)[:n]
	*r = (*r)[n:]
	return field
}

func (r *reader) byte() byte {
	b := r.next(1)
	if len(b) == 0 {
		return 0
	}
	return b[0]
}

func (r *reader) number() int  { return int(r.byte())<<8 | int(r.byte()) }
func (r *reader) text() []byte { return r.next(r.number()) }
