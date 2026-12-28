// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Tests of the connection against a broker that can close all connections or stop
// answering. Run with -race.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

type miniBroker struct {
	l     net.Listener
	mu    sync.Mutex
	conns map[net.Conn]bool
	mute  bool // accept connections, but answer nothing
}

func newMiniBroker(t *testing.T) *miniBroker {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &miniBroker{l: l, conns: map[net.Conn]bool{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.conns[c] = true
			b.mu.Unlock()
			go b.serve(c)
		}
	}()
	t.Cleanup(func() { l.Close(); b.closeAll() })
	return b
}

func (b *miniBroker) closeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.conns {
		c.Close()
		delete(b.conns, c)
	}
}

func (b *miniBroker) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		h, err := r.ReadByte()
		if err != nil {
			return
		}
		size, shift := 0, 0
		for {
			x, err := r.ReadByte()
			if err != nil {
				return
			}
			size |= int(x&127) << shift
			shift += 7
			if x&128 == 0 {
				break
			}
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		b.mu.Lock()
		mute := b.mute
		b.mu.Unlock()
		if mute {
			continue
		}
		switch h >> 4 {
		case 1: // CONNECT
			c.Write([]byte{0x20, 2, 0, 0})
		case 3: // PUBLISH
			if h>>1&3 > 0 {
				n := 2 + int(binary.BigEndian.Uint16(body)) // the packet identifier follows the topic
				c.Write([]byte{0x40, 2, body[n], body[n+1]})
			}
		case 12: // PINGREQ
			c.Write([]byte{0xd0, 0})
		case 14: // DISCONNECT
			return
		}
	}
}

type lineLog struct {
	mu    sync.Mutex
	lines []Line
}

func (l *lineLog) add(x Line) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, x)
}

func (l *lineLog) all() []Line {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Line(nil), l.lines...)
}

// outgoing returns a message of row i that is due now.
func outgoing(i int, qos int) Outgoing {
	p, row := fmt.Sprintf("m%d", i), i
	return Outgoing{Topic: "a/b", Payload: p, QoS: byte(qos), Line: &Line{
		Type:    "message",
		Row:     &row,
		Payload: &p,
		Topic:   "a/b",
		QoS:     qos,
		Cause:   "reading",
		DueUS:   time.Now().UnixMicro(),
	}}
}

// countLines counts the lines of each row.
func countLines(lines []Line) (sent, lost map[int]int) {
	sent, lost = map[int]int{}, map[int]int{}
	for _, l := range lines {
		if l.Row == nil {
			continue
		}
		if l.Type == "message" {
			sent[*l.Row]++
		} else if l.Type == "withheld" {
			lost[*l.Row]++
		}
	}
	return
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out waiting for " + what)
}

// Every message has exactly one line in the log, even if the broker closes the
// connection several times.
func TestEveryMessageIsLoggedOnce(t *testing.T) {
	for _, mode := range []string{"persistent", "per-message"} {
		b, log := newMiniBroker(t), &lineLog{}
		l := &Link{Access: Access{Broker: b.l.Addr().String()}, Client: "d1", Log: log.add, Up: func(bool) {},
			Set: config.MQTTSpec{QoS: 1, KeepAliveS: 60, CleanSession: true, Connection: mode, RetryUS: 20_000}}
		l.Start()
		const n = 600
		for i := range n {
			l.Publish(outgoing(i, 1))
			if i%150 == 100 {
				b.closeAll()
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		l.Stop()
		sent, lost := countLines(log.all())
		for i := range n {
			if sent[i]+lost[i] != 1 {
				t.Errorf("%s: message %d has %d message lines and %d withheld lines, want one line", mode, i, sent[i], lost[i])
				break
			}
		}
	}
}

// Without a buffer, a message from before the reconnect must not be sent after it.
func TestNoOldMessagesAfterReconnect(t *testing.T) {
	b, log := newMiniBroker(t), &lineLog{}
	up := make(chan bool, 100)
	l := &Link{Access: Access{Broker: b.l.Addr().String()}, Client: "d1", Log: log.add, Up: func(u bool) { up <- u },
		Set: config.MQTTSpec{QoS: 0, KeepAliveS: 60, CleanSession: true, Connection: "persistent", RetryUS: 1_500_000}}
	l.Start()
	<-up
	b.closeAll()
	waitUntil(t, "disconnect", func() bool {
		for _, x := range log.all() {
			if x.Type == "disconnect" {
				return true
			}
		}
		return false
	})
	// The player learns of the loss a little later, so it can still publish.
	l.Publish(outgoing(7, 0))
	<-up // false
	<-up // true
	time.Sleep(100 * time.Millisecond)
	l.Stop()
	for _, x := range log.all() {
		if x.Type == "message" && x.Row != nil {
			t.Errorf("message 7 was sent %.1f s late with cause %q", float64(x.AtUS-x.DueUS)/1e6, x.Cause)
		}
	}
}

// If the run ends while the broker does not answer, the waiting messages must be
// in the log.
func TestStopWithoutAnswerFromBroker(t *testing.T) {
	b, log := newMiniBroker(t), &lineLog{}
	b.mute = true
	l := &Link{Access: Access{Broker: b.l.Addr().String()}, Client: "d1", Log: log.add, Up: func(bool) {},
		Set: config.MQTTSpec{QoS: 1, KeepAliveS: 60, CleanSession: true, Connection: "per-message", RetryUS: 1_000_000, BufferUS: 1 << 60}}
	l.Start()
	const n = 20
	for i := range n {
		l.Publish(outgoing(i, 1))
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	l.Stop()
	took := time.Since(start)
	sent, lost := countLines(log.all()) // later lines do not count: the process ends after Stop
	missing := 0
	for i := range n {
		if sent[i]+lost[i] == 0 {
			missing++
		}
	}
	if missing > 0 {
		t.Errorf("Stop returned after %.1f s, and %d of %d waiting messages are not in the log", took.Seconds(), missing, n)
	}
}

// A rejoin line must not overtake the messages that were published before it.
func TestLogAfter(t *testing.T) {
	var got string
	l := &Link{Log: func(x Line) { got += fmt.Sprintf("%s@%d ", x.Type, x.AtUS) }, queue: make(chan Outgoing, 4)}
	a, b := Outgoing{Line: &Line{Type: "message"}}, Outgoing{Line: &Line{Type: "message"}}
	l.LogAfter(Line{Type: "rejoin", AtUS: 1})
	l.Publish(a)
	l.LogAfter(Line{Type: "rejoin", AtUS: 2})
	l.Publish(b)
	l.logOnce(a, Line{Type: "message", AtUS: 3})
	l.logOnce(b, Line{Type: "message", AtUS: 6})
	l.LogAfter(Line{Type: "rejoin", AtUS: 5}) // the time was read before the message was logged
	if want := "rejoin@1 message@3 rejoin@3 message@6 rejoin@6 "; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
