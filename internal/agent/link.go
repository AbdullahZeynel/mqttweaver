// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

// Access is how a client reaches the broker.
type Access struct {
	Broker   string `json:"broker"` // host:port
	CA       string `json:"ca,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// TLS returns nil when the network is not encrypted.
func (a Access) TLS() (*tls.Config, error) {
	if a.CA == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(a.CA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot read the certificate: " + a.CA)
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// Link is the MQTT connection of a device. It publishes in order and reconnects
// after the retry interval of the gateway.
type Link struct {
	Access Access
	Client string
	Set    config.MQTTSpec
	Status config.StatusSpec
	Net    config.Net
	Log    func(Line)
	Up     func(bool) // called on every change of the connection

	queue   chan Outgoing
	quit    chan struct{}
	done    chan struct{}
	conn    int
	acked   atomic.Int64
	unacked atomic.Int64 // sent, not acknowledged yet

	mu       sync.Mutex
	unlogged []Outgoing // published, but without a line in the log yet; also lines from LogAfter
	logged   int64      // time of the last line of a message
}

func (l *Link) Start() {
	l.queue, l.quit, l.done = make(chan Outgoing, 4096), make(chan struct{}), make(chan struct{})
	if l.Set.Connection == "per-message" {
		go l.runPerMessage()
	} else {
		go l.runPersistent()
	}
}

// Publish queues a message and never blocks. Every message gets exactly one line
// in the log, sent or withheld.
func (l *Link) Publish(o Outgoing) {
	l.mu.Lock()
	l.unlogged = append(l.unlogged, o)
	l.mu.Unlock()
	select {
	case l.queue <- o:
	default: // the queue is full
		l.withhold(o)
	}
}

// logOnce writes the log line of a message; false if the message already has one.
func (l *Link) logOnce(o Outgoing, line Line) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.unlogged {
		if l.unlogged[i].Line == o.Line {
			l.unlogged = append(l.unlogged[:i:i], l.unlogged[i+1:]...)
			l.Log(line)
			l.logged = line.AtUS
			l.logWaiting()
			return true
		}
	}
	return false
}

// LogAfter writes a line after the lines of all messages published before it, and with
// a time after theirs. Those are written when the message is sent, which can take a
// moment.
func (l *Link) LogAfter(line Line) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.unlogged = append(l.unlogged, Outgoing{Line: &line})
	l.logWaiting()
}

// logWaiting writes the lines from LogAfter that no message precedes any more.
func (l *Link) logWaiting() {
	for len(l.unlogged) > 0 && l.unlogged[0].Line.Type != "message" {
		line := *l.unlogged[0].Line
		line.AtUS = max(line.AtUS, l.logged)
		l.Log(line)
		l.unlogged = l.unlogged[1:]
	}
}

func (l *Link) withhold(o Outgoing) { l.logOnce(o, offlineLine(o, time.Now())) }

// Stop sends what is queued, waits for acknowledgements and disconnects. If the
// broker does not answer, the remaining messages are logged as withheld.
func (l *Link) Stop() (acked, unacked int) {
	close(l.quit)
	select {
	case <-l.done:
	case <-time.After(6 * time.Second):
	}
	l.mu.Lock()
	rest := append([]Outgoing(nil), l.unlogged...)
	l.mu.Unlock()
	for _, o := range rest {
		l.withhold(o)
	}
	return int(l.acked.Load()), int(l.unacked.Load())
}

func (l *Link) options(local *atomic.Value, lost chan<- error) (*mqtt.ClientOptions, error) {
	conf, err := l.Access.TLS()
	if err != nil {
		return nil, err
	}
	o := mqtt.NewClientOptions().SetClientID(l.Client).SetUsername(l.Access.Username).SetPassword(l.Access.Password).
		SetProtocolVersion(4).SetCleanSession(l.Set.CleanSession).SetKeepAlive(time.Duration(l.Set.KeepAliveS) * time.Second).
		SetAutoReconnect(false).SetConnectRetry(false).SetOrderMatters(true).AddBroker("tcp://" + l.Access.Broker)
	o.SetCustomOpenConnectionFn(func(u *url.URL, _ mqtt.ClientOptions) (net.Conn, error) {
		var c net.Conn
		var err error
		if l.Set.Transport == "websocket" {
			scheme := "ws://"
			if conf != nil {
				scheme = "wss://"
			}
			c, err = mqtt.NewWebsocket(scheme+u.Host+"/mqtt", conf, 10*time.Second, nil, nil)
			if err == nil {
				c = &wsConn{Conn: c}
			}
		} else {
			c, err = dial(u.Host, l.Net, conf)
		}
		if err != nil {
			return nil, err
		}
		local.Store(c.LocalAddr().String())
		return c, nil
	})
	if l.Status.Enabled && l.Status.Offline != "" {
		o.SetWill(l.Status.Topic, l.Status.Offline, byte(l.Status.QoS), l.Status.Retain)
	}
	if lost != nil {
		o.SetConnectionLostHandler(func(_ mqtt.Client, err error) { lost <- err })
	}
	return o, nil
}

// wsConn is a WebSocket that sends a close frame and waits for the answer before
// it closes. Without that, every connection would end with a TCP reset, which
// real gateways do not cause.
type wsConn struct {
	net.Conn
	once sync.Once // the MQTT client may call Close more than once
	err  error
}

func (c *wsConn) Close() error {
	c.once.Do(func() {
		if w, ok := c.Conn.(interface {
			WriteControl(int, []byte, time.Time) error
		}); ok {
			const closeFrame = 8
			if w.WriteControl(closeFrame, []byte{0x03, 0xe8}, time.Now().Add(time.Second)) == nil { // status 1000, normal closure
				time.Sleep(30 * time.Millisecond) // the answer is read by the MQTT client
			}
		}
		c.err = c.Conn.Close()
	})
	return c.err
}

// dial opens a connection with the TCP options of the gateway.
func dial(host string, n config.Net, conf *tls.Config) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: -1, Control: func(_, _ string, raw syscall.RawConn) error {
		var optErr error
		err := raw.Control(func(fd uintptr) {
			if n.MSS > 0 {
				optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, n.MSS)
			}
			if n.Window > 0 && optErr == nil {
				optErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, n.Window)
			}
		})
		return errors.Join(err, optErr)
	}}
	c, err := d.Dial("tcp", host)
	if err != nil || conf == nil {
		return c, err
	}
	conf = conf.Clone()
	conf.ServerName, _, _ = net.SplitHostPort(host)
	t := tls.Client(c, conf)
	t.SetDeadline(time.Now().Add(10 * time.Second))
	if err := t.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	t.SetDeadline(time.Time{})
	return t, nil
}

func (l *Link) connect(lost chan<- error) (mqtt.Client, error) {
	var localAddr atomic.Value
	o, err := l.options(&localAddr, lost)
	if err != nil {
		return nil, err
	}
	c := mqtt.NewClient(o)
	at := time.Now().UnixMicro()
	t := c.Connect()
	select {
	case <-t.Done():
		err = t.Error()
	case <-l.quit: // the run is over; nil for a listener
		if !t.WaitTimeout(2 * time.Second) {
			go c.Disconnect(0)
			err = errors.New("the run is over")
		} else {
			err = t.Error()
		}
	}
	local, _ := localAddr.Load().(string)
	if err != nil {
		l.Log(Line{Type: "connect-failed", AtUS: at, Local: local, Reason: err.Error()})
		return nil, err
	}
	l.conn++
	l.Log(Line{Type: "connect", AtUS: at, Conn: l.conn, Client: l.Client, Local: local})
	if l.Status.Enabled && l.Status.Online != "" {
		text := l.Status.Online
		l.publish(c, Outgoing{Topic: l.Status.Topic, Payload: text, QoS: byte(l.Status.QoS), Retain: l.Status.Retain, Line: &Line{
			Type:    "message",
			Cause:   "status",
			Topic:   l.Status.Topic,
			Payload: &text,
			QoS:     l.Status.QoS,
			Retain:  l.Status.Retain,
		}})
	}
	return c, nil
}

func (l *Link) publish(c mqtt.Client, o Outgoing) mqtt.Token {
	line := *o.Line
	line.Conn, line.AtUS = l.conn, time.Now().UnixMicro()
	if line.Cause == "status" {
		l.Log(line) // not from the player, so not in unlogged
	} else if !l.logOnce(o, line) {
		return &mqtt.DummyToken{} // Stop has logged it as withheld
	}
	l.unacked.Add(1)
	t := c.Publish(o.Topic, o.QoS, o.Retain, o.Payload)
	go func() {
		<-t.Done()
		l.unacked.Add(-1)
		if t.Error() == nil && o.QoS > 0 {
			l.acked.Add(1)
		}
	}()
	return t
}

func (l *Link) runPersistent() {
	defer close(l.done)
	for {
		lost := make(chan error, 1)
		c, err := l.connect(lost)
		if err != nil {
			if l.waitRetry() {
				return
			}
			continue
		}
		// These were queued before the player learned that the connection was lost.
		// A gateway without a buffer does not send them.
		for n := len(l.queue); n > 0; n-- {
			o := <-l.queue
			if l.Set.BufferUS == 0 {
				l.withhold(o)
				continue
			}
			o.Line.Cause = "buffer"
			l.publish(c, o)
		}
		l.Up(true)
		again := l.serve(c, lost)
		if !again {
			return
		}
		l.Up(false)
		if l.waitRetry() {
			return
		}
	}
}

// serve publishes until the connection is lost (true) or the run is over (false).
func (l *Link) serve(c mqtt.Client, lost <-chan error) bool {
	for {
		select {
		case o := <-l.queue:
			l.publish(c, o)
		case err := <-lost:
			l.Log(Line{Type: "disconnect", AtUS: time.Now().UnixMicro(), Conn: l.conn, Reason: err.Error()})
			for n := len(l.queue); n > 0; n-- {
				l.withhold(<-l.queue)
			}
			return true
		case <-l.quit:
			for {
				select {
				case o := <-l.queue:
					l.publish(c, o)
					continue
				default:
				}
				break
			}
			for end := time.Now().Add(5 * time.Second); l.unacked.Load() > 0 && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			c.Disconnect(250)
			l.Log(Line{Type: "disconnect", AtUS: time.Now().UnixMicro(), Conn: l.conn, Reason: "finished"})
			return false
		}
	}
}

// runPerMessage opens a new connection for every message.
func (l *Link) runPerMessage() {
	var closing sync.WaitGroup
	defer close(l.done)
	defer closing.Wait()
	l.Up(true)
	unreachable := false // the run is over and the broker does not answer
	handle := func(o Outgoing) {
		if unreachable {
			l.withhold(o)
			return
		}
		c, err := l.connect(nil)
		for err != nil {
			if age := time.Now().UnixMicro() - o.Line.DueUS; age >= l.Set.BufferUS || l.waitRetry() {
				select {
				case <-l.quit:
					unreachable = true
				default:
				}
				l.withhold(o)
				return
			}
			o.Line.Cause = "buffer"
			c, err = l.connect(nil)
		}
		l.publish(c, o).WaitTimeout(10 * time.Second)
		n := l.conn
		closing.Add(1)
		go func() { // do not delay the next message
			defer closing.Done()
			c.Disconnect(250)
			l.Log(Line{Type: "disconnect", AtUS: time.Now().UnixMicro(), Conn: n, Reason: "message sent"})
		}()
	}
	for {
		select {
		case o := <-l.queue:
			handle(o)
		case <-l.quit:
			for {
				select {
				case o := <-l.queue:
					handle(o)
					continue
				default:
				}
				return
			}
		}
	}
}

// waitRetry waits before the next attempt; true means the run ended meanwhile.
func (l *Link) waitRetry() bool {
	select {
	case <-time.After(time.Duration(l.Set.RetryUS) * time.Microsecond):
		return false
	case <-l.quit:
		return true
	}
}
