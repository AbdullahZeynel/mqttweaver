// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/gate"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// Settings is the content of settings.json. Device is set for a device, Listener
// for a listener, and neither for an external machine.
type Settings struct {
	Name     string               `json:"name"`
	Device   *config.DeviceSpec   `json:"device,omitempty"`
	Listener *config.ListenerSpec `json:"listener,omitempty"`
	Speed    float64              `json:"speed"`
	Access   Access               `json:"access"`
}

// Request is one line on the control socket.
type Request struct {
	Command
	AtUS    int64 `json:"at_us,omitempty"`    // connect: when
	StartUS int64 `json:"start_us,omitempty"` // start
	EndUS   int64 `json:"end_us,omitempty"`   // start
}

// State is the answer to every request.
type State struct {
	Error  string  `json:"error,omitempty"`
	Phase  string  `json:"phase"` // waiting, connected, running, done
	Online bool    `json:"online"`
	Sent   int     `json:"sent"`
	LateMS float64 `json:"late_ms"`
	Last   string  `json:"last,omitempty"`
	Doing  string  `json:"doing,omitempty"`
}

// Paths inside every container.
const (
	Dir    = "/mqttweaver"
	Socket = "/run/mqttweaver/ctl.sock"
)

func load(dir string) (*Settings, *Journal, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		return nil, nil, err
	}
	s := &Settings{}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "log.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, nil, err
	}
	return s, NewJournal(f), nil
}

// Journal writes one JSON line per event. A separate goroutine writes to the file,
// because a write can block for some hundred milliseconds while the file system is
// busy, and a message must not be sent late for that reason.
type Journal struct {
	mu     sync.Mutex
	closed bool
	lines  chan []byte
	done   chan struct{}
}

func NewJournal(w io.Writer) *Journal {
	j := &Journal{lines: make(chan []byte, 1<<14), done: make(chan struct{})}
	go func() {
		defer close(j.done)
		for b := range j.lines {
			w.Write(b)
		}
	}()
	return j
}

// Write adds a line. After Close it does nothing.
func (j *Journal) Write(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.closed {
		j.lines <- append(b, '\n')
	}
}

// Close returns when all lines are in the file.
func (j *Journal) Close() {
	j.mu.Lock()
	if !j.closed {
		j.closed = true
		close(j.lines)
	}
	j.mu.Unlock()
	<-j.done
}

// agent is the process of a device or an external machine.
type agent struct {
	settings *Settings
	log      *Journal
	link     *Link
	player   *Player
	phase    string
	online   bool
	start    int64
	end      int64
	lateMS   float64
	programs map[int]*program
}

type program struct {
	Command
	name string
	cmd  *exec.Cmd
	ends time.Time
}

// Device is the main loop of a device or an external machine. All state is changed
// on this goroutine.
func Device(dir, socket string) error {
	// A panic in a goroutine started by plugged-in code cannot be recovered here.
	// Its text stays in crash.txt, which is removed after a normal end.
	crash := filepath.Join(dir, "crash.txt")
	if f, err := os.Create(crash); err == nil {
		debug.SetCrashOutput(f, debug.CrashOptions{})
		f.Close()
	}
	err := runDevice(dir, socket)
	os.Remove(crash)
	return err
}

func runDevice(dir, socket string) error {
	settings, log, err := load(dir)
	if err != nil {
		return err
	}
	defer log.Close()
	requests, err := serve(socket)
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	online := make(chan bool, 16)
	finished := make(chan int, 16)
	a := &agent{settings: settings, log: log, phase: "waiting", programs: map[int]*program{}}
	timer := time.NewTimer(time.Hour)
	for {
		timer.Reset(a.idleTime())
		select {
		case r := <-requests:
			err := a.handle(r.Request, online, finished)
			s := a.state()
			if err != nil {
				s.Error = err.Error()
			}
			r.reply <- s
			if r.Do == "finish" {
				a.finish()
				return nil
			}
		case up := <-online:
			a.online = up
			if a.player != nil {
				a.player.SetOnline(up)
			}
			if a.phase == "waiting" && up {
				a.phase = "connected"
			}
		case event := <-finished:
			a.ended(event)
		case <-timer.C:
			if err := a.step(); err != nil {
				return err
			}
			if a.phase == "done" {
				return nil
			}
		case <-stop:
			a.finish()
			return nil
		}
	}
}

// idleTime returns the time until the next step is due.
func (a *agent) idleTime() time.Duration {
	w := time.Hour
	if a.phase == "running" {
		next := a.end
		if a.player != nil {
			next = min(next, satAdd(a.start, a.player.Next()))
		}
		w = time.Until(time.UnixMicro(next))
	}
	for _, p := range a.programs {
		if !p.ends.IsZero() {
			w = min(w, time.Until(p.ends))
		}
	}
	return max(0, w)
}

// satAdd adds without overflow; b is math.MaxInt64 if nothing is planned.
func satAdd(a, b int64) int64 {
	if b > 1<<61 {
		return 1 << 62
	}
	return a + b
}

func (a *agent) step() error {
	now := time.Now()
	for _, p := range a.programs {
		if !p.ends.IsZero() && !now.Before(p.ends) {
			p.stop()
			p.ends = time.Time{}
		}
	}
	if a.phase != "running" {
		return nil
	}
	if now.UnixMicro() >= a.end && (a.player == nil || satAdd(a.start, a.player.Next()) >= a.end) {
		a.finish()
		return nil
	}
	if a.player == nil || satAdd(a.start, a.player.Next()) > now.UnixMicro() {
		return nil
	}
	a.lateMS = float64(now.UnixMicro()-a.start-a.player.Next()) / 1000
	return a.player.Step()
}

func (a *agent) state() State {
	s := State{Phase: a.phase, Online: a.online, LateMS: a.lateMS}
	if p := a.player; p != nil {
		s.Sent, s.Last, s.Doing = p.sent, p.LastText, p.Doing()
	}
	for _, p := range a.programs {
		s.Doing = strings.TrimPrefix(s.Doing+", "+p.name, ", ")
	}
	return s
}

func (a *agent) handle(r Request, online chan<- bool, finished chan<- int) error {
	d := a.settings.Device
	switch r.Do {
	case "status", "finish":
		return nil
	case "connect":
		if d == nil || a.link != nil {
			return errors.New("nothing to connect")
		}
		a.link = &Link{Access: a.settings.Access, Client: d.Client, Set: d.MQTT, Status: d.Status, Net: d.Net,
			Log: func(l Line) { a.log.Write(l) }, Up: func(up bool) { online <- up }}
		time.AfterFunc(time.Until(time.UnixMicro(r.AtUS)), a.link.Start)
		return nil
	case "start":
		a.start, a.end, a.phase = r.StartUS, r.EndUS, "running"
		if d == nil {
			return nil
		}
		read, err := readings(filepath.Join(Dir, "source.jsonl"))
		if err != nil {
			return err
		}
		a.player, err = NewPlayer(d, a.settings.Speed, r.StartUS, read, a)
		if err == nil {
			a.player.SetOnline(a.online)
		}
		return err
	}
	if a.phase != "running" {
		return errors.New("the replay has not started yet")
	}
	_, isProgram := device.NewProgram(r.Name)
	if r.Do == "run" && isProgram {
		return a.launch(r.Command, finished)
	}
	if r.Do == "stop" {
		return a.stop(r.Command)
	}
	if a.player == nil {
		return fmt.Errorf("this machine runs programs only; %q not found", r.Name)
	}
	return a.player.Do(r.Command, time.Now().UnixMicro()-a.start)
}

// Send and Log implement Sink.
func (a *agent) Send(o Outgoing) { a.link.Publish(o) }

func (a *agent) Log(l Line) {
	if l.Type == "rejoin" { // it is about the messages sent before it
		a.link.LogAfter(l)
	} else {
		a.log.Write(l)
	}
}

func (a *agent) finish() {
	for _, p := range a.programs {
		p.stop()
	}
	if a.player != nil {
		a.player.End()
	}
	bye := Line{Type: "bye"}
	if a.link != nil && a.player != nil {
		bye.Acked, bye.Unacked = a.link.Stop()
		bye.Sent = a.player.sent
	}
	bye.AtUS = time.Now().UnixMicro()
	a.log.Write(bye)
	a.phase = "done"
}

// stop ends one module or program, or everything on the device.
func (a *agent) stop(c Command) error {
	stopped := false
	for _, p := range a.programs {
		if c.Name == "" || p.name == c.Name {
			p.stop()
			stopped = true
		}
	}
	err := errors.New("nothing is running")
	if a.player != nil {
		err = a.player.Do(c, time.Now().UnixMicro()-a.start)
	}
	if err != nil && stopped { // the player had nothing to stop, so it has not logged the command
		a.log.Write(Line{Type: "command", AtUS: time.Now().UnixMicro(), Event: c.Event, Text: c.Text, As: c.As})
		return nil
	}
	return err
}

// launch starts a program as a separate process. Its traffic has the address of
// this device but its own connections.
func (a *agent) launch(c Command, finished chan<- int) error {
	access := a.settings.Access
	env := launchEnv{Access: access, Name: c.Name, Device: a.settings.Name, Strength: c.Strength}
	if d := a.settings.Device; d != nil {
		env.Topics = gate.Topics(d)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe", "program")
	cmd.Env = append(os.Environ(), "MQTTWEAVER_PROGRAM="+string(raw))
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	p := &program{Command: c, name: c.Name, cmd: cmd}
	if c.ForUS > 0 {
		p.ends = time.Now().Add(time.Duration(c.ForUS) * time.Microsecond)
	}
	a.programs[c.Event] = p
	a.log.Write(Line{Type: "command", AtUS: time.Now().UnixMicro(), Event: c.Event, Text: c.Text, As: c.As, Kind: "program"})
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			a.log.Write(Line{Type: "note", AtUS: time.Now().UnixMicro(), Event: c.Event, Text: s.Text()})
		}
		cmd.Wait()
		finished <- c.Event
	}()
	return nil
}

func (p *program) stop() {
	p.cmd.Process.Signal(syscall.SIGTERM)
	time.AfterFunc(2*time.Second, func() { p.cmd.Process.Kill() })
}

func (a *agent) ended(event int) {
	if p := a.programs[event]; p != nil {
		delete(a.programs, event)
		a.log.Write(Line{Type: "command-end", AtUS: time.Now().UnixMicro(), Event: event, Text: p.Text, As: p.As, Kind: "program"})
	}
}

type launchEnv struct {
	Access
	Name     string   `json:"name"`
	Device   string   `json:"device"`
	Topics   []string `json:"topics"`
	Strength float64  `json:"strength"`
}

// Program is the main function of the process started by launch.
func Program() error {
	var e launchEnv
	if err := json.Unmarshal([]byte(os.Getenv("MQTTWEAVER_PROGRAM")), &e); err != nil {
		return errors.New("this command only works inside a device")
	}
	p, ok := device.NewProgram(e.Name)
	if !ok {
		return fmt.Errorf("program not found: %q", e.Name)
	}
	conf, err := e.TLS()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	err = p.Run(ctx, device.Env{
		Broker:   e.Broker,
		TLS:      conf,
		Username: e.Username,
		Password: e.Password,
		Device:   e.Device,
		Topics:   e.Topics,
		Strength: e.Strength,
		Log:      func(f string, a ...any) { fmt.Printf(f+"\n", a...) },
	})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// readings returns a function that reads source.jsonl one reading at a time.
func readings(path string) (func() (*source.Reading, error), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bufio.NewReaderSize(f, 1<<16))
	return func() (*source.Reading, error) {
		r := &source.Reading{}
		if err := d.Decode(r); err == io.EOF {
			f.Close()
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		return r, nil
	}, nil
}

type call struct {
	Request
	reply chan State
}

// serve listens on the control socket. It is a Unix socket, so commands do not
// appear in the capture.
func serve(path string) (<-chan call, error) {
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	out := make(chan call)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				d, e := json.NewDecoder(c), json.NewEncoder(c)
				for {
					req := call{reply: make(chan State, 1)}
					if d.Decode(&req.Request) != nil {
						return
					}
					out <- req
					if e.Encode(<-req.reply) != nil {
						return
					}
				}
			}()
		}
	}()
	return out, nil
}

// Ask sends one request to a control socket.
func Ask(path string, r Request) (State, error) {
	var s State
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return s, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(r); err != nil {
		return s, err
	}
	if err := json.NewDecoder(c).Decode(&s); err != nil {
		return s, err
	}
	if s.Error != "" {
		return s, Refused(s.Error)
	}
	return s, nil
}

// Refused is the error of a device that did not carry out a command. After any
// other error of Ask it is unknown whether the command was carried out.
type Refused string

func (r Refused) Error() string { return string(r) }

// Received is one line of a listener's log.
type Received struct {
	Type    string `json:"type"`
	AtUS    int64  `json:"at_us"`
	Topic   string `json:"topic,omitempty"`
	Payload string `json:"payload"`
	QoS     int    `json:"qos"`
	Retain  bool   `json:"retain"`
	Dup     bool   `json:"dup"`
}

// Listen is the main loop of a listener. Like a device, it waits for the connect
// request, because its veth has to be set up first.
func Listen(dir, socket string) error {
	settings, log, err := load(dir)
	if err != nil {
		return err
	}
	defer log.Close()
	requests, err := serve(socket)
	if err != nil {
		return err
	}
	l := settings.Listener
	lost := make(chan error, 1)
	link := &Link{Access: settings.Access, Client: l.Client, Set: config.MQTTSpec{KeepAliveS: 60, CleanSession: true},
		Log: func(x Line) { log.Write(x) }}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	for waiting := true; waiting; {
		select {
		case r := <-requests:
			waiting = r.Do != "connect"
			r.reply <- State{Phase: "waiting"}
		case <-stop:
			return nil
		}
	}
	go func() {
		for r := range requests {
			r.reply <- State{Phase: "running"}
		}
	}()
	for {
		c, err := link.connect(lost)
		if err == nil {
			filters := map[string]byte{}
			for _, t := range l.Topics {
				filters[t] = byte(l.QoS)
			}
			t := c.SubscribeMultiple(filters, func(_ mqtt.Client, m mqtt.Message) {
				log.Write(Received{Type: "received", AtUS: time.Now().UnixMicro(), Topic: m.Topic(), Payload: string(m.Payload()),
					QoS: int(m.Qos()), Retain: m.Retained(), Dup: m.Duplicate()})
			})
			if t.Wait(); t.Error() == nil {
				log.Write(Line{Type: "subscribed", AtUS: time.Now().UnixMicro()})
				select {
				case e := <-lost:
					log.Write(Line{Type: "disconnect", AtUS: time.Now().UnixMicro(), Conn: link.conn, Reason: e.Error()})
				case <-stop:
					c.Disconnect(250)
					log.Write(Line{Type: "disconnect", AtUS: time.Now().UnixMicro(), Conn: link.conn, Reason: "finished"})
					return nil
				}
			} else {
				c.Disconnect(0)
			}
		}
		select {
		case <-time.After(2 * time.Second):
		case <-stop:
			return nil
		}
	}
}
