// SPDX-License-Identifier: AGPL-3.0-or-later

package run

// A simulated run of many hours, to measure the time and memory that export and
// check need. The players are real; the network, the broker and the programs are
// simulated, with real TLS.
//
//	MQTTWEAVER_SCALE=12h TMPDIR=/a/disk go test ./internal/run -run Scale -v -timeout 1h
//
// It needs about 0.8 GB per hour in TMPDIR. With MQTTWEAVER_SCALE_DIR, it only writes
// the run folder there, for measurements with `mqttweaver export` and `check`.

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/check"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/export"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

const (
	scaleDevices     = 36
	scaleCommands    = 47  // per hour
	scaleAtOnce      = 9   // commands
	scaleBurstsEvery = 60  // minutes between two programs that open many connections
	scaleConnections = 300 // of such a program, within two minutes
	minute           = 60_000_000
)

var scaleGroups = []struct {
	name   string
	fields int
	period int // seconds between two readings
}{{"a", 5, 1}, {"b", 4, 1}, {"c", 3, 2}}

func init() {
	device.RegisterModule("scale-shift", func() device.Module {
		return moduleFunc(func(m device.Message, strength float64) []device.Message {
			for f := range m.Values {
				m.Values[f] += strength
			}
			return []device.Message{m}
		})
	})
	device.RegisterModule("scale-drop", func() device.Module {
		return moduleFunc(func(m device.Message, _ float64) []device.Message {
			if m.Row%3 == 0 {
				return nil
			}
			return []device.Message{m}
		})
	})
	device.RegisterModule("scale-delay", func() device.Module {
		return moduleFunc(func(m device.Message, strength float64) []device.Message {
			m.Delay = time.Duration(strength * float64(time.Second))
			return []device.Message{m}
		})
	})
}

func TestScale(t *testing.T) {
	length, err := time.ParseDuration(os.Getenv("MQTTWEAVER_SCALE"))
	if err != nil {
		t.Skip("MQTTWEAVER_SCALE is not set to a duration")
	}
	start := time.Now()
	if keep := os.Getenv("MQTTWEAVER_SCALE_DIR"); keep != "" {
		t.Logf("%s: written in %v", writeScaleRun(t, keep, length), time.Since(start).Round(time.Second))
		return
	}
	dir := writeScaleRun(t, t.TempDir(), length)
	runtime.GC()

	start = time.Now()
	sum, err := export.Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("export: %v, %d MQTT packets, %d published, %d by attacks", time.Since(start).Round(time.Second), sum.Packets, sum.Sent, sum.Attack)

	start = time.Now()
	report, err := check.Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	report.Print(&text)
	t.Logf("check: %v\n%s", time.Since(start).Round(time.Second), text.String())
	if !report.Passed {
		t.Error("the check failed")
	}
}

// writeScaleRun writes the project and the run folder. It returns the run folder.
func writeScaleRun(t *testing.T, parent string, length time.Duration) string {
	project := filepath.Join(parent, "scale")
	writeScaleProject(t, project, int(length.Seconds()))
	o := Options{Project: project, Home: project, Out: io.Discard}
	p, spec, streams, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	spec.Run, spec.StartUS = "scale", 1_798_340_000_000_000
	spec.EndUS = spec.StartUS + o.length(spec).Microseconds()
	dir, err := writeRunFolder(o, p, spec, streams)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, "run.json"), spec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capture.log"), []byte("0 packets dropped by kernel\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n := newScaleNetwork(t, dir, spec)
	for at := int64(0); at < spec.EndUS-spec.StartUS; at += minute {
		n.advance(min(at+minute, spec.EndUS-spec.StartUS))
	}
	n.close()
	return dir
}

func writeScaleProject(t *testing.T, project string, seconds int) {
	r := mrand.New(mrand.NewPCG(1, 2))
	if err := os.MkdirAll(filepath.Join(project, "library", "devices"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(project, "d.csv"))
	if err != nil {
		t.Fatal(err)
	}
	table := bufio.NewWriterSize(f, 1<<20)
	fmt.Fprint(table, "t")
	var values []int
	for d := range scaleDevices {
		for _, g := range scaleGroups {
			for i := range g.fields {
				fmt.Fprintf(table, ",d%d_%s%d", d, g.name, i)
				values = append(values, 200+r.IntN(800))
			}
		}
	}
	for s := range seconds {
		fmt.Fprintf(table, "\n%d", s)
		k := 0
		for range scaleDevices {
			for _, g := range scaleGroups {
				for range g.fields {
					if s%g.period == 0 {
						values[k] = max(0, values[k]+r.IntN(7)-3)
						fmt.Fprintf(table, ",%d.%d", values[k]/10, values[k]%10)
					} else {
						table.WriteByte(',')
					}
					k++
				}
			}
		}
	}
	table.WriteByte('\n')
	if err := errors.Join(table.Flush(), f.Close()); err != nil {
		t.Fatal(err)
	}

	var kind, entries strings.Builder
	kind.WriteString("messages:\n")
	for _, g := range scaleGroups {
		fmt.Fprintf(&kind, "  %s:\n    fields:\n", g.name)
		for i := range g.fields {
			fmt.Fprintf(&kind, "      %s%d: { decimals: 1, usual: [20, 100] }\n", g.name, i)
		}
	}
	for d := range scaleDevices {
		var from []string
		for _, g := range scaleGroups {
			for i := range g.fields {
				from = append(from, fmt.Sprintf("%s%d: d%d_%[1]s%[2]d", g.name, i, d))
			}
		}
		send := "when: every-reading"
		switch d % 9 {
		case 4:
			send = "when: on-change, min_change: 0.3"
		case 8:
			send = "every: 30s"
		}
		fmt.Fprintf(&entries, `  - name: d%[1]d
    kind: probe
    topic: scale/d%[1]d
    from: { %[2]s }
    shift: { "*": %[3]dms }
    override: { send: { %[4]s }, topic_form: { pattern: "{topic}/{message}" }, qos: { value: %[5]d } }
`, d, strings.Join(from, ", "), 1+d*27, send, d%3/2)
	}
	for name, text := range map[string]string{
		"library/devices/probe.yaml": kind.String(),
		"project.yaml": "name: scale\nrecord: encrypted\ndata: { file: d.csv, time: { column: t } }\nlisteners:\n" +
			"  - { name: panel, topics: [\"scale/#\"], qos: 0 }\n  - { name: store, topics: [\"scale/#\"], qos: 0 }\n" +
			"machines: [ { name: guest } ]\ndevices:\n" + entries.String(),
	} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// scaleNetwork simulates the network minute by minute, so that only the frames of
// one minute are in memory.
type scaleNetwork struct {
	t         *testing.T
	dir       string
	spec      *config.Spec
	devices   []*scaleDevice
	listeners []*scaleConn
	guest     *scaleFile
	programs  []agent.Line // of the external machine, not written yet
	received  []*scaleFile
	commands  *scaleFile
	keys      *os.File
	pcap      *bufio.Writer
	pcapFile  *os.File
	cert      tls.Certificate
	rest      []capturedFrame // of the next minutes
	last      int64           // when the broker has sent the last copy
}

type scaleDevice struct {
	index    int
	spec     *config.DeviceSpec
	player   *agent.Player
	sink     *scaleSink
	commands []scaleCommand // sorted by time
	conn     *scaleConn
	port     int // last one that a program has used
}

type scaleCommand struct {
	at, end int64 // since the start of the run
	event   int
	machine bool // on the external machine instead of a device
	text    string
	program string
}

// scaleFile is a file with one JSON value per line.
type scaleFile struct {
	f *os.File
	w *bufio.Writer
	e *json.Encoder
}

func (n *scaleNetwork) file(path ...string) *scaleFile {
	name := filepath.Join(append([]string{n.dir}, path...)...)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		n.t.Fatal(err)
	}
	f, err := os.Create(name)
	if err != nil {
		n.t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<16)
	return &scaleFile{f, w, json.NewEncoder(w)}
}

func (f *scaleFile) close() error { return errors.Join(f.w.Flush(), f.f.Close()) }

func newScaleNetwork(t *testing.T, dir string, spec *config.Spec) *scaleNetwork {
	n := &scaleNetwork{t: t, dir: dir, spec: spec}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	n.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if n.keys, err = os.Create(filepath.Join(dir, "keys.log")); err != nil {
		t.Fatal(err)
	}
	if n.pcapFile, err = os.Create(filepath.Join(dir, "capture.pcap")); err != nil {
		t.Fatal(err)
	}
	n.pcap = bufio.NewWriterSize(n.pcapFile, 1<<20)
	n.pcap.WriteString((&capture{}).pcap()) // the header
	n.commands = n.file("commands.jsonl")
	n.guest = n.file("machines", "guest", "log.jsonl")

	setup := &capture{}
	for i := range spec.Listeners {
		l := &spec.Listeners[i]
		at := spec.StartUS - 3_000_000 + int64(i)*50_000
		k := n.open(setup, at, l.IP, l.MAC, 41000)
		k.connect(at+5_000, l.Client, 60, 0)
		filter := l.Topics[0]
		k.send(at+6_000, true, mqttPacket(0x82, append([]byte{0, 1, 0, byte(len(filter))}, filter+"\x00"...)))
		k.send(at+6_100, false, []byte{0x90, 3, 0, 1, 0})
		log := n.file("listeners", l.Name, "log.jsonl")
		log.e.Encode(agent.Line{Type: "connect", AtUS: at + 5_500, Conn: 1, Client: l.Client, Local: l.IP + ":41000"})
		log.e.Encode(agent.Line{Type: "subscribed", AtUS: at + 6_200})
		n.listeners, n.received = append(n.listeners, k), append(n.received, log)
	}
	for i := range spec.Devices {
		n.devices = append(n.devices, n.newDevice(setup, i))
	}
	n.schedule()
	n.write(setup.frames, spec.StartUS)
	return n
}

func (n *scaleNetwork) newDevice(c *capture, i int) *scaleDevice {
	dev := &n.spec.Devices[i]
	at := n.spec.StartUS - 2_000_000 + int64(i)*20_000
	d := &scaleDevice{index: i, spec: dev, conn: n.open(c, at, dev.IP, dev.MAC, 40001), port: 50000}
	d.conn.connect(at+5_000, dev.Client, dev.MQTT.KeepAliveS, 0)
	d.sink = &scaleSink{log: n.file("devices", dev.Name, "log.jsonl")}
	d.sink.log.e.Encode(agent.Line{Type: "connect", AtUS: at + 5_500, Conn: 1, Client: dev.Client, Local: dev.IP + ":40001"})
	f, err := os.Open(filepath.Join(n.dir, "devices", dev.Name, "source.jsonl"))
	if err != nil {
		n.t.Fatal(err)
	}
	decoder := json.NewDecoder(bufio.NewReaderSize(f, 1<<16))
	d.player, err = agent.NewPlayer(dev, n.spec.Speed, n.spec.StartUS, func() (*source.Reading, error) {
		r := &source.Reading{}
		if err := decoder.Decode(r); err == io.EOF {
			return nil, f.Close()
		} else if err != nil {
			return nil, err
		}
		return r, nil
	}, d.sink)
	if err != nil {
		n.t.Fatal(err)
	}
	d.player.SetOnline(true)
	return d
}

// schedule draws the commands. At most scaleAtOnce run at once, and a device rests
// for ten minutes after each. Every scaleBurstsEvery minutes a program opens many
// connections. Of the others, two last for 50 minutes.
func (n *scaleNetwork) schedule() {
	r := mrand.New(mrand.NewPCG(3, 4))
	length := n.spec.EndUS - n.spec.StartUS
	total := int(length * scaleCommands / (60 * minute))
	free := make([]int64, len(n.devices))
	var all []scaleCommand
	var owners []int
	for k := range total {
		at := int64(k)*length/int64(total) + r.Int64N(20_000_000)
		long := minute + r.Int64N(5*minute)
		if k == total/3 || k == 2*total/3 {
			long = 50 * minute
		}
		active := 0
		for i := range all {
			if all[i].at <= at && all[i].end > at {
				active++
			}
		}
		owner := r.IntN(len(n.devices))
		for tries := 0; tries < 200 && free[owner] > at; tries++ {
			owner = r.IntN(len(n.devices))
		}
		if active >= scaleAtOnce || free[owner] > at || at+long > length-minute {
			continue
		}
		c := scaleCommand{at: at, end: at + long}
		what := []string{"scale-shift strength=5", "scale-drop", "scale-delay strength=2", "scale-shift strength=-3", "talk", "talk"}[r.IntN(6)]
		if what == "talk" {
			c.program, c.machine = "talk", r.IntN(3) == 0
		}
		if at/(scaleBurstsEvery*minute) != (at-length/int64(total))/(scaleBurstsEvery*minute) {
			what, c.program, c.machine, c.end = "many-connections", "many-connections", r.IntN(2) == 0, at+2*minute
		}
		target := n.devices[owner].spec.Name
		if c.machine {
			target = "guest"
		} else {
			free[owner] = c.end + 10*minute
		}
		c.text = fmt.Sprintf("run %s %s for=%dms", target, what, (c.end-c.at)/1000)
		all, owners = append(all, c), append(owners, owner)
	}
	for i := range all {
		all[i].event = i + 1
		d := n.devices[owners[i]]
		d.commands = append(d.commands, all[i])
		n.commands.e.Encode(map[string]any{
			"at_us": n.spec.StartUS + all[i].at + 400, "event": i + 1, "device": strings.Fields(all[i].text)[1], "text": all[i].text, "as": "attack", "from": "scenario",
		})
	}
	n.t.Logf("%d commands", len(all))
}

// advance simulates the network until the given time after the start of the run.
func (n *scaleNetwork) advance(until int64) {
	captures, guest := make([]*capture, len(n.devices)), make([][]agent.Line, len(n.devices))
	limit := n.spec.StartUS + until
	var wait sync.WaitGroup
	for i, d := range n.devices {
		wait.Add(1)
		go func() {
			defer wait.Done()
			captures[i] = &capture{}
			guest[i] = n.play(d, captures[i], until)
		}()
	}
	wait.Wait()

	frames, forwarded := n.rest, []forward{}
	for i, d := range n.devices {
		frames = append(frames, captures[i].frames...)
		forwarded = append(forwarded, d.sink.forwarded...)
		d.sink.forwarded = d.sink.forwarded[:0]
	}
	slices.SortStableFunc(forwarded, func(a, b forward) int { return cmp.Compare(a.at, b.at) })
	copies := &capture{}
	for _, f := range forwarded {
		n.last = max(n.last+30, f.at)
		for i, k := range n.listeners {
			k.c = copies
			at := n.last + 120 + int64(i)*10
			k.send(at, false, publishPacket(0x30, 0, f.topic, f.payload))
			n.received[i].e.Encode(agent.Received{Type: "received", AtUS: at + 90, Topic: f.topic, Payload: f.payload})
		}
	}
	n.programs = append(n.programs, slices.Concat(guest...)...)
	slices.SortStableFunc(n.programs, func(a, b agent.Line) int { return cmp.Compare(a.AtUS, b.AtUS) })
	for len(n.programs) > 0 && n.programs[0].AtUS < limit {
		n.guest.e.Encode(n.programs[0])
		n.programs = n.programs[1:]
	}
	n.rest = nil
	n.write(append(frames, copies.frames...), limit)
}

// write adds the frames before the given time to the capture, in order, and keeps
// the others.
func (n *scaleNetwork) write(frames []capturedFrame, before int64) {
	slices.SortStableFunc(frames, func(a, b capturedFrame) int { return cmp.Compare(a.at, b.at) })
	for i, f := range frames {
		if f.at >= before {
			n.rest = append(n.rest, frames[i:]...)
			return
		}
		var head [16]byte
		binary.LittleEndian.PutUint32(head[0:], uint32(f.at/1e6))
		binary.LittleEndian.PutUint32(head[4:], uint32(f.at%1e6))
		binary.LittleEndian.PutUint32(head[8:], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(head[12:], uint32(len(f.data)))
		n.pcap.Write(head[:])
		n.pcap.Write(f.data)
	}
}

func (n *scaleNetwork) close() {
	n.write(slices.Clone(n.rest), 1<<62)
	errs := []error{n.pcap.Flush(), n.pcapFile.Close(), n.keys.Close(), n.commands.close(), n.guest.close()}
	for _, d := range n.devices {
		errs = append(errs, d.sink.log.close())
	}
	for _, f := range n.received {
		errs = append(errs, f.close())
	}
	if err := errors.Join(errs...); err != nil {
		n.t.Fatal(err)
	}
}

// play runs the player of a device, and the programs on it, until the given time. It
// returns the log lines of the external machine for the programs that run there.
func (n *scaleNetwork) play(d *scaleDevice, c *capture, until int64) (guest []agent.Line) {
	d.conn.c, d.sink.conn = c, d.conn
	for {
		next := min(d.player.Next(), until)
		if len(d.commands) > 0 && d.commands[0].at < min(next+1, until) {
			x := d.commands[0]
			d.commands = d.commands[1:]
			d.sink.now = n.spec.StartUS + x.at
			if x.program == "" {
				_, cmd, err := parse(x.text)
				if err != nil {
					n.t.Error(err)
					return nil
				}
				cmd.Event = x.event
				if err := d.player.Do(cmd, x.at); err != nil {
					n.t.Error(err)
				}
				continue
			}
			begin := agent.Line{Type: "command", AtUS: d.sink.now + 300, Event: x.event, Text: x.text, As: "attack", Kind: "program"}
			end := begin
			end.Type, end.AtUS = "command-end", n.spec.StartUS+x.end+300
			if x.machine {
				guest = append(guest, begin, end)
			} else {
				d.sink.lines = append(d.sink.lines, end)
				d.sink.write(begin)
			}
			n.program(d, x)
			continue
		}
		if next >= until {
			if until == n.spec.EndUS-n.spec.StartUS {
				d.sink.now = n.spec.EndUS
				d.player.End()
			}
			d.sink.catchUp(n.spec.StartUS + until)
			return guest
		}
		d.sink.now = n.spec.StartUS + next
		if err := d.player.Step(); err != nil {
			n.t.Error(err)
			return nil
		}
	}
}

// program simulates the traffic of a program: either one connection with a message
// per second, or many short ones.
func (n *scaleNetwork) program(d *scaleDevice, x scaleCommand) {
	ip, mac := d.spec.IP, d.spec.MAC
	if x.machine {
		ip, mac = n.spec.Machines[0].IP, n.spec.Machines[0].MAC
	}
	start := n.spec.StartUS + x.at + 20_000
	port := func() int {
		d.port++
		if x.machine {
			return 10000 + d.index*600 + d.port%600
		}
		return d.port
	}
	// The frames of a program can lie minutes ahead; write keeps them until then.
	if x.program == "talk" {
		k := n.open(d.conn.c, start, ip, mac, port())
		k.connect(start+5_000, "talk", 60, 0)
		for at := start + 1_000_000; at < n.spec.StartUS+x.end-1_000_000; at += 1_000_000 {
			payload := fmt.Sprintf(`{"n":%d}`, (at-start)/1_000_000)
			k.send(at, true, publishPacket(0x30, 0, "scale/talk", payload))
			d.sink.later = append(d.sink.later, forward{at, "scale/talk", payload})
		}
		k.disconnect(n.spec.StartUS + x.end - 500_000)
		return
	}
	step := (x.end - x.at - 2_000_000) / scaleConnections
	for i := range int64(scaleConnections) {
		at := start + i*step
		k := n.open(d.conn.c, at, ip, mac, port())
		k.connect(at+5_000, fmt.Sprintf("try-%d", i), 30, 5) // refused: not authorised
		k.disconnect(at + 9_000)
	}
}

type forward struct {
	at             int64
	topic, payload string
}

// scaleSink writes the log of a device and sends its messages.
type scaleSink struct {
	now, last        int64
	log              *scaleFile
	conn             *scaleConn
	lines            []agent.Line // of the future: the ends of programs
	forwarded, later []forward    // messages that the broker passes on
	pubacks          []puback     // not sent yet
	id               uint16
}

type puback struct {
	at int64
	id uint16
}

func (s *scaleSink) time() int64 {
	s.last = max(s.last+20, s.now+200)
	return s.last
}

// catchUp handles what programs have left for later, up to the given time.
func (s *scaleSink) catchUp(until int64) {
	s.lines = slices.DeleteFunc(s.lines, func(l agent.Line) bool {
		if l.AtUS >= until {
			return false
		}
		s.log.e.Encode(l)
		return true
	})
	s.later = slices.DeleteFunc(s.later, func(f forward) bool {
		if f.at >= until {
			return false
		}
		s.forwarded = append(s.forwarded, f)
		return true
	})
	s.acknowledge(until)
}

// acknowledge sends the acknowledgements that are due before the given time. The
// frames of a connection have to be made in order, because of their numbers.
func (s *scaleSink) acknowledge(until int64) {
	for len(s.pubacks) > 0 && s.pubacks[0].at < until {
		a := s.pubacks[0]
		s.pubacks = s.pubacks[1:]
		s.conn.send(a.at, false, []byte{0x40, 2, byte(a.id >> 8), byte(a.id)})
	}
}

func (s *scaleSink) write(l agent.Line) {
	s.catchUp(l.AtUS)
	s.log.e.Encode(l)
}

func (s *scaleSink) Log(l agent.Line) {
	l.AtUS = s.time()
	s.write(l)
}

func (s *scaleSink) Send(o agent.Outgoing) {
	o.Line.AtUS, o.Line.Conn = s.time(), 1
	s.write(*o.Line)
	at, first := o.Line.AtUS+40, byte(0x30)
	if o.QoS > 0 {
		s.id = s.id%60000 + 1
		first |= 2
	}
	s.acknowledge(at)
	s.conn.send(at, true, publishPacket(first, s.id, o.Topic, o.Payload))
	if o.QoS > 0 {
		s.pubacks = append(s.pubacks, puback{at + 60, s.id})
	}
	s.forwarded = append(s.forwarded, forward{at, o.Topic, o.Payload})
}

func publishPacket(first byte, id uint16, topic, payload string) []byte {
	body := append(binary.BigEndian.AppendUint16(nil, uint16(len(topic))), topic...)
	if first&6 != 0 {
		body = binary.BigEndian.AppendUint16(body, id)
	}
	return mqttPacket(first, append(body, payload...))
}

// scaleConn is a TCP connection to the broker with TLS.
type scaleConn struct {
	*tcpConn
	client, server *tls.Conn
	pipe           *recordedPipe
}

// recordedPipe connects the two ends of a TLS handshake. After it, data is only
// recorded, because encryption does not depend on what the other side has read.
type recordedPipe struct {
	mu      sync.Mutex
	ready   *sync.Cond
	unread  [2][]byte // by the client, by the server
	written []recorded
	done    bool
}

type recorded struct {
	up   bool
	data []byte
}

type pipeEnd struct {
	net.Conn
	p  *recordedPipe
	up bool // the end of the client
}

func (e pipeEnd) Write(b []byte) (int, error) {
	e.p.mu.Lock()
	defer e.p.mu.Unlock()
	e.p.written = append(e.p.written, recorded{e.up, bytes.Clone(b)})
	if !e.p.done {
		side := 0
		if e.up {
			side = 1
		}
		e.p.unread[side] = append(e.p.unread[side], b...)
		e.p.ready.Broadcast()
	}
	return len(b), nil
}

func (e pipeEnd) Read(b []byte) (int, error) {
	e.p.mu.Lock()
	defer e.p.mu.Unlock()
	side := 1
	if e.up {
		side = 0
	}
	for len(e.p.unread[side]) == 0 {
		e.p.ready.Wait()
	}
	k := copy(b, e.p.unread[side])
	e.p.unread[side] = e.p.unread[side][k:]
	return k, nil
}

func (pipeEnd) SetDeadline(time.Time) error      { return nil }
func (pipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (pipeEnd) SetWriteDeadline(time.Time) error { return nil }

// open adds the TCP and TLS handshakes of a new connection.
func (n *scaleNetwork) open(c *capture, at int64, ip, mac string, port int) *scaleConn {
	hardware := func(s string) []byte { m, _ := net.ParseMAC(s); return m }
	address := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	number := func(p int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(p)) }
	b := n.spec.Broker
	k := &scaleConn{tcpConn: &tcpConn{
		c: c,
		ether: [2][]byte{
			slices.Concat(hardware(b.MAC), hardware(mac), []byte{8, 0}), slices.Concat(hardware(mac), hardware(b.MAC), []byte{8, 0}),
		},
		ips:   [2][]byte{slices.Concat(address(ip), address(b.IP)), slices.Concat(address(b.IP), address(ip))},
		ports: [2][]byte{slices.Concat(number(port), number(b.Port)), slices.Concat(number(b.Port), number(port))},
		seq:   [2]uint32{mrand.Uint32(), mrand.Uint32()},
	}}
	const syn, ack = 2, 16
	k.segment(at, true, syn, nil)
	k.segment(at+20, false, syn|ack, nil)
	k.segment(at+40, true, ack, nil)

	k.pipe = &recordedPipe{}
	k.pipe.ready = sync.NewCond(&k.pipe.mu)
	k.client = tls.Client(pipeEnd{p: k.pipe, up: true}, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, KeyLogWriter: n.keys})
	k.server = tls.Server(pipeEnd{p: k.pipe}, &tls.Config{Certificates: []tls.Certificate{n.cert}, MinVersion: tls.VersionTLS13})
	failed := make(chan error, 1)
	go func() { failed <- k.server.Handshake() }()
	if err := errors.Join(k.client.Handshake(), <-failed); err != nil {
		n.t.Error(err)
	}
	k.pipe.done = true
	k.flush(at + 300)
	return k
}

// flush sends what TLS has written, in segments that are acknowledged.
func (k *scaleConn) flush(at int64) {
	const push, ack = 8, 16
	for _, w := range k.pipe.written {
		for data := w.data; len(data) > 0; at += 5 {
			size := min(1448, len(data))
			k.segment(at, w.up, push|ack, data[:size])
			k.segment(at+2, !w.up, ack, nil)
			data = data[size:]
		}
	}
	k.pipe.written = k.pipe.written[:0]
}

func (k *scaleConn) send(at int64, up bool, data []byte) {
	side := k.server
	if up {
		side = k.client
	}
	side.Write(data)
	k.flush(at)
}

// connect adds CONNECT and CONNACK with the given return code.
func (k *scaleConn) connect(at int64, client string, keepalive int, code byte) {
	body := slices.Concat([]byte("\x00\x04MQTT\x04\x02"), binary.BigEndian.AppendUint16(nil, uint16(keepalive)),
		binary.BigEndian.AppendUint16(nil, uint16(len(client))), []byte(client))
	k.send(at, true, mqttPacket(0x10, body))
	k.send(at+100, false, []byte{0x20, 2, 0, code})
}

// disconnect adds DISCONNECT and closes the TCP connection.
func (k *scaleConn) disconnect(at int64) {
	const fin, ack = 1, 16
	k.send(at, true, []byte{0xe0, 0})
	k.segment(at+50, true, fin|ack, nil)
	k.seq[0]++
	k.segment(at+80, false, fin|ack, nil)
	k.seq[1]++
	k.segment(at+100, true, ack, nil)
}
