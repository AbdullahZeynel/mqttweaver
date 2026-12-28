// SPDX-License-Identifier: AGPL-3.0-or-later

package export

// The tests write small run folders, a capture with the logs that belong to it,
// and check the labels of docs/formats.md §7.

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

const (
	runStart = int64(1_700_000_000_000_000)
	second   = int64(1_000_000)
	brokerIP = "10.0.0.2"
)

type testRun struct {
	t        *testing.T
	dir      string
	spec     config.Spec
	pcap     bytes.Buffer
	logs     map[string][]agent.Line
	commands []map[string]any
	seq      map[string]*[2]uint32
}

func newRun(t *testing.T) *testRun {
	r := &testRun{t: t, dir: t.TempDir(), logs: map[string][]agent.Line{}, seq: map[string]*[2]uint32{}}
	r.spec = config.Spec{
		StartUS:   runStart,
		EndUS:     runStart + 36000*second,
		Broker:    config.BrokerSpec{IP: brokerIP, Port: 1883},
		Devices:   []config.DeviceSpec{{Name: "d1", IP: "10.0.0.11"}, {Name: "d2", IP: "10.0.0.12"}},
		Listeners: []config.ListenerSpec{{Name: "panel", IP: "10.0.0.3"}},
		Machines:  []config.MachineSpec{{Name: "guest", IP: "10.0.0.200"}},
	}
	head := make([]byte, 24)
	binary.LittleEndian.PutUint32(head, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(head[20:], 1)
	r.pcap.Write(head)
	return r
}

func ip4(s string) []byte {
	var b [4]int
	fmt.Sscanf(s, "%d.%d.%d.%d", &b[0], &b[1], &b[2], &b[3])
	return []byte{byte(b[0]), byte(b[1]), byte(b[2]), byte(b[3])}
}

// frame adds a TCP segment to the capture. The flags are FIN 1, SYN 2, PSH 8 and
// ACK 16.
func (r *testRun) frame(at int64, client string, port int, up bool, flags byte, data []byte) {
	k := fmt.Sprintf("%s:%d", client, port)
	if flags&2 != 0 && up { // new connection: set the initial sequence numbers
		r.seq[k] = &[2]uint32{uint32(at), uint32(at) + 77}
	}
	s := r.seq[k]
	f := make([]byte, 54, 54+len(data))
	f[12], f[14], f[23] = 8, 0x45, 6
	src, dst, sp, dp, me := ip4(client), ip4(brokerIP), port, 1883, 0
	if !up {
		src, dst, sp, dp, me = dst, src, dp, sp, 1
	}
	copy(f[26:], src)
	copy(f[30:], dst)
	binary.BigEndian.PutUint16(f[16:], uint16(40+len(data)))
	binary.BigEndian.PutUint16(f[34:], uint16(sp))
	binary.BigEndian.PutUint16(f[36:], uint16(dp))
	binary.BigEndian.PutUint32(f[38:], s[me])
	binary.BigEndian.PutUint32(f[42:], s[1-me])
	f[46], f[47] = 0x50, flags
	s[me] += uint32(len(data))
	if flags&3 != 0 {
		s[me]++
	}
	f = append(f, data...)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec, uint32(at/second))
	binary.LittleEndian.PutUint32(rec[4:], uint32(at%second))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(f)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(f)))
	r.pcap.Write(rec)
	r.pcap.Write(f)
}

func mqttPacket(kind byte, body []byte) []byte { return append([]byte{kind, byte(len(body))}, body...) }

func mqttString(s string) []byte { return append([]byte{0, byte(len(s))}, s...) }

func publishPacket(topic, payload string, id byte) []byte {
	return mqttPacket(0x32, append(append(mqttString(topic), 0, id), payload...))
}

// sendConnect opens a TCP connection and adds CONNECT and CONNACK.
func (r *testRun) sendConnect(at int64, client string, port int) {
	r.frame(at, client, port, true, 2, nil)
	r.frame(at+100, client, port, false, 18, nil)
	r.frame(at+200, client, port, true, 16, nil)
	r.frame(at+300, client, port, true, 24, mqttPacket(0x10, append(append(mqttString("MQTT"), 4, 2, 0, 60), mqttString("x")...)))
	r.frame(at+400, client, port, false, 24, []byte{0x20, 2, 0, 0})
}

// sendPublish adds a PUBLISH with QoS 1 and its PUBACK.
func (r *testRun) sendPublish(at int64, client string, port int, topic, payload string) {
	r.frame(at, client, port, true, 24, publishPacket(topic, payload, 1))
	r.frame(at+500, client, port, false, 24, []byte{0x40, 2, 0, 1})
}

// sendCopy is sendPublish in the direction of the client.
func (r *testRun) sendCopy(at int64, client string, port int, topic, payload string) {
	r.frame(at, client, port, false, 24, publishPacket(topic, payload, 1))
	r.frame(at+500, client, port, true, 24, []byte{0x40, 2, 0, 1})
}

func (r *testRun) addLine(who string, l agent.Line) { r.logs[who] = append(r.logs[who], l) }

func (r *testRun) addMessage(who string, conn int, at int64, topic, payload string, event int, effect string) {
	r.addLine(who, agent.Line{Type: "message", AtUS: at - 50, DueUS: at - 60, Conn: conn, Topic: topic, Payload: &payload,
		Event: event, Effect: effect, Cause: "reading"})
}

func (r *testRun) addCommand(at, end int64, event int, device, text, as string) {
	r.commands = append(r.commands, map[string]any{"at_us": at, "event": event, "device": device, "text": text, "as": as})
	place := "devices/"
	if device == "guest" {
		place = "machines/"
	}
	r.addLine(place+device, agent.Line{Type: "command", AtUS: at, Event: event, Text: text, As: as})
	if end > 0 {
		r.addLine(place+device, agent.Line{Type: "command-end", AtUS: end, Event: event, Text: text, As: as})
	}
}

// table writes the folder, runs the exporter and returns the rows by column name.
func (r *testRun) table() (out []map[string]string) {
	r.t.Helper()
	put := func(name string, b []byte) {
		path := filepath.Join(r.dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, b, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	b, _ := json.Marshal(r.spec)
	put("run.json", b)
	put("capture.pcap", r.pcap.Bytes())
	for _, who := range []string{"devices/d1", "devices/d2", "machines/guest"} {
		var x bytes.Buffer
		for _, l := range r.logs[who] {
			json.NewEncoder(&x).Encode(l)
		}
		put(who+"/log.jsonl", x.Bytes())
	}
	var x bytes.Buffer
	for _, c := range r.commands {
		json.NewEncoder(&x).Encode(c)
	}
	put("commands.jsonl", x.Bytes())
	if _, err := Run(r.dir); err != nil {
		r.t.Fatal(err)
	}
	f, _ := os.Open(filepath.Join(r.dir, "messages.csv"))
	defer f.Close()
	all, err := csv.NewReader(f).ReadAll()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, row := range all[1:] {
		m := map[string]string{}
		for i, h := range all[0] {
			m[h] = row[i]
		}
		out = append(out, m)
	}
	return out
}

func labels(m map[string]string) string {
	return "attack=" + m["attack"] + " affected=" + m["affected"] + " fault=" + m["fault"]
}

const none = "attack=0 affected=0 fault=0"

// A gateway that connects for every message uses the same port again after a
// while. The messages must still be matched with the right connection.
func TestReusedPort(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+5*second, runStart+20*second, 1, "d1", "run d1 m", "attack")
	for i, at := range []int64{10, 4000} { // same port, an hour apart
		a := runStart + at*second
		payload, event, effect := `{"temp":1}`, 1, "changed"
		if i == 1 {
			payload, event, effect = `{"temp":20}`, 0, ""
		}
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: a, Conn: i + 1, Local: "10.0.0.11:40000"})
		r.sendConnect(a, "10.0.0.11", 40000)
		r.addMessage("devices/d1", i+1, a+1000, "d/1", payload, event, effect)
		r.sendPublish(a+1000, "10.0.0.11", 40000, "d/1", payload)
	}
	for _, m := range r.table() {
		if m["type"] == "PUBLISH" && m["payload"] == `{"temp":1}` && m["attack"] != "1" {
			t.Errorf("the changed message of connection 1 has %s and event %q", labels(m), m["event"])
		}
	}
}

// A gateway that connects for every message goes on doing so after a cut. If the
// messages are on time, their connections have no label.
func TestPerMessageConnectionsAfterCut(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+10*second, runStart+20*second, 1, "d1", "cut d1 for=10s", "fault")
	for i := range 80 {
		a := runStart + int64(30+i)*second // from ten seconds after the cut
		p := fmt.Sprintf(`{"temp":%d}`, i)
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: a, Conn: i + 2, Local: fmt.Sprintf("10.0.0.11:%d", 40000+i)})
		r.sendConnect(a, "10.0.0.11", 40000+i)
		r.addMessage("devices/d1", i+2, a+1000, "d/1", p, 0, "")
		r.sendPublish(a+1000, "10.0.0.11", 40000+i, "d/1", p)
	}
	n, all := 0, 0
	for _, m := range r.table() {
		all++
		if labels(m) != none {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d of %d packets have a label, want none", n, all)
	}
}

// Only the handshake after a cut is labelled, not what follows on the same
// connection.
func TestNoLabelsLongAfterReconnect(t *testing.T) {
	for _, as := range []string{"fault", "attack"} {
		r := newRun(t)
		r.addCommand(runStart+10*second, runStart+100*second, 1, "d1", "cut d1 for=90s", as)
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - 5*second, Conn: 1, Local: "10.0.0.11:40000"})
		r.sendConnect(runStart-5*second, "10.0.0.11", 40000)
		a := runStart + 105*second
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: a, Conn: 2, Local: "10.0.0.11:40001"})
		r.sendConnect(a, "10.0.0.11", 40001)
		for i := range 5 {
			at := runStart + int64(3600+600*i)*second
			p := fmt.Sprintf(`{"temp":%d}`, i)
			r.addMessage("devices/d1", 2, at, "d/1", p, 0, "")
			r.sendPublish(at, "10.0.0.11", 40001, "d/1", p)
			r.frame(at+300*second, "10.0.0.11", 40001, true, 24, []byte{0xc0, 0})
			r.frame(at+300*second+500, "10.0.0.11", 40001, false, 24, []byte{0xd0, 0})
		}
		count := map[string]int{}
		for _, m := range r.table() {
			var s float64
			fmt.Sscan(m["time"], &s)
			if s > 3000 && labels(m) != none {
				count[m["type"]+" "+labels(m)]++
			}
		}
		if len(count) > 0 {
			t.Errorf("cut as=%s: labels an hour and more later: %v", as, count)
		}
	}
}

// Rule 1 covers the copies an external machine or a program receives, not only
// what it sends.
func TestCopiesForProgramAndMachine(t *testing.T) {
	for _, who := range []struct{ name, ip string }{{"guest", "10.0.0.200"}, {"d2", "10.0.0.12"}} {
		r := newRun(t)
		r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
		r.sendConnect(runStart-second, "10.0.0.11", 40000)
		r.addCommand(runStart+5*second, runStart+100*second, 1, who.name, "run "+who.name+" listen-in", "attack")
		r.sendConnect(runStart+6*second, who.ip, 50000)
		for i := range 10 {
			at := runStart + int64(10+i)*second
			p := fmt.Sprintf(`{"temp":%d}`, i)
			r.addMessage("devices/d1", 1, at, "d/1", p, 0, "")
			r.sendPublish(at, "10.0.0.11", 40000, "d/1", p)
			r.sendCopy(at+600, who.ip, 50000, "d/1", p)
		}
		count := map[string]int{}
		for _, m := range r.table() {
			if (m["src"] == who.ip || m["dst"] == who.ip) && m["attack"] == "0" {
				count[m["dir"]+" "+m["type"]+" role="+m["role"]]++
			}
		}
		if len(count) > 0 {
			t.Errorf("%s: packets with attack=0: %v", who.name, count)
		}
	}
}

// The packets of a program keep the class of its command when a module of
// another class starts on the same device.
func TestProgramAndModuleOnOneDevice(t *testing.T) {
	for _, c := range []struct{ program, module, want string }{{"attack", "normal", "1"}, {"normal", "attack", "0"}} {
		r := newRun(t)
		r.addCommand(runStart+5*second, runStart+100*second, 1, "d1", "run d1 program", c.program)
		r.addCommand(runStart+10*second, runStart+100*second, 2, "d1", "run d1 module", c.module)
		r.sendConnect(runStart+6*second, "10.0.0.11", 50000)
		for i := range 5 {
			r.sendPublish(runStart+int64(20+i)*second, "10.0.0.11", 50000, "x/y", fmt.Sprint(i))
		}
		bad := 0
		for _, m := range r.table() {
			var s float64
			fmt.Sscan(m["time"], &s)
			if s > 15 && m["attack"] != c.want {
				bad++
			}
		}
		if bad > 0 {
			t.Errorf("program=%s, module=%s: %d packets of the program do not have attack=%s", c.program, c.module, bad, c.want)
		}
	}
}

// A failed attempt of the device itself is not the connection of a program.
func TestFailedConnect(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+5*second, 0, 1, "d1", "run d1 shift", "attack") // a module
	r.addCommand(runStart+10*second, runStart+20*second, 2, "d1", "cut d1 for=10s", "fault")
	a := runStart + 19*second
	r.addLine("devices/d1", agent.Line{Type: "connect-failed", AtUS: a, Local: "10.0.0.11:40001", Reason: "i/o timeout"})
	r.sendConnect(a, "10.0.0.11", 40001)
	for _, m := range r.table() {
		if m["attack"] == "1" {
			t.Errorf("%s of the device: role=%s, %s; want fault=1", m["type"], m["role"], labels(m))
		}
	}
}

// The broker does not forward every message, for example if its queue is full.
// Later copies with the same payload must not get the label of an older message.
func TestMissingCopies(t *testing.T) {
	r := newRun(t)
	r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
	r.sendConnect(runStart-second, "10.0.0.11", 40000)
	r.sendConnect(runStart-second+1000, "10.0.0.3", 45000)
	r.addCommand(runStart+10*second, runStart+11*second, 1, "d1", "set d1 every=10ms for=1s as=attack", "attack")
	const same = `{"temp":26.3}`
	for i := range 100 {
		at := runStart + 10*second + int64(i)*10_000
		r.addMessage("devices/d1", 1, at, "d/1", same, 1, "repeated")
		r.sendPublish(at, "10.0.0.11", 40000, "d/1", same)
		if i < 50 { // the broker drops the other half
			r.sendCopy(at+600, "10.0.0.3", 45000, "d/1", same)
		}
	}
	for i := range 60 { // long after the attack
		at := runStart + int64(600+60*i)*second
		r.addMessage("devices/d1", 1, at, "d/1", same, 0, "")
		r.sendPublish(at, "10.0.0.11", 40000, "d/1", same)
		r.sendCopy(at+600, "10.0.0.3", 45000, "d/1", same)
	}
	bad := 0
	for _, m := range r.table() {
		var s float64
		fmt.Sscan(m["time"], &s)
		if s > 500 && m["role"] == "listener" && m["type"] == "PUBLISH" && m["attack"] == "1" {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d of 60 copies of normal messages, ten minutes and more after the attack, have attack=1", bad)
	}
}

// If two filters of a listener overlap, the broker forwards every message twice.
// Both copies have the label of the message.
func TestOverlappingFilters(t *testing.T) {
	r := newRun(t)
	r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
	r.sendConnect(runStart-second, "10.0.0.11", 40000)
	r.sendConnect(runStart-second+1000, "10.0.0.3", 45000)
	r.addCommand(runStart+5*second, runStart+300*second, 1, "d1", "run d1 m", "attack")
	for i := range 5 {
		at := runStart + int64(11+i)*second
		p := fmt.Sprintf(`{"temp":%d}`, i)
		r.addMessage("devices/d1", 1, at, "d/1", p, 1, "changed")
		r.sendPublish(at, "10.0.0.11", 40000, "d/1", p)
		r.sendCopy(at+600, "10.0.0.3", 45000, "d/1", p)
		r.sendCopy(at+900, "10.0.0.3", 45000, "d/1", p)
	}
	bad := 0
	for _, m := range r.table() {
		if m["role"] == "listener" && m["type"] == "PUBLISH" && m["attack"] != "1" {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d of 10 copies of attacked messages have attack=0", bad)
	}
}

// During a cut the broker closes the connection. A message sent on it afterwards
// is never read, so the next copy belongs to the message the device sends after
// it has connected again.
func TestMessageOnClosedConnection(t *testing.T) {
	r := newRun(t)
	r.addCommand(runStart+10*second, runStart+70*second, 1, "d1", "cut d1 for=60s", "fault")
	r.sendConnect(runStart-second+1000, "10.0.0.3", 45000)
	same := `{"temp":20}`
	publish := func(conn, port int, due, at int64) {
		r.addLine("devices/d1", agent.Line{Type: "message", AtUS: due, DueUS: due, Conn: conn, Topic: "d/1", Payload: &same,
			Cause: "reading"})
		r.sendPublish(at, "10.0.0.11", port, "d/1", same)
	}
	r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
	r.sendConnect(runStart-second, "10.0.0.11", 40000)
	r.frame(runStart+40*second, "10.0.0.11", 40000, false, 1|16, nil) // FIN from the broker
	publish(1, 40000, runStart+11*second, runStart+70*second+100_000)
	r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart + 71*second, Conn: 2, Local: "10.0.0.11:40001"})
	r.sendConnect(runStart+71*second, "10.0.0.11", 40001)
	publish(2, 40001, runStart+72*second, runStart+72*second)
	r.sendCopy(runStart+72*second+500, "10.0.0.3", 45000, "d/1", same)
	up, down := []string{}, []string{}
	for _, m := range r.table() {
		if m["type"] == "PUBLISH" && m["dir"] == "up" {
			up = append(up, labels(m))
		} else if m["type"] == "PUBLISH" {
			down = append(down, labels(m))
		}
	}
	if fmt.Sprint(up) != "[attack=0 affected=0 fault=1 attack=0 affected=0 fault=0]" || fmt.Sprint(down) != "[attack=0 affected=0 fault=0]" {
		t.Errorf("messages %v, copy %v", up, down)
	}
}

// The broker can forward a message long after it was sent, for example a retained one.
// The first late copy for a receiver belongs to the last message with this content; for
// another one there is no original left.
func TestCopyOfOldMessage(t *testing.T) {
	r := newRun(t)
	r.addLine("devices/d1", agent.Line{Type: "connect", AtUS: runStart - second, Conn: 1, Local: "10.0.0.11:40000"})
	r.sendConnect(runStart-second, "10.0.0.11", 40000)
	r.addCommand(runStart+5*second, runStart+15*second, 1, "d1", "run d1 m", "attack")
	const same = `{"temp":26.3}`
	for i, event := range []int{0, 1} { // the second one is changed by the attack
		at := runStart + int64(3+7*i)*second
		r.addMessage("devices/d1", 1, at, "d/1", same, event, map[int]string{1: "changed"}[event])
		r.sendPublish(at, "10.0.0.11", 40000, "d/1", same)
	}
	for i := range 100 { // other messages in between
		at := runStart + int64(20+i)*second
		r.addMessage("devices/d1", 1, at, "d/1", fmt.Sprint(i), 0, "")
		r.sendPublish(at, "10.0.0.11", 40000, "d/1", fmt.Sprint(i))
	}
	r.sendConnect(runStart+3600*second, "10.0.0.3", 45000)
	r.sendCopy(runStart+3601*second, "10.0.0.3", 45000, "d/1", same)
	r.sendCopy(runStart+3700*second, "10.0.0.3", 45000, "d/1", same)
	var got []string
	for _, m := range r.table() {
		if m["role"] == "listener" && m["type"] == "PUBLISH" {
			got = append(got, m["due"]+" "+labels(m))
		}
	}
	if want := "[9.999940 attack=1 affected=0 fault=0  attack=0 affected=0 fault=0]"; fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
}
