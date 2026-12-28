// SPDX-License-Identifier: AGPL-3.0-or-later

package run

// A random search for correct runs that the audit rejects. The player replays random
// recordings by random send rules while random commands are active. Its messages are
// written to a capture without delay or loss, and export adds the labels.

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/check"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/export"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

type moduleFunc func(m device.Message, strength float64) []device.Message

func (f moduleFunc) Apply(m device.Message, strength float64) []device.Message { return f(m, strength) }

// auditModules are the modules of the random commands. Each exists twice: for all
// groups of a device, and with the suffix -a for group a only.
var auditModules = map[string]moduleFunc{
	"audit-shift": func(m device.Message, strength float64) []device.Message {
		for f := range m.Values {
			m.Values[f] += strength
		}
		return []device.Message{m}
	},
	"audit-shift-one": func(m device.Message, strength float64) []device.Message {
		m.Values[firstField(m)] += strength
		return []device.Message{m}
	},
	"audit-remove-one": func(m device.Message, _ float64) []device.Message {
		if len(m.Values) > 1 {
			delete(m.Values, firstField(m))
		}
		return []device.Message{m}
	},
	"audit-fill": func(m device.Message, strength float64) []device.Message {
		for f := range m.Fields {
			if _, ok := m.Values[f]; !ok {
				m.Values[f] = strength
			}
		}
		return []device.Message{m}
	},
	"audit-add": func(m device.Message, strength float64) []device.Message {
		m.Values["extra"] = strength // unknown to the template
		return []device.Message{m}
	},
	"audit-zero": func(m device.Message, _ float64) []device.Message {
		for f := range m.Values {
			m.Values[f] = 0
		}
		return []device.Message{m}
	},
	"audit-drop":  func(device.Message, float64) []device.Message { return nil },
	"audit-twice": func(m device.Message, _ float64) []device.Message { return []device.Message{m, m.Copy()} },
	"audit-delay": func(m device.Message, strength float64) []device.Message {
		m.Delay = time.Duration(strength * 1.3 * float64(time.Second))
		return []device.Message{m}
	},
}

func firstField(m device.Message) string {
	var names []string
	for f := range m.Values {
		names = append(names, f)
	}
	return slices.Min(names)
}

func init() {
	for name, apply := range auditModules {
		device.RegisterModule(name, func() device.Module { return apply })
		device.RegisterModule(name+"-a", func() device.Module {
			return moduleFunc(func(m device.Message, strength float64) []device.Message {
				if m.Group != "a" {
					return []device.Message{m}
				}
				return apply(m, strength)
			})
		})
	}
}

// randomDevice is one case of the search: a device with its recording, its send
// rule and its commands.
type randomDevice struct {
	entry    string              // in project.yaml
	columns  map[string][]string // of the recording, by row
	commands []timedCommand
	log      []agent.Line
}

type timedCommand struct {
	at   int64 // µs since the start of the run
	text string
}

const (
	recordingRows = 48
	firstRows     = 16 // are 250 ms apart
	devicesPerRun = 100
)

// auditRuns are the kinds of runs, by seed. The long ones go on for more than a
// minute after the commands, so that the twins rejoin.
var auditRuns = []struct {
	speed float64
	later int64 // real time between two rows after the first ones, in µs
}{{1, 250_000}, {1, 3_000_000}, {7, 250_000}, {0.7, 3_000_000}}

func newRandomDevice(r *rand.Rand, name string) *randomDevice {
	d := &randomDevice{columns: map[string][]string{}, commands: randomCommands(r, name)}
	send, topicForm, merge := randomRule(r)
	sharedKeys := !merge && r.IntN(2) == 0 // keys must be unique within a message
	groups, fields := 1+r.IntN(3), 1+r.IntN(3)
	var from, names []string
	for _, group := range []string{"a", "b", "c"}[:groups] {
		var columns [][]string
		for _, key := range []string{"rate", "temp", "vol"}[:fields] {
			field, column := group+"_"+key, make([]string, recordingRows)
			columns, d.columns[name+"_"+field] = append(columns, column), column
			from = append(from, fmt.Sprintf("%s: %s_%[1]s", field, name))
			if sharedKeys {
				names = append(names, field+": "+key)
			}
		}
		period, rows := []int{2, 4, 4, 12}[r.IntN(4)], recordingRows
		if r.IntN(2) == 0 {
			// The group stops while the commands are active. Merged messages and
			// repeats go on sending its last reading.
			rows = 1 + r.IntN(firstRows)
		}
		for row := r.IntN(2 * period); row < rows; row += period {
			for _, column := range columns {
				if r.IntN(6) > 0 {
					column[row] = fmt.Sprint(r.IntN(3)) // equal values have to be frequent
				}
			}
		}
	}
	d.columns[name+"_a_rate"][0] = "1" // a device without any reading is refused
	d.entry = fmt.Sprintf(`  - name: %[1]s
    kind: probe
    via: gateway
    topic: t/%[1]s
    from: { %[2]s }
    names: { %[3]s }
    override: { send: { %[4]s }, topic_form: { pattern: "%[5]s" } }
`, name, strings.Join(from, ", "), strings.Join(names, ", "), send, topicForm)
	return d
}

func pick(r *rand.Rand, texts ...string) string { return texts[r.IntN(len(texts))] }

func randomRule(r *rand.Rand) (send, topicForm string, merge bool) {
	send = pick(r, "when: every-reading", "when: on-change", "when: on-change, min_change: 1.5", "every: 2s", "every: 2s")
	topicForm = pick(r, "{topic}", "{topic}/{message}")
	as := []string{"json", "json", "template"}
	if strings.Contains(send, "on-change") {
		as = as[:2] // the audit cannot read the values sent last from a template
	}
	switch k := r.IntN(5); {
	case k == 0:
		send, as = send+", split: field", append(as, "number", "number")
		topicForm = pick(r, "{topic}/{field}", "{topic}/{message}/{field}")
	case k <= 2 && send == "every: 2s":
		send, topicForm, merge = send+", merge: true", "{topic}", true
	}
	send += ", as: " + pick(r, as...) + `, template: "[{items}]", item: "{name}={value}"`
	if r.IntN(4) == 0 {
		send += `, missing: "-1"`
	}
	return send, topicForm, merge
}

func randomCommands(r *rand.Rand, name string) (commands []timedCommand) {
	var modules []string
	for m := range auditModules {
		modules = append(modules, m, m+"-a")
	}
	sort.Strings(modules)
	at := int64(0)
	for range r.IntN(5) {
		at += r.Int64N(2_500_000)
		length := ""
		if r.IntN(4) > 0 {
			length = fmt.Sprintf(" for=%dms", 300+r.IntN(4000))
		}
		var text string
		switch k := r.IntN(12); {
		case k < 7:
			text = fmt.Sprintf("run %s %s strength=%d as=%s", name, pick(r, modules...), 1+r.IntN(2), pick(r, "attack", "attack", "fault", "normal"))
		case k < 10:
			text = fmt.Sprintf("set %s every=%s as=%s", name, pick(r, "300ms", "700ms", "1500ms", "3s"), pick(r, "attack", "normal", "normal"))
			length = pick(r, "", length) // often until the end of the run
		case k < 11:
			text = "pause " + name
		default:
			text, length = pick(r, "resume", "stop")+" "+name, ""
		}
		commands = append(commands, timedCommand{at, text + length})
	}
	return commands
}

// play runs the player on the recording and fills d.log. firstEvent is the number
// of the first command. It returns the lines for commands.jsonl.
func (d *randomDevice) play(
	t *testing.T, spec *config.Spec, dev *config.DeviceSpec, readings []source.Reading, firstEvent int, c *capture,
) (given []map[string]any) {
	p := &playback{
		log:  []agent.Line{{Type: "connect", AtUS: spec.StartUS - 500_000, Conn: 1, Local: dev.IP + ":40001"}},
		conn: c.connect(spec.StartUS-500_300, dev, spec.Broker),
		rand: rand.New(rand.NewPCG(uint64(firstEvent), uint64(len(readings)))),
	}
	player, err := agent.NewPlayer(dev, spec.Speed, spec.StartUS, func() (*source.Reading, error) {
		if len(readings) == 0 {
			return nil, nil
		}
		next := readings[0]
		readings = readings[1:]
		return &next, nil
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	player.SetOnline(true)
	end := spec.EndUS - spec.StartUS
	commands := d.commands
	for {
		next := player.Next()
		if len(commands) > 0 && commands[0].at <= min(next, end) {
			at, text := commands[0].at, commands[0].text
			_, cmd, err := parse(text)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Event = firstEvent + len(d.commands) - len(commands)
			commands = commands[1:]
			p.now = spec.StartUS + at
			if player.Do(cmd, at) == nil { // refused, for example, if there is nothing to stop
				given = append(given, map[string]any{
					"at_us": p.time() + 100, "event": cmd.Event, "device": dev.Name, "text": cmd.Text, "as": cmd.As, "from": "cli",
				})
			}
			continue
		}
		if next >= end {
			p.now = spec.EndUS
			player.End()
			d.log = p.log
			return given
		}
		p.now = spec.StartUS + next
		if err := player.Step(); err != nil {
			t.Fatal(err)
		}
	}
}

// playback is the sink of a player. It gives log lines and packets the time at
// which a device without any delay would write them.
type playback struct {
	now, last int64
	log       []agent.Line
	conn      *tcpConn
	rand      *rand.Rand
}

func (p *playback) time() int64 {
	p.last = max(p.last+20, p.now+200)
	return p.last
}

func (p *playback) Send(o agent.Outgoing) {
	o.Line.AtUS, o.Line.Conn = p.time(), 1
	p.log = append(p.log, *o.Line)
	body := append(binary.BigEndian.AppendUint16(nil, uint16(len(o.Topic))), o.Topic+o.Payload...)
	p.conn.send(o.Line.AtUS+10, true, mqttPacket(0x30, body)) // QoS 0
}

// Log sometimes writes a line before the messages of the same moment: a device logs
// messages when they are sent, so other lines, except a rejoin, can overtake them.
func (p *playback) Log(l agent.Line) {
	i := len(p.log)
	if l.AtUS = p.time(); l.Type != "rejoin" && p.rand.IntN(2) == 0 {
		for p.log[i-1].Type == "message" && p.log[i-1].AtUS > p.now {
			i--
			l.AtUS = max(p.log[i-1].AtUS, p.now+100)
		}
	}
	p.log = slices.Insert(p.log, i, l)
}

func mqttPacket(first byte, body []byte) []byte {
	return append(binary.AppendUvarint([]byte{first}, uint64(len(body))), body...)
}

// capture collects Ethernet frames.
type capture struct{ frames []capturedFrame }

type capturedFrame struct {
	at   int64
	data []byte
}

// tcpConn is the connection of a device to the broker.
type tcpConn struct {
	c     *capture
	ether [2][]byte // Ethernet header up, down
	ips   [2][]byte // addresses in the IP header
	ports [2][]byte
	seq   [2]uint32
}

// connect opens a connection and adds CONNECT and CONNACK.
func (c *capture) connect(at int64, d *config.DeviceSpec, b config.BrokerSpec) *tcpConn {
	mac := func(s string) []byte { m, _ := net.ParseMAC(s); return m }
	addr := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	port := func(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
	k := &tcpConn{
		c:     c,
		ether: [2][]byte{slices.Concat(mac(b.MAC), mac(d.MAC), []byte{8, 0}), slices.Concat(mac(d.MAC), mac(b.MAC), []byte{8, 0})},
		ips:   [2][]byte{slices.Concat(addr(d.IP), addr(b.IP)), slices.Concat(addr(b.IP), addr(d.IP))},
		ports: [2][]byte{slices.Concat(port(40001), port(b.Port)), slices.Concat(port(b.Port), port(40001))},
	}
	const syn, ack = 2, 16
	k.segment(at, true, syn, nil)
	k.segment(at+20, false, syn|ack, nil)
	k.segment(at+40, true, ack, nil)
	body := slices.Concat([]byte("\x00\x04MQTT\x04\x02"), port(d.MQTT.KeepAliveS), port(len(d.Client)), []byte(d.Client))
	k.send(at+60, true, mqttPacket(0x10, body))
	k.send(at+80, false, []byte{0x20, 2, 0, 0})
	return k
}

func (k *tcpConn) send(at int64, up bool, data []byte) { k.segment(at, up, 24, data) } // PSH and ACK

func (k *tcpConn) segment(at int64, up bool, flags byte, data []byte) {
	side := 1
	if up {
		side = 0
	}
	head := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0}
	binary.BigEndian.PutUint16(head[2:], uint16(40+len(data)))
	tcp := binary.BigEndian.AppendUint32(slices.Clone(k.ports[side]), k.seq[side])
	tcp = binary.BigEndian.AppendUint32(tcp, k.seq[1-side])
	tcp = append(tcp, 5<<4, flags, 0xfa, 0xf0, 0, 0, 0, 0)
	k.c.frames = append(k.c.frames, capturedFrame{at, slices.Concat(k.ether[side], head, k.ips[side], tcp, data)})
	k.seq[side] += uint32(len(data)) + uint32(flags>>1&1) // SYN counts as one byte
}

// pcap returns the capture as a file, in order of time.
func (c *capture) pcap() string {
	slices.SortStableFunc(c.frames, func(a, b capturedFrame) int { return cmp.Compare(a.at, b.at) })
	le := binary.LittleEndian
	out := append(le.AppendUint32(nil, 0xa1b2c3d4), 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0)
	for _, f := range c.frames {
		out = le.AppendUint32(le.AppendUint32(out, uint32(f.at/1e6)), uint32(f.at%1e6))
		out = le.AppendUint32(le.AppendUint32(out, uint32(len(f.data))), uint32(len(f.data)))
		out = append(out, f.data...)
	}
	return string(out)
}

const auditProject = `name: random
seed: %d
speed: %g
data: { file: d.csv, time: { column: t, unit: us } }
network: { subnet: 10.77.0.0/22 }
devices:
%s`

var auditLibrary = map[string]string{
	"library/devices/probe.yaml": `messages:
  a: { fields: { a_rate: { decimals: 0 }, a_temp: { decimals: 0 }, a_vol: { decimals: 0 } } }
  b: { fields: { b_rate: { decimals: 0 }, b_temp: { decimals: 0 }, b_vol: { decimals: 0 } } }
  c: { fields: { c_rate: { decimals: 0 }, c_temp: { decimals: 0 }, c_vol: { decimals: 0 } } }
`,
	"library/gateways/gateway.yaml": "mqtt: { clean_session: true }\nqos: { value: 0 }\n",
}

// writeRandomRun creates the run folder of a run with random devices. It returns
// the folder and the devices by name.
func writeRandomRun(t *testing.T, seed int) (string, map[string]*randomDevice) {
	devices, columns := map[string]*randomDevice{}, map[string][]string{}
	var names, entries []string
	for i := range devicesPerRun {
		name := fmt.Sprintf("d%d", i)
		d := newRandomDevice(rand.New(rand.NewPCG(uint64(seed), uint64(i))), name)
		devices[name], names, entries = d, append(names, name), append(entries, d.entry)
		maps.Copy(columns, d.columns)
	}
	kind := auditRuns[seed%len(auditRuns)]
	header := slices.Sorted(maps.Keys(columns))
	var table strings.Builder
	fmt.Fprintln(&table, "t,"+strings.Join(header, ","))
	jitter := rand.New(rand.NewPCG(uint64(seed), devicesPerRun))
	for row := range recordingRows {
		at := 250_000*int64(min(row, firstRows)) + kind.later*int64(max(0, row-firstRows)) + jitter.Int64N(100_000)
		fmt.Fprint(&table, int64(kind.speed*float64(at)))
		for _, c := range header {
			fmt.Fprint(&table, ","+columns[c][row])
		}
		fmt.Fprintln(&table)
	}
	project := t.TempDir()
	write := func(path, text string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(project, "d.csv"), table.String())
	write(filepath.Join(project, "project.yaml"), fmt.Sprintf(auditProject, seed, kind.speed, strings.Join(entries, "")))
	for path, text := range auditLibrary {
		write(filepath.Join(project, path), text)
	}

	o := Options{Project: project, Home: project, Out: &bytes.Buffer{}}
	p, spec, streams, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	spec.Run, spec.StartUS = "random", 1_798_340_000_000_000
	spec.EndUS = spec.StartUS + o.length(spec).Microseconds()
	dir, err := writeRunFolder(o, p, spec, streams)
	if err != nil {
		t.Fatal(err)
	}
	packets := &capture{}
	var commands []map[string]any
	for i, name := range names {
		commands = append(commands, devices[name].play(t, spec, &spec.Devices[i], slices.Collect(streams[name].Readings), 10*i+1, packets)...)
		write(filepath.Join(dir, "devices", name, "log.jsonl"), jsonLines(devices[name].log))
	}
	slices.SortFunc(commands, func(a, b map[string]any) int { return cmp.Compare(a["at_us"].(int64), b["at_us"].(int64)) })
	write(filepath.Join(dir, "commands.jsonl"), jsonLines(commands))
	write(filepath.Join(dir, "capture.pcap"), packets.pcap())
	write(filepath.Join(dir, "capture.log"), "0 packets dropped by kernel\n")
	if err := writeJSON(filepath.Join(dir, "run.json"), spec); err != nil {
		t.Fatal(err)
	}
	return dir, devices
}

func jsonLines[T any](lines []T) string {
	var out strings.Builder
	e := json.NewEncoder(&out)
	for _, l := range lines {
		e.Encode(l)
	}
	return out.String()
}

// MQTTWEAVER_SEARCH sets the number of devices.
func TestAuditOfRandomRuns(t *testing.T) {
	n := 400
	if s := os.Getenv("MQTTWEAVER_SEARCH"); s != "" {
		fmt.Sscan(s, &n)
	}
	for seed := range (n + devicesPerRun - 1) / devicesPerRun {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			dir, devices := writeRandomRun(t, seed)
			if _, err := export.Run(dir); err != nil {
				t.Fatal(err)
			}
			report, err := check.Run(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range report.Checks {
				if c.Status == "pass" || c.Name == "delivery" { // there is no listener
					continue
				}
				t.Errorf("%s: %s\n%s", c.Name, c.Summary, strings.Join(c.Examples, "\n"))
				if d := smallest(devices, c.Examples); d != nil {
					t.Logf("%s", d)
				}
			}
		})
	}
}

// smallest returns the device with the shortest log among those in the examples of
// a failed check.
func smallest(devices map[string]*randomDevice, examples []string) (best *randomDevice) {
	for _, example := range examples {
		name, _, _ := strings.Cut(example, " ")
		if d := devices[strings.TrimSuffix(name, ":")]; d != nil && (best == nil || len(d.log) < len(best.log)) {
			best = d
		}
	}
	return best
}

func (d *randomDevice) String() string {
	var commands strings.Builder
	for _, c := range d.commands {
		fmt.Fprintf(&commands, "    %.6f s: %s\n", float64(c.at)/1e6, c.text)
	}
	return d.entry + commands.String() + jsonLines(d.log)
}
