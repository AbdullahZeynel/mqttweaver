// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"cmp"
	"encoding/csv"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// This file holds the run folder of a small cold store with three devices, a
// panel and an external machine, and the helpers to change it. The messages of
// the devices were worked out by hand from the table below.

const storeCSV = `clock,temp_1,hum_1,temp_2,hum_2,light
100,21.5,40,20.0,50,310
101,21.5,40,20.0,50,311
102,21.60000038,-200,20.1,50,0
103,21.6,40.0,20.1,50,312
104,21.7,41,20.1,51,313
105,,41,20.2,51,314
106,-200.0,-200,20.2,51,315
107,21.8,41,20.2,51,316
108,21.8,42,20.3,51,317
109,21.85,42,20.3,51,0
110,21.9,42,20.3,51,319
111,21.9,43,20.3,51,320
112,21.9,43,20.4,51,321
113,22.0,43,20.4,51,322
114,22.0,43,20.4,52,323
115,22.1,44,20.4,52,324
116,22.1,44,20.4,52,325
117,22.2,44,20.5,52,326
118,22.2,45,20.5,52,327
119,22.2,45,20.6,52,328
`

// publication is one message of a device.
type publication struct {
	due      float64 // in seconds since the start of the run
	row      int
	payload  string
	original string  // the payload without the command, if it differs
	effect   string  // the effect of the command, if any
	label    string  // the label column that is set, if any
	delay    float64 // in milliseconds

	group, topic, changed string // if not those in publish
}

// script holds the messages of the three devices.
type script struct{ store1, store2, store3 []publication }

func cleanScript() *script {
	return &script{
		// Sends every reading. At 102 the humidity is missing, at 105 the
		// temperature, at 106 both. 21.85 does not fit one decimal and is kept.
		store1: []publication{
			{due: 0, row: 0, payload: `{"temp":21.5,"hum":40}`},
			{due: 1, row: 1, payload: `{"temp":21.5,"hum":40}`},
			{due: 2, row: 2, payload: `{"temp":21.6}`},
			{due: 3, row: 3, payload: `{"temp":21.6,"hum":40}`},
			{due: 4, row: 4, payload: `{"temp":21.7,"hum":41}`},
			{due: 5, row: 5, payload: `{"hum":41}`},
			{due: 7, row: 6, payload: `{"temp":21.8,"hum":41}`},
			{due: 8, row: 7, payload: `{"temp":21.8,"hum":42}`},
			{due: 9, row: 8, payload: `{"temp":21.85,"hum":42}`},
			{due: 10, row: 9, payload: `{"temp":21.9,"hum":42}`},
			{due: 11, row: 10, payload: `{"temp":21.9,"hum":43}`},
			{due: 12, row: 11, payload: `{"temp":21.9,"hum":43}`},
			{due: 13, row: 12, payload: `{"temp":22,"hum":43}`},
			{due: 14, row: 13, payload: `{"temp":22,"hum":43}`},
			{due: 15, row: 14, payload: `{"temp":22.1,"hum":44}`},
			{due: 16, row: 15, payload: `{"temp":22.1,"hum":44}`},
			{due: 17, row: 16, payload: `{"temp":22.2,"hum":44}`},
			{due: 18, row: 17, payload: `{"temp":22.2,"hum":45}`},
			{due: 19, row: 18, payload: `{"temp":22.2,"hum":45}`},
		},
		// Sends on change. From 9.5 to 15.5 a module subtracts 5 degrees. This
		// adds a message at 10, where the source does not change and which
		// therefore has no original, alters the messages at 12 and 14, and adds
		// one at 16, when the value returns to that of the source.
		store2: []publication{
			{due: 0, row: 0, payload: `{"temp":20,"hum":50}`},
			{due: 2, row: 2, payload: `{"temp":20.1,"hum":50}`},
			{due: 4, row: 4, payload: `{"temp":20.1,"hum":51}`},
			{due: 5, row: 5, payload: `{"temp":20.2,"hum":51}`},
			{due: 8, row: 8, payload: `{"temp":20.3,"hum":51}`},
			{due: 10, row: 10, payload: `{"temp":15.3,"hum":51}`, effect: "changed", label: "attack"},
			{due: 12, row: 12, payload: `{"temp":15.4,"hum":51}`, original: `{"temp":20.4,"hum":51}`, effect: "changed", label: "attack"},
			{due: 14, row: 14, payload: `{"temp":15.4,"hum":52}`, original: `{"temp":20.4,"hum":52}`, effect: "changed", label: "attack"},
			{due: 16, row: 16, payload: `{"temp":20.4,"hum":52}`, effect: "after", label: "affected"},
			{due: 17, row: 17, payload: `{"temp":20.5,"hum":52}`},
			{due: 19, row: 19, payload: `{"temp":20.6,"hum":52}`},
		},
		// Sends its latest reading every 5 s, from 1.2 s on. 0 means "no value"
		// here, so there are no readings at 102 and 109.
		store3: []publication{
			{due: 1.2, row: 1, payload: `{"light":311}`},
			{due: 6.2, row: 5, payload: `{"light":315}`},
			{due: 11.2, row: 9, payload: `{"light":320}`},
			{due: 16.2, row: 14, payload: `{"light":325}`},
		},
	}
}

var storeFiles = map[string]string{
	"run.json": `{"run":"store-20261227-051200","project":"store","tool":"test","start_us":1798340000000000,"end_us":1798340020000000,"speed":1,"seed":1,
 "window":{"from_us":100000000,"to_us":120000000},
 "data":{"dir":"DIR","layout":"rows","file":"store.csv","time":{"column":"clock","unit":"s","merge_us":0},"delimiter":",","missing":["-200"]},
 "network":{"subnet":"10.77.0.0/24","mtu":1500},
 "broker":{"ip":"10.77.0.2","mac":"02:00:00:00:00:02","port":1883,"ws_port":0,"tls":false},
 "devices":[
  {"name":"store-1","kind":"store-sensor","via":"per-reading","ip":"10.77.0.11","mac":"02:00:00:00:00:0b","client":"store-1","topic":"store/1",
   "tick_phase_us":0,"no_value":{},
   "send":{"when":"every-reading","every_us":0,"min_change":0,"merge":false,"split":"","as":"json","template":"","item":"","missing":null,"topic_form":"{topic}/data"},
   "mqtt":{"qos":0,"retain":false,"keepalive_s":60,"clean_session":true,"connection":"persistent","transport":"tcp","retry_us":5000000,"buffer_us":0},
   "status":{"enabled":true,"topic":"store/1/LWT","online":"online","offline":"offline","qos":0,"retain":true},
   "messages":[{"name":"air","within_us":0,"fields":[
    {"name":"temp","key":"temp","unit":"C","decimals":1,"source":"temp_1","shift_us":0},
    {"name":"hum","key":"hum","unit":"%","decimals":0,"source":"hum_1","shift_us":0}]}]},
  {"name":"store-2","kind":"store-sensor","via":"changes-only","ip":"10.77.0.12","mac":"02:00:00:00:00:0c","client":"store-2","topic":"store/2",
   "tick_phase_us":0,"no_value":{},
   "send":{"when":"on-change","every_us":0,"min_change":0,"merge":false,"split":"","as":"json","template":"","item":"","missing":null,"topic_form":"{topic}"},
   "mqtt":{"qos":1,"retain":false,"keepalive_s":60,"clean_session":true,"connection":"persistent","transport":"tcp","retry_us":10000000,"buffer_us":0},
   "status":{"enabled":false,"qos":0,"retain":false},
   "messages":[{"name":"air","within_us":0,"fields":[
    {"name":"temp","key":"temp","unit":"C","decimals":1,"source":"temp_2","shift_us":0},
    {"name":"hum","key":"hum","unit":"%","decimals":0,"source":"hum_2","shift_us":0}]}]},
  {"name":"store-3","kind":"light-sensor","via":"five-seconds","ip":"10.77.0.13","mac":"02:00:00:00:00:0d","client":"store-3","topic":"store/3",
   "tick_phase_us":1200000,"no_value":{"how":"zero","field":"lux"},
   "send":{"when":"","every_us":5000000,"min_change":0,"merge":false,"split":"","as":"json","template":"","item":"","missing":null,"topic_form":"{topic}/{message}"},
   "mqtt":{"qos":1,"retain":true,"keepalive_s":20,"clean_session":true,"connection":"per-message","transport":"tcp","retry_us":1000000,"buffer_us":0},
   "status":{"enabled":false,"qos":0,"retain":false},
   "messages":[{"name":"light","within_us":0,"fields":[
    {"name":"lux","key":"light","unit":"lux","decimals":0,"source":"light","shift_us":0}]}]}],
 "listeners":[{"name":"panel","ip":"10.77.0.3","mac":"02:00:00:00:00:03","client":"panel","topics":["store/#"],"qos":1}],
 "machines":[{"name":"guest","ip":"10.77.0.200","mac":"02:00:00:00:00:c8"}]}
`,
	"project.yaml": `name: store
data: { file: store.csv, time: { column: clock }, missing: ["-200"] }
devices:
  - { name: store-1, kind: store-sensor, via: per-reading, topic: store/1, from: { temp: temp_1, hum: hum_1 } }
  - { name: store-2, kind: store-sensor, via: changes-only, topic: store/2, from: { temp: temp_2, hum: hum_2 } }
  - name: store-3
    kind: light-sensor
    via: five-seconds
    topic: store/3
    from: { lux: light }
    names: { lux: light }
    override: { mqtt: { keepalive: 20s } }
listeners: [ { name: panel, topics: ["store/#"] } ]
machines: [ { name: guest } ]
`,
	"library/devices/store-sensor.yaml": `device: Made-up store sensor
rhythm: { period: 1s, source: assumed }
messages:
  air:
    after: 0.0s
    fields:
      temp: { unit: C, decimals: 1, usual: [18, 24] }
      hum: { unit: "%", decimals: 0 }
      pressure: { unit: hPa, decimals: 1 }   # this project has no such column
`,
	"library/devices/light-sensor.yaml": `device: Made-up light sensor
no_value: { how: zero, field: lux, source: assumed }
messages: { light: { fields: { lux: { unit: lux, decimals: 0 } } } }
`,
	"library/gateways/per-reading.yaml": `gateway: Made-up gateway, on every reading
reads: [any]
send: { when: every-reading, as: json, source: assumed }
mqtt: { keepalive: 60s, retain: false, clean_session: true, connection: persistent }
qos: { value: 0 }
status: { enabled: true, topic: "{topic}/LWT", online: online, offline: offline, retain: true }
topic_form: { pattern: "{topic}/data" }
network: { ttl: 64 }
`,
	"library/gateways/changes-only.yaml": `gateway: Made-up gateway, on change
send: { when: on-change, as: json }
mqtt: { keepalive: 60s, retain: false, clean_session: true, connection: persistent }
qos: { value: 1, source: assumed }
status: { enabled: false }
`,
	"library/gateways/five-seconds.yaml": `gateway: Made-up gateway, every 5 seconds
send: { every: 5s, as: json }
mqtt: { keepalive: 15s, retain: true, clean_session: true, connection: per-message }
qos: { value: 1 }
topic_form: { pattern: "{topic}/{message}" }
`,
	"devices/store-1/skipped.json": `{"temp":{"missing":2,"no_value":0},"hum":{"missing":2,"no_value":0}}`,
	"devices/store-2/skipped.json": `{}`,
	"devices/store-3/skipped.json": `{"lux":{"missing":0,"no_value":2}}`,
	"store.csv":                    storeCSV,
	"capture.log":                  "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n",
}

// storeReadings holds the values in source.jsonl: one entry per second, empty
// without a reading.
var storeReadings = map[string][]string{
	"store-1": {`["temp","21.5"],["hum","40"]`, `["temp","21.5"],["hum","40"]`, `["temp","21.6"]`,
		`["temp","21.6"],["hum","40"]`, `["temp","21.7"],["hum","41"]`, `["hum","41"]`, ``,
		`["temp","21.8"],["hum","41"]`, `["temp","21.8"],["hum","42"]`, `["temp","21.85"],["hum","42"]`,
		`["temp","21.9"],["hum","42"]`, `["temp","21.9"],["hum","43"]`, `["temp","21.9"],["hum","43"]`,
		`["temp","22"],["hum","43"]`, `["temp","22"],["hum","43"]`, `["temp","22.1"],["hum","44"]`,
		`["temp","22.1"],["hum","44"]`, `["temp","22.2"],["hum","44"]`, `["temp","22.2"],["hum","45"]`,
		`["temp","22.2"],["hum","45"]`},
	"store-2": {`["temp","20"],["hum","50"]`, `["temp","20"],["hum","50"]`, `["temp","20.1"],["hum","50"]`,
		`["temp","20.1"],["hum","50"]`, `["temp","20.1"],["hum","51"]`, `["temp","20.2"],["hum","51"]`,
		`["temp","20.2"],["hum","51"]`, `["temp","20.2"],["hum","51"]`, `["temp","20.3"],["hum","51"]`,
		`["temp","20.3"],["hum","51"]`, `["temp","20.3"],["hum","51"]`, `["temp","20.3"],["hum","51"]`,
		`["temp","20.4"],["hum","51"]`, `["temp","20.4"],["hum","51"]`, `["temp","20.4"],["hum","52"]`,
		`["temp","20.4"],["hum","52"]`, `["temp","20.4"],["hum","52"]`, `["temp","20.5"],["hum","52"]`,
		`["temp","20.5"],["hum","52"]`, `["temp","20.6"],["hum","52"]`},
	"store-3": {`["lux","310"]`, `["lux","311"]`, ``, `["lux","312"]`, `["lux","313"]`, `["lux","314"]`,
		`["lux","315"]`, `["lux","316"]`, `["lux","317"]`, ``, `["lux","319"]`, `["lux","320"]`,
		`["lux","321"]`, `["lux","322"]`, `["lux","323"]`, `["lux","324"]`, `["lux","325"]`,
		`["lux","326"]`, `["lux","327"]`, `["lux","328"]`},
}

var hosts = map[string]endpoint{
	"broker":  {[6]byte{2, 0, 0, 0, 0, 2}, [4]byte{10, 77, 0, 2}, 1883},
	"panel":   {[6]byte{2, 0, 0, 0, 0, 3}, [4]byte{10, 77, 0, 3}, 0},
	"store-1": {[6]byte{2, 0, 0, 0, 0, 0x0b}, [4]byte{10, 77, 0, 11}, 0},
	"store-2": {[6]byte{2, 0, 0, 0, 0, 0x0c}, [4]byte{10, 77, 0, 12}, 0},
	"store-3": {[6]byte{2, 0, 0, 0, 0, 0x0d}, [4]byte{10, 77, 0, 13}, 0},
	"guest":   {[6]byte{2, 0, 0, 0, 0, 0xc8}, [4]byte{10, 77, 0, 200}, 0},
}

// gateways holds the MQTT settings of each device.
var gateways = map[string]struct {
	topic, group, cause string
	qos                 byte
	retain              bool
	connect             connectData
}{
	"store-1": {"store/1/data", "air", "reading", 0, false, connectData{
		client: "store-1", keepalive: 60, clean: true,
		will: true, willTopic: "store/1/LWT", willPayload: "offline", willRetain: true,
	}},
	"store-2": {"store/2", "air", "reading", 1, false, connectData{client: "store-2", keepalive: 60, clean: true}},
	"store-3": {"store/3/light", "light", "tick", 1, true, connectData{client: "store-3", keepalive: 20, clean: true}},
}

// scene is a run folder that is not written yet, so tests can change it.
type scene struct {
	steps     []*step
	conns     []*sceneConn
	lines     map[string][]string // the lines of every .jsonl file
	files     map[string]string
	extra     []func(*wire) // add frames without MQTT
	doubled   string        // name of the step whose frame is recorded twice
	panel     *sceneConn
	packetIDs map[string]int // last MQTT packet identifier of each sender
}

// step is one MQTT packet on the wire and its line in messages.csv.
type step struct {
	name  string // "store-2#5", "store-2#5 ack", "store-2#5 copy", "store-2#5 copy ack"
	at    int64
	conn  *sceneConn
	up    bool
	data  []byte
	line  map[string]string
	frame *frame
	flags byte // for a TCP frame without data from the broker: FIN or RST
}

// sceneConn is the TCP connection of a client.
type sceneConn struct {
	host     string
	port     int
	number   int      // its number in the log of the device
	from, to int64    // to is 0 if the connection is never closed
	mac      *[6]byte // replaces the MAC address of the host, if set
}

// clockAt converts seconds since the start of the run to wall clock time.
func clockAt(seconds float64) int64 {
	return 1798340000*second + int64(math.Round(seconds*1e6))
}

// panelScene returns a scene in which the panel is connected and subscribed
// from before the start until after the end.
func panelScene(files map[string]string, end float64) *scene {
	c := &scene{lines: map[string][]string{"commands.jsonl": nil}, files: maps.Clone(files), packetIDs: map[string]int{}}
	c.panel = c.dial("panel", clockAt(-3), clockAt(end+2), connectData{client: "panel", keepalive: 60, clean: true}, "listener")
	c.send("panel subscribe", clockAt(-2.9), c.panel, true, subscribePacket(1, "store/#", 1),
		map[string]string{"type": "SUBSCRIBE", "id": "1"})
	c.send("panel suback", clockAt(-2.8), c.panel, false, subackPacket(1, 1),
		map[string]string{"type": "SUBACK", "id": "1"})
	return c
}

// storeScene returns the complete run of the cold store.
func storeScene(s *script) *scene {
	c := panelScene(storeFiles, 20)
	for name, seconds := range storeReadings {
		row := 0
		for t, values := range seconds {
			if values != "" {
				c.appendLine("devices/"+name+"/source.jsonl", `{"row":%d,"t_us":%d,"group":%q,"v":[%s]}`, row, t*1000000, gateways[name].group, values)
				row++
			}
		}
	}
	c.appendLine("commands.jsonl",
		`{"at_us":%d,"event":1,"device":"store-2","text":"run store-2 lower-temp strength=5 for=6s","as":"attack","from":"scenario"}`,
		clockAt(9.5))

	store1 := c.connect("store-1", clockAt(-2), clockAt(21))
	c.status("store-1", store1, clockAt(-1.9), "online", "")
	for _, m := range s.store1 {
		c.publish("store-1", store1, m)
	}
	c.send("store-1 ping", clockAt(10.4), store1, true, pingreqPacket, map[string]string{"type": "PINGREQ"})
	c.send("store-1 pong", clockAt(10.4)+100, store1, false, pingrespPacket, map[string]string{"type": "PINGRESP"})
	store2 := c.connect("store-2", clockAt(-1.5), clockAt(21))
	c.appendLine("devices/store-2/log.jsonl",
		`{"type":"command","at_us":%d,"event":1,"text":"run store-2 lower-temp strength=5 for=6s","as":"attack","kind":"module"}`,
		clockAt(9.5)+300)
	c.appendLine("devices/store-2/log.jsonl",
		`{"type":"command-end","at_us":%d,"event":1,"text":"run store-2 lower-temp strength=5 for=6s","as":"attack"}`,
		clockAt(15.5))
	for _, m := range s.store2 {
		c.publish("store-2", store2, m)
	}
	for _, m := range s.store3 { // a connection for every message
		k := c.connect("store-3", clockAt(m.due)+100, clockAt(m.due)+int64(m.delay*1000)+5000)
		c.publish("store-3", k, m)
	}
	return c
}

// appendLine adds a line to a .jsonl file.
func (c *scene) appendLine(path, format string, args ...any) {
	c.lines[path] = append(c.lines[path], fmt.Sprintf(format, args...))
}

// send adds one MQTT packet to the wire and to messages.csv.
func (c *scene) send(name string, at int64, k *sceneConn, up bool, data []byte, line map[string]string) *step {
	s := &step{name: name, at: at, conn: k, up: up, data: data, line: line}
	c.steps = append(c.steps, s)
	return s
}

// closeFromBroker adds a FIN or RST frame from the broker.
func (c *scene) closeFromBroker(k *sceneConn, at, flags float64) {
	c.steps = append(c.steps, &step{name: "close", at: clockAt(at), conn: k, flags: byte(flags)})
}

// openConn opens a connection on which the client only sends CONNECT.
func (c *scene) openConn(host string, at int64, h connectData, role string) *sceneConn {
	k := &sceneConn{host: host, port: 40001 + len(c.conns), from: at}
	c.conns = append(c.conns, k)
	c.send(host+" connect", at+100, k, true, connectPacket(h), map[string]string{"type": "CONNECT", "role": role})
	return k
}

// dial opens a connection that the broker accepts. It ends with DISCONNECT,
// unless to is 0.
func (c *scene) dial(host string, from, to int64, h connectData, role string) *sceneConn {
	k := c.openConn(host, from, h, role)
	c.send(host+" connack", from+200, k, false, connackPacket, map[string]string{"type": "CONNACK", "role": role})
	if k.to = to; to > 0 {
		c.send(host+" disconnect", to, k, true, disconnectPacket, map[string]string{"type": "DISCONNECT", "role": role})
	}
	return k
}

// connect opens a connection of a device and adds it to the log of the device.
func (c *scene) connect(device string, from, to int64) *sceneConn {
	number := 1
	for _, earlier := range c.connsOf(device) {
		number = max(number, earlier.number+1)
	}
	k := c.dial(device, from, to, gateways[device].connect, "device")
	k.number = number
	c.appendLine("devices/"+device+"/log.jsonl", `{"type":"connect","at_us":%d,"conn":%d,"local":"%s:%d"}`,
		from+250, k.number, ipOf(device), k.port)
	return k
}

func ipOf(host string) string { a := hosts[host].ip; return ip(a[:]) }

// publish adds a message of a device: its line in the log and the packets that
// follow from it.
func (c *scene) publish(device string, k *sceneConn, m publication) {
	h := gateways[device]
	group, topic, changed := cmp.Or(m.group, h.group), cmp.Or(m.topic, h.topic), cmp.Or(m.changed, "temp")
	name := fmt.Sprintf("%s#%d", device, m.row)
	at := clockAt(m.due) + 500 + int64(m.delay*1000)

	extra, line := "", map[string]string{
		"group":   group,
		"row":     strconv.Itoa(m.row),
		"cause":   h.cause,
		"due":     fmt.Sprintf("%.6f", m.due),
		"late_ms": fmt.Sprintf("%.3f", float64(at-clockAt(m.due))/1000),
	}
	if m.original != "" {
		extra += fmt.Sprintf(`,"original":%q`, m.original)
		line["original"] = m.original
	}
	if m.effect == "changed" {
		extra += fmt.Sprintf(`,"changed":[%q]`, changed)
		line["changed"] = changed
	}
	if m.effect != "" {
		extra += fmt.Sprintf(`,"event":1,"effect":%q,"module":"lower-temp","strength":5`, m.effect)
		line["event"], line["effect"], line["module"], line["strength"] = "1", m.effect, "lower-temp", "5"
	}
	c.appendLine("devices/"+device+"/log.jsonl",
		`{"type":"message","at_us":%d,"conn":%d,"group":%q,"row":%d,"due_us":%d,"topic":%q,"qos":%d,"retain":%t,"payload":%q,"cause":%q%s}`,
		at-200, k.number, group, m.row, clockAt(m.due), topic, h.qos, h.retain, m.payload, h.cause, extra)
	c.publishPackets(name, device, k, at, topic, m.payload, h.qos, h.retain, m.label, line)
}

// publishPackets adds a publication to the wire, with its acknowledgement, its
// copy for the panel and the line in the log of the panel.
func (c *scene) publishPackets(
	name, sender string, k *sceneConn, at int64,
	topic, payload string, qos byte, retain bool,
	label string, line map[string]string,
) {
	id := 0
	if qos > 0 {
		c.packetIDs[sender]++
		id = c.packetIDs[sender]
	}
	fields := func(more map[string]string) map[string]string {
		out := map[string]string{
			"type": "PUBLISH", "topic": topic, "payload": payload,
			"qos": strconv.Itoa(int(qos)), "retain": "0", "dup": "0", label: "1",
		}
		for key, v := range more {
			out[key] = v
		}
		return out
	}
	up := c.send(name, at, k, true, publishPacket(topic, payload, qos, id, retain, false), fields(line))
	if retain {
		up.line["retain"] = "1"
	}
	if qos > 0 {
		up.line["id"] = strconv.Itoa(id)
		c.send(name+" ack", at+100, k, false, pubackPacket(id), map[string]string{"type": "PUBACK", "id": strconv.Itoa(id)})
		c.packetIDs["broker"]++
		id = c.packetIDs["broker"]
	}
	repeat := c.send(name+" copy", at+150, c.panel, false, publishPacket(topic, payload, qos, id, false, false), fields(nil))
	c.appendLine("listeners/panel/log.jsonl",
		`{"type":"received","at_us":%d,"topic":%q,"payload":%q,"qos":%d,"retain":false,"dup":false}`,
		at+200, topic, payload, qos)
	if qos > 0 {
		repeat.line["id"] = strconv.Itoa(id)
		c.send(name+" copy ack", at+250, c.panel, true, pubackPacket(id), map[string]string{"type": "PUBACK", "id": strconv.Itoa(id)})
	}
}

// status adds the online or offline message of a device.
func (c *scene) status(device string, k *sceneConn, at int64, payload, label string) {
	topic := gateways[device].connect.willTopic
	c.appendLine("devices/"+device+"/log.jsonl",
		`{"type":"message","at_us":%d,"conn":%d,"topic":%q,"retain":true,"payload":%q,"cause":"status"}`,
		at-200, k.number, topic, payload)
	c.publishPackets(device+" "+payload, device, k, at, topic, payload, 0, true, label, map[string]string{"cause": "status"})
}

func (c *scene) connsOf(host string) []*sceneConn {
	return slices.DeleteFunc(slices.Clone(c.conns), func(k *sceneConn) bool { return k.host != host })
}

func (c *scene) step(name string) *step {
	i := slices.IndexFunc(c.steps, func(s *step) bool { return s.name == name })
	if i < 0 {
		panic("no such step: " + name)
	}
	return c.steps[i]
}

func (c *scene) dropSteps(names ...string) {
	for _, name := range names {
		gone := c.step(name)
		c.steps = slices.DeleteFunc(c.steps, func(s *step) bool { return s == gone })
	}
}

// replace replaces the first occurrence of a text in a file. It panics if there
// is none.
func (c *scene) replace(path, old, with string) {
	if lines, ok := c.lines[path]; ok {
		all := strings.Join(lines, "\n")
		if !strings.Contains(all, old) {
			panic(path + " has no " + old)
		}
		c.lines[path] = strings.Split(strings.Replace(all, old, with, 1), "\n")
		return
	}
	if !strings.Contains(c.files[path], old) {
		panic(path + " has no " + old)
	}
	c.files[path] = strings.Replace(c.files[path], old, with, 1)
}

// removeLine removes the first line of a .jsonl file that contains all the
// words. It panics if there is none.
func (c *scene) removeLine(path string, words ...string) {
	i := slices.IndexFunc(c.lines[path], func(line string) bool {
		return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(line, w) })
	})
	if i < 0 {
		panic(fmt.Sprint(path, " has no line with ", words))
	}
	c.lines[path] = slices.Delete(c.lines[path], i, i+1)
}

// write builds the capture and messages.csv and saves the run folder.
func (c *scene) write(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	w := &wire{}

	type action struct {
		at int64
		do func()
	}
	var actions []action
	open := map[*sceneConn]*wireConn{}
	for _, k := range c.conns {
		client, server := hosts[k.host], hosts["broker"]
		client.port = uint16(k.port)
		if k.mac != nil {
			client.mac = *k.mac
		}
		actions = append(actions, action{k.from, func() { open[k] = w.dial(k.from, client, server) }})
		if k.to > 0 {
			actions = append(actions, action{k.to + 50, func() { open[k].close(k.to + 50) }})
		}
	}
	for _, s := range c.steps {
		actions = append(actions, action{s.at, func() {
			if l := open[s.conn]; s.flags != 0 {
				s.frame = w.tcp(s.at, l.server, l.client, l.received, l.sent, s.flags|ack, nil)
			} else if s.up {
				s.frame = open[s.conn].up(s.at, s.data)
			} else {
				s.frame = open[s.conn].down(s.at, s.data)
			}
			if s.name == c.doubled {
				w.add(s.at+3, s.frame.data)
			}
		}})
	}
	slices.SortStableFunc(actions, func(a, b action) int { return int(a.at - b.at) })
	for _, a := range actions {
		a.do()
	}
	for _, add := range c.extra {
		add(w)
	}
	w.save(t, filepath.Join(dir, "capture.pcap"))
	c.writeTable(t, filepath.Join(dir, "messages.csv"), w)

	for path, text := range c.files {
		writeFile(t, dir, path, strings.ReplaceAll(text, "DIR", dir))
	}
	for path, lines := range c.lines {
		writeFile(t, dir, path, strings.Join(lines, "\n")+"\n")
	}
	return dir
}

var tableColumns = strings.Split("frame,time,src,dst,conn,name,role,dir,type,topic,qos,retain,dup,id,len,payload,group,row,due,late_ms,"+
	"original,changed,module,strength,event,cause,effect,attack,affected,fault", ",")

func (c *scene) writeTable(t *testing.T, path string, w *wire) {
	t.Helper()
	number := map[*frame]int{}
	for i, f := range w.inOrder() {
		number[f] = i + 1
	}
	steps := slices.Clone(c.steps)
	slices.SortStableFunc(steps, func(a, b *step) int { return number[a.frame] - number[b.frame] })
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := csv.NewWriter(f)
	out.Write(tableColumns)
	conns := map[*sceneConn]int{}
	roles := map[*sceneConn]string{}
	for _, s := range steps {
		if conns[s.conn] == 0 {
			conns[s.conn] = len(conns) + 1
			roles[s.conn] = s.line["role"]
		}
		if s.line == nil {
			continue
		}
		row := map[string]string{
			"frame": strconv.Itoa(number[s.frame]), "time": fmt.Sprintf("%.6f", float64(s.at-clockAt(0))/1e6),
			"src": ipOf("broker"), "dst": ipOf(s.conn.host), "dir": "down",
			"conn": strconv.Itoa(conns[s.conn]), "name": s.conn.host, "role": roles[s.conn],
			"attack": "0", "affected": "0", "fault": "0",
		}
		if s.up {
			row["src"], row["dst"], row["dir"] = row["dst"], row["src"], "up"
		}
		for column, v := range s.line {
			row[column] = v
		}
		fields := make([]string, len(tableColumns))
		for i, column := range tableColumns {
			fields[i] = row[column]
		}
		out.Write(fields)
	}
	out.Flush()
}

func writeFile(t *testing.T, dir, path, text string) {
	t.Helper()
	path = filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
