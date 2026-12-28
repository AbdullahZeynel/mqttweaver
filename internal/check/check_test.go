// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// audit returns the report on a run folder and the names of the checks that did
// not pass.
func audit(t *testing.T, dir string) (*Report, []string) {
	t.Helper()
	report, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	var failed []string
	for _, c := range report.Checks {
		if c.Status != pass {
			failed = append(failed, c.Name)
		}
	}
	if report.Passed != (failed == nil) {
		t.Errorf("passed is %v, but these checks did not pass: %v", report.Passed, failed)
	}
	if r, err := open(dir); err == nil && r.readPackets() == nil {
		compareWithTshark(t, r)
	}
	return report, failed
}

func logReport(t *testing.T, report *Report) {
	t.Helper()
	var text bytes.Buffer
	report.Print(&text)
	t.Log("\n" + text.String())
}

func TestCleanRunPasses(t *testing.T) {
	t.Parallel()
	report, failed := audit(t, storeScene(cleanScript()).write(t))
	if failed != nil {
		t.Errorf("a clean run fails %v", failed)
	}
	logReport(t, report)
	for check, want := range map[string]map[string]any{
		"source":   {"values": (40 - 4) + 40 + (20 - 2), "missing": 0, "extra": 0, "skipped": 4 + 2},
		"expected": {"expected": 19 + 9 + 4, "found": 19 + 7 + 4, "touched_by_command": 2},
		"labels":   {"attack": 6, "affected": 2, "fault": 0},
	} {
		for name, n := range want {
			if got := numbers(report, check)[name]; got != n {
				t.Errorf("%s: %s = %v, want %v", check, name, got, n)
			}
		}
	}
}

func numbers(r *Report, check string) map[string]any {
	i := slices.IndexFunc(r.Checks, func(c *Check) bool { return c.Name == check })
	return r.Checks[i].Numbers
}

// Each planted fault must make the named checks fail, and no others.
func TestPlantedFaults(t *testing.T) {
	const (
		log1  = "devices/store-1/log.jsonl"
		log2  = "devices/store-2/log.jsonl"
		panel = "listeners/panel/log.jsonl"
	)
	for _, fault := range []struct {
		name   string
		script func(*script)
		scene  func(*scene)
		fails  string
	}{
		// 1. Source.
		{name: "value in a reading differs from the source", fails: "source",
			scene: func(c *scene) { c.replace("devices/store-1/source.jsonl", `["temp","21.7"]`, `["temp","21.9"]`) }},
		{name: "reading not given to the device", fails: "source",
			scene: func(c *scene) { c.removeLine("devices/store-2/source.jsonl", `"row":19`) }},
		{name: "field missing in a reading", fails: "source",
			scene: func(c *scene) {
				c.replace("devices/store-1/source.jsonl", `["temp","21.6"],["hum","40"]`, `["temp","21.6"]`)
			}},
		{name: "reading that is not in the source", fails: "source",
			scene: func(c *scene) {
				c.appendLine("devices/store-3/source.jsonl", `{"row":18,"t_us":19500000,"group":"light","v":[["lux","329"]]}`)
			}},
		{name: "wrong number of skipped values", fails: "source",
			scene: func(c *scene) { c.replace("devices/store-3/skipped.json", `"no_value":2`, `"no_value":1`) }},

		{name: "skipped values not reported", fails: "source",
			scene: func(c *scene) { c.files["devices/store-3/skipped.json"] = "{}" }},
		{name: "wrong reading number", fails: "source",
			scene: func(c *scene) { c.replace("devices/store-2/source.jsonl", `"row":19`, `"row":20`) }},

		// 2. Expected.
		{name: "message not sent", fails: "expected",
			script: func(s *script) { s.store1 = slices.Delete(s.store1, 7, 8) }},
		{name: "message lost on the network", fails: "expected log",
			scene: func(c *scene) {
				c.dropSteps("store-1#7", "store-1#7 copy")
				c.removeLine(panel, `"at_us":1798340008000700`)
			}},
		{name: "extra message", fails: "expected labels",
			script: func(s *script) {
				s.store1 = append(s.store1, publication{due: 8.5, row: 7, payload: `{"temp":21.8,"hum":42}`})
			}},
		{name: "wrong value sent", fails: "expected labels",
			script: func(s *script) { s.store2[3].payload = `{"temp":20.9,"hum":51}` }},
		{name: "value changed on the network", fails: "expected delivery log labels",
			scene: func(c *scene) {
				s := c.step("store-1#4")
				s.data = bytes.Replace(s.data, []byte("21.7"), []byte("21.9"), 1)
			}},
		{name: "unchanged value sent", fails: "expected labels",
			script: func(s *script) {
				s.store2 = append(s.store2, publication{due: 7, row: 7, payload: `{"temp":20.2,"hum":51}`})
			}},

		// 3. Timing.
		{name: "message 200 ms late", fails: "timing",
			script: func(s *script) { s.store1[7].delay = 200 }},
		{name: "message 60 ms early", fails: "timing",
			script: func(s *script) { s.store1[7].delay = -60.5 }},

		// 4. Identity.
		{name: "client name of another device", fails: "identity",
			scene: func(c *scene) {
				c.step("store-2 connect").data = connectPacket(connectData{client: "store-1", keepalive: 60, clean: true})
			}},
		{name: "same client name for two devices in run.json", fails: "identity",
			scene: func(c *scene) {
				c.replace("run.json", `"client":"store-2"`, `"client":"store-1"`)
				c.step("store-2 connect").data = connectPacket(connectData{client: "store-1", keepalive: 60, clean: true})
			}},
		{name: "MAC address of another device", fails: "identity",
			scene: func(c *scene) {
				m := hosts["store-1"].mac
				c.connsOf("store-2")[0].mac = &m
			}},
		{name: "unknown address on the network", fails: "identity capture",
			scene: func(c *scene) {
				c.extra = append(c.extra, func(w *wire) {
					w.arp(clockAt(5), endpoint{mac: [6]byte{2, 0, 0, 0, 0, 99}, ip: [4]byte{10, 77, 0, 99}}, [4]byte{10, 77, 0, 2})
				})
			}},

		// 5. Delivery.
		{name: "missing PUBACK", fails: "delivery",
			scene: func(c *scene) { c.dropSteps("store-2#5 ack") }},
		{name: "missing copy", fails: "delivery",
			scene: func(c *scene) {
				c.dropSteps("store-1#7 copy")
				c.removeLine(panel, `"at_us":1798340008000700`)
			}},
		{name: "second copy", fails: "delivery",
			scene: func(c *scene) {
				s := *c.step("store-1#7 copy")
				s.at += 20
				c.steps = append(c.steps, &s)
				c.appendLine(panel, `{"type":"received","at_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.8,\"hum\":42}","qos":0}`, s.at+50)
			}},
		{name: "copy with another payload", fails: "delivery",
			scene: func(c *scene) {
				s := c.step("store-1#4 copy")
				s.data = bytes.Replace(s.data, []byte("21.7"), []byte("21.9"), 1)
				s.line["payload"] = strings.Replace(s.line["payload"], "21.7", "21.9", 1)
				c.replace(panel, `{\"temp\":21.7`, `{\"temp\":21.9`)
			}},
		{name: "copy missing in the listener log", fails: "delivery",
			scene: func(c *scene) { c.removeLine(panel, `20.2`) }},

		{name: "extra message in the listener log", fails: "delivery",
			scene: func(c *scene) {
				c.appendLine(panel, `{"type":"received","at_us":%d,"topic":"store/2","payload":"{\"temp\":20.2,\"hum\":51}","qos":1}`, clockAt(5.6))
			}},

		// 6. Settings.
		{name: "wrong keepalive", fails: "settings",
			scene: func(c *scene) {
				h := gateways["store-1"].connect
				h.keepalive = 30
				c.step("store-1 connect").data = connectPacket(h)
			}},
		{name: "persistent session", fails: "settings",
			scene: func(c *scene) {
				h := gateways["store-2"].connect
				h.clean = false
				c.step("store-2 connect").data = connectPacket(h)
			}},
		{name: "no last will", fails: "settings",
			scene: func(c *scene) {
				h := gateways["store-1"].connect
				h.will = false
				h.willRetain = false
				c.step("store-1 connect").data = connectPacket(h)
			}},
		{name: "missing retain flag", fails: "settings",
			scene: func(c *scene) {
				s := c.step("store-3#5")
				s.data[0] &^= 1
				s.line["retain"] = "0"
				c.replace("devices/store-3/log.jsonl", `"row":5,"due_us":1798340006200000,"topic":"store/3/light","qos":1,"retain":true`,
					`"row":5,"due_us":1798340006200000,"topic":"store/3/light","qos":1,"retain":false`)
			}},
		{name: "last will not retained", fails: "settings",
			scene: func(c *scene) {
				h := gateways["store-1"].connect
				h.willRetain = false
				c.step("store-1 connect").data = connectPacket(h)
			}},
		{name: "status message not retained", fails: "settings",
			scene: func(c *scene) {
				s := c.step("store-1 online")
				s.data[0] &^= 1
				s.line["retain"] = "0"
				c.replace(log1, `"retain":true,"payload":"online"`, `"retain":false,"payload":"online"`)
			}},
		{name: "QoS 1 instead of 0", fails: "settings",
			scene: func(c *scene) {
				s := c.step("store-1#7")
				s.data = publishPacket("store/1/data", `{"temp":21.8,"hum":42}`, 1, 77, false, false)
				s.line["qos"], s.line["id"] = "1", "77"
				c.send("store-1#7 ack", s.at+100, s.conn, false, pubackPacket(77), map[string]string{"type": "PUBACK", "id": "77"})
				c.replace(log1, `"row":7,"due_us":1798340008000000,"topic":"store/1/data","qos":0`, `"row":7,"due_us":1798340008000000,"topic":"store/1/data","qos":1`)
			}},
		{name: "run.json differs from the template", fails: "settings",
			scene: func(c *scene) { c.replace("library/gateways/changes-only.yaml", "keepalive: 60s", "keepalive: 90s") }},
		{name: "columns swapped", fails: "settings",
			scene: func(c *scene) { c.replace("project.yaml", "temp: temp_2, hum: hum_2", "temp: hum_2, hum: temp_2") }},

		{name: "fields in another order than the template", fails: "settings",
			scene: func(c *scene) {
				c.replace("library/devices/store-sensor.yaml", "      temp: { unit: C, decimals: 1, usual: [18, 24] }\n", "")
				c.replace("library/devices/store-sensor.yaml", "decimals: 1 }   # this", "decimals: 1 }\n      temp: { unit: C, decimals: 1 }   # this")
			}},
		{name: "decimals differ from the template", fails: "settings",
			scene: func(c *scene) { c.replace("library/devices/light-sensor.yaml", "decimals: 0", "decimals: 1") }},
		{name: "online message not sent", fails: "settings",
			scene: func(c *scene) {
				c.dropSteps("store-1 online", "store-1 online copy")
				c.removeLine(log1, "online")
				c.removeLine(panel, "online")
			}},
		{name: "persistent connection reopened", fails: "settings",
			scene: func(c *scene) {
				c.connsOf("store-2")[0].to = clockAt(19.6)
				c.step("store-2 disconnect").at = clockAt(19.6)
				c.connect("store-2", clockAt(19.7), clockAt(20.5))
			}},
		{name: "two messages on one connection", fails: "settings",
			scene: func(c *scene) { // the second light message uses the connection of the first
				first, second := c.connsOf("store-3")[0], c.connsOf("store-3")[1]
				c.conns = slices.DeleteFunc(c.conns, func(k *sceneConn) bool { return k == second })
				c.steps = slices.DeleteFunc(c.steps, func(s *step) bool {
					return s.conn == second && s.name != "store-3#5" && s.name != "store-3#5 ack"
				})
				first.to = clockAt(6.3)
				c.step("store-3 disconnect").at = first.to
				c.step("store-3#5").conn, c.step("store-3#5 ack").conn = first, first
				c.removeLine("devices/store-3/log.jsonl", `"type":"connect"`, `"conn":2`)
				c.replace("devices/store-3/log.jsonl", `"conn":2,"group":"light","row":5`, `"conn":1,"group":"light","row":5`)
			}},

		// 7. Log.
		{name: "message missing in the log", fails: "log",
			scene: func(c *scene) { c.removeLine(log1, `"row":7`) }},
		{name: "extra message in the log", fails: "log",
			scene: func(c *scene) {
				c.appendLine(log1,
					`{"type":"message","at_us":%d,"conn":1,"group":"air","row":18,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":22.3}","cause":"reading"}`,
					clockAt(19.5), clockAt(19.5))
			}},
		{name: "wrong planned time in the log", fails: "log",
			scene: func(c *scene) {
				c.replace(log1, `"due_us":1798340008000000`, `"due_us":1798340008040000`)
				c.step("store-1#7").line["due"] = "8.040000"
				c.step("store-1#7").line["late_ms"] = "-39.500"
			}},

		{name: "wrong reading number in the log", fails: "log",
			scene: func(c *scene) {
				c.replace(log1, `"row":7`, `"row":70`)
				c.step("store-1#7").line["row"] = "70"
			}},

		{name: "message planned before its reading", fails: "log",
			scene: func(c *scene) {
				c.replace(log2, `"due_us":1798340010000000`, `"due_us":1798340009600000`)
				c.step("store-2#10").line["due"], c.step("store-2#10").line["late_ms"] = "9.600000", "400.500"
			}},
		{name: "wrong QoS in the log", fails: "log",
			scene: func(c *scene) {
				c.replace(log2, `"row":5,"due_us":1798340005000000,"topic":"store/2","qos":1`, `"row":5,"due_us":1798340005000000,"topic":"store/2","qos":0`)
			}},
		{name: "connection missing in the log", fails: "log",
			scene: func(c *scene) { c.removeLine(log1, `"type":"connect"`) }},

		// 8. Labels.
		{name: "attack label on a clean message", fails: "labels",
			scene: func(c *scene) { c.step("store-1#7").line["attack"] = "1" }},
		{name: "after-effect labelled attack", fails: "labels",
			scene: func(c *scene) {
				l := c.step("store-2#16").line
				l["attack"], l["affected"] = "1", "0"
			}},
		{name: "label missing on a copy", fails: "labels",
			scene: func(c *scene) { c.step("store-2#12 copy").line["attack"] = "0" }},
		{name: "packet missing in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1 ping").line = nil }},
		{name: "wrong topic in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1#7").line["topic"] = "store/2" }},
		{name: "wrong payload in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1#7 copy").line["payload"] = `{"temp":21.8,"hum":43}` }},
		{name: "wrong connection number in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1#7").line["conn"] = "1" }},
		{name: "src and dst swapped in messages.csv", fails: "labels",
			scene: func(c *scene) {
				c.step("store-1#7").line["src"] = "10.77.0.2"
				c.step("store-1#8").line["dst"] = "10.77.0.11"
			}},
		{name: "wrong packet id in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-2#5 ack").line["id"] = "99" }},
		{name: "wrong retain flag in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-3#5").line["retain"] = "0" }},
		{name: "wrong lateness in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1#7").line["late_ms"] = "5.5" }},
		{name: "wrong name in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-1 ping").line["name"] = "store-2" }},
		{name: "two labels on one packet", fails: "labels",
			scene: func(c *scene) { c.step("store-2#12").line["fault"] = "1" }},
		{name: "extra row in messages.csv", fails: "labels",
			scene: func(c *scene) {
				c.extra = append(c.extra, func(*wire) { // messages.csv is written after the frames
					s := *c.step("store-1 pong")
					c.steps = append(c.steps, &s)
				})
			}},
		// Without the command, the message of store-2 at 16 matches the one
		// expected at 14, so the timing check fails, too.
		{name: "changed value without a command", fails: "expected timing labels",
			scene: func(c *scene) { c.lines["commands.jsonl"] = nil }},
		{name: "command given to another device", fails: "expected timing labels",
			scene: func(c *scene) { c.replace("commands.jsonl", `"device":"store-2"`, `"device":"store-1"`) }},
		{name: "event of a command that does not exist", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading"`,
					`"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading","event":7`)
				c.step("store-2#17").line["event"] = "7"
			}},
		{name: "event on an unchanged message", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading"`,
					`"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading","event":1,"effect":"after"`)
				s := c.step("store-2#17").line
				s["event"], s["effect"], s["affected"] = "1", "after", "1"
				c.step("store-2#17 copy").line["affected"] = "1"
			}},
		{name: "effect without event", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading"`,
					`"payload":"{\"temp\":20.5,\"hum\":52}","cause":"reading","effect":"added"`)
				c.step("store-2#17").line["effect"] = "added"
			}},
		{name: "two connections with the same number", fails: "labels",
			scene: func(c *scene) {
				for _, s := range c.steps {
					if s.conn == c.connsOf("store-3")[0] && s.line != nil {
						s.line["conn"] = "1" // the number of the panel
					}
				}
			}},
		{name: "changed field not listed", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"changed":["temp"]`, `"changed":[]`)
				c.step("store-2#10").line["changed"] = ""
			}},
		{name: "wrong changed field in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-2#12").line["changed"] = "hum" }},
		{name: "wrong module name in messages.csv", fails: "labels",
			scene: func(c *scene) { c.step("store-2#12").line["module"] = "lower-hum" }},
		{name: "missing original", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"original":"{\"temp\":20.4,\"hum\":51}",`, "")
				c.step("store-2#12").line["original"] = ""
			}},
		{name: "original where nothing would have been sent", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"payload":"{\"temp\":15.3,\"hum\":51}","cause":"reading"`,
					`"payload":"{\"temp\":15.3,\"hum\":51}","cause":"reading","original":"{\"temp\":20.3,\"hum\":51}"`)
				c.step("store-2#10").line["original"] = `{"temp":20.3,"hum":51}`
			}},
		{name: "changed value with effect added", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"event":1,"effect":"changed"`, `"event":1,"effect":"added"`)
				c.step("store-2#10").line["effect"] = "added"
			}},
		{name: "after-effect with effect added", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"effect":"after"`, `"effect":"added"`)
				c.step("store-2#16").line["effect"] = "added"
				for _, name := range []string{"store-2#16", "store-2#16 copy"} { // with matching labels
					c.step(name).line["attack"], c.step(name).line["affected"] = "1", "0"
				}
			}},
		{name: "wrong original", fails: "labels",
			scene: func(c *scene) {
				c.replace(log2, `"original":"{\"temp\":20.4,\"hum\":51}"`, `"original":"{\"temp\":20.3,\"hum\":51}"`)
				c.step("store-2#12").line["original"] = `{"temp":20.3,"hum":51}`
			}},

		// 9. Capture.
		{name: "frame recorded twice", fails: "capture",
			scene: func(c *scene) { c.doubled = "store-1#7" }},
		{name: "frame longer than 1,514 bytes", fails: "capture",
			scene: func(c *scene) {
				c.extra = append(c.extra, func(w *wire) {
					from, to := hosts["store-1"], hosts["broker"]
					from.port, to.port = 5000, 5000
					w.tcp(clockAt(5), from, to, 1, 1, ack, make([]byte, 1461))
				})
			}},
		{name: "tcpdump dropped packets", fails: "capture",
			scene: func(c *scene) { c.replace("capture.log", "0 packets dropped", "3 packets dropped") }},
		{name: "frames missing in the capture file", fails: "capture",
			scene: func(c *scene) { c.replace("capture.log", "0 packets captured", "9000 packets captured") }},
	} {
		t.Run(fault.name, func(t *testing.T) {
			t.Parallel()
			s := cleanScript()
			if fault.script != nil {
				fault.script(s)
			}
			c := storeScene(s)
			if fault.scene != nil {
				fault.scene(c)
			}
			report, failed := audit(t, c.write(t))
			if got := strings.Join(failed, " "); got != fault.fails {
				t.Errorf("caught by %q, want %q", got, fault.fails)
				logReport(t, report)
			}
		})
	}
}

// A check without its evidence is skipped, and the run does not pass.
func TestMissingEvidenceIsSkipped(t *testing.T) {
	for _, gap := range []struct {
		name    string
		scene   func(*scene)
		skipped string
	}{
		{"no source file", func(c *scene) { delete(c.files, "store.csv") }, "source expected timing labels"},
		{"no source column", func(c *scene) { c.replace("store.csv", "temp_1", "temp") }, "source expected timing labels"},
		{"no log", func(c *scene) { delete(c.lines, "devices/store-1/log.jsonl") }, "log labels"},
		{"no template", func(c *scene) { delete(c.files, "library/gateways/changes-only.yaml") }, "settings"},
		{"no tcpdump log", func(c *scene) { delete(c.files, "capture.log") }, "capture"},
		{"no TLS keys", func(c *scene) { c.replace("run.json", `"tls":false`, `"tls":true`) },
			"expected timing identity delivery settings log labels"},
	} {
		t.Run(gap.name, func(t *testing.T) {
			t.Parallel()
			c := storeScene(cleanScript())
			gap.scene(c)
			report, notPassed := audit(t, c.write(t))
			if got := strings.Join(notPassed, " "); got != gap.skipped {
				t.Errorf("skipped %q, want %q", got, gap.skipped)
				logReport(t, report)
			}
			for _, c := range report.Checks {
				if c.Status == fail && gap.name != "no log" {
					t.Errorf("%s failed, want skipped", c.Name)
				}
			}
		})
	}
	if _, err := Run(t.TempDir()); err == nil {
		t.Error("a folder without run.json was audited")
	}
}

func TestReportWriteAndPrint(t *testing.T) {
	t.Parallel()
	s := cleanScript()
	s.store1[7].delay = 200
	dir := storeScene(s).write(t)
	report, _ := audit(t, dir)
	if err := report.Write(dir + "/check.json"); err != nil {
		t.Fatal(err)
	}
	var back Report
	data, err := os.ReadFile(dir + "/check.json")
	if err == nil {
		err = json.Unmarshal(data, &back)
	}
	if err != nil || len(back.Checks) != 9 || back.Passed {
		t.Fatalf("check.json does not read back: %v", err)
	}
	timing := back.Checks[2]
	if timing.ID != 3 || timing.Name != "timing" || timing.Status != "fail" || len(timing.Examples) != 1 {
		t.Errorf("check.json has %+v", timing)
	}
	var text bytes.Buffer
	report.Print(&text)
	for _, want := range []string{"✓ 1 source", "✗ 3 timing", "      store-1 air row 7: 200.5 ms\n", "checks: 8 passed, 1 failed, 0 not possible"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the printed report does not contain %q:\n%s", want, text.String())
		}
	}
}

// The source may be private, so a report must not contain measured values.
func TestReportContainsNoValues(t *testing.T) {
	t.Parallel()
	s := cleanScript()
	s.store1[4].payload = `{"temp":987.6,"hum":41}`
	c := storeScene(s)
	c.replace("devices/store-2/source.jsonl", `["temp","20.6"]`, `["temp","543.2"]`)
	report, _ := audit(t, c.write(t))
	for _, check := range report.Checks {
		for _, example := range append(check.Examples, check.Summary) {
			for _, value := range []string{"987", "543", "21.7", "20.6"} {
				if strings.Contains(example, value) {
					t.Errorf("%s contains a measured value: %s", check.Name, example)
				}
			}
		}
	}
}

// anyMessage returns a message of a device, to be named in a report.
func anyMessage() *outgoing {
	d := newDevice(fieldsOf("temp"), []string{"20"})
	r := handmade(nil, d)
	r.expect(d)
	p := r.publish(packet{conn: &conn{device: d}}, "a", "")
	p.want = &d.expected[0]
	return p
}

func TestTimingLimits(t *testing.T) {
	// played returns one message per second. Message i is late(i) + 1 ms late.
	played := func(seconds int, late func(i int) int64) []delay {
		var out []delay
		for i := range seconds {
			out = append(out, delay{clockAt(float64(i)), millisecond + late(i), anyMessage()})
		}
		return out
	}
	for _, c := range []struct {
		name  string
		waits []delay
		want  string
	}{
		{"one percent late", played(100, func(i int) int64 { return int64(i/99) * 60 * millisecond }), pass},
		{"two percent late", played(100, func(i int) int64 { return int64(i/98) * 60 * millisecond }), fail},
		{"exactly 50 ms", played(100, func(i int) int64 { return 49 * millisecond }), pass},
		{"9 ms drift", played(180, func(i int) int64 { return int64(i/120) * 9 * millisecond }), pass},
		{"11 ms drift", played(180, func(i int) int64 { return int64(i/120) * 11 * millisecond }), fail},
		{"increasingly early", played(180, func(i int) int64 { return int64(i) * -millisecond / 5 }), fail},
	} {
		check := &Check{}
		evaluateTiming(check, c.waits)
		check.setStatus()
		if check.Status != c.want {
			t.Errorf("%s: %s, want %s (%s)", c.name, check.Status, c.want, check.Summary)
		}
	}
}

// The printed share is cut to one decimal, so a failed check never shows 99.0%.
func TestOnTimeShare(t *testing.T) {
	for _, c := range []struct {
		messages, late int
		want           string
	}{
		{10000, 0, "100.0%"},
		{10000, 100, "99.0%"},
		{10000, 104, "98.9%"}, // 98.96
		{1000, 7, "99.3%"},
		{3, 1, "66.6%"},
	} {
		delays := make([]delay, c.messages)
		for i := range delays {
			delays[i].due, delays[i].message = clockAt(float64(i)), anyMessage()
			if i < c.late {
				delays[i].late = 2 * tolerance
			}
		}
		check := &Check{}
		evaluateTiming(check, delays)
		if !strings.Contains(check.Summary, "on time (±50 ms) "+c.want) {
			t.Errorf("%d of %d late: %s, want %s", c.late, c.messages, check.Summary, c.want)
		}
	}
}

func TestPairingRules(t *testing.T) {
	at := func(seconds ...float64) []entry {
		var out []entry
		for i, s := range seconds {
			out = append(out, entry{at: int64(s * 1000), index: int32(i)})
		}
		return out
	}
	for _, c := range []struct {
		name      string
		want, got []entry
		pairs     []int
	}{
		{"all arrived", at(0, 1, 2), at(0.1, 1.1, 2.1), []int{0, 1, 2}},
		{"one lost", at(0, 1, 2, 3), at(0.1, 2.1, 3.1), []int{0, 2, 3}},
		{"one too many", at(0, 1, 2), at(0.1, 0.5, 1.1, 2.1), []int{0, -1, 1, 2}},
		{"burst after a delay", at(0, 1, 2, 3), at(2.5, 2.6, 2.7, 3.1), []int{0, 1, 2, 3}},
		{"early, within the limit", at(0, 1), at(-0.04, 0.96), []int{0, 1}},
		{"too early", at(1), at(0.9), []int{-1}},
		{"too late", at(0), at(10.1), []int{-1}},
		{"late, exactly at the limit", at(0), at(10), []int{0}},
	} {
		if pairs := latest(50, 10000)(c.want, c.got); !slices.Equal(pairs, c.pairs) {
			t.Errorf("%s: %v, want %v", c.name, pairs, c.pairs)
		}
	}

	// On a slow link the delay is longer than the time between two messages. If
	// all arrive, they are paired one to one; if one is lost, the others stay
	// in order.
	if pairs := latest(50, 3000)(at(0, 1, 2, 3), at(2.5, 3.5, 4.5, 5.5)); !slices.Equal(pairs, []int{0, 1, 2, 3}) {
		t.Errorf("slow link: %v", pairs)
	}
	if pairs := latest(50, 3000)(at(0, 1, 2), at(2.5, 2.6)); !slices.Equal(pairs, []int{1, 2}) {
		t.Errorf("slow link with a lost message: %v", pairs)
	}

	for _, c := range []struct {
		name      string
		want, got []entry
		pairs     []int
	}{
		{"before and after", at(0, 8), at(-0.5, 8.4), []int{0, 1}},
		{"first without a pair", at(0, 8), at(7.9), []int{1}},
		{"both close to the second", at(0, 1), at(0.9, 0.95), []int{0, 1}},
		{"no crossing", at(0, 5), at(4.9, 5.2), []int{1, -1}},
		{"too far apart", at(0), at(10.1), []int{-1}},
	} {
		if pairs := nearest(10000)(c.want, c.got); !slices.Equal(pairs, c.pairs) {
			t.Errorf("%s: %v, want %v", c.name, pairs, c.pairs)
		}
	}

	for _, c := range []struct {
		name      string
		want, got []entry
		pairs     []int
	}{
		{"all arrived", at(0, 1, 2), at(0.1, 1.1, 2.1), []int{0, 1, 2}},
		{"two copies", at(0, 6), at(0.1, 0.2, 6.1), []int{0, -1, 1}},
		{"first lost, past the limit", at(0, 6), at(6.1), []int{1}},
		{"first lost, within the limit", at(0, 4), at(4.1), []int{0}},
		{"exactly at the limit", at(0), at(5), []int{0}},
		{"no copy before its original", at(1), at(0.99), []int{-1}},
	} {
		if pairs := inOrder(5000)(c.want, c.got); !slices.Equal(pairs, c.pairs) {
			t.Errorf("%s: %v, want %v", c.name, pairs, c.pairs)
		}
	}
}

func TestTopicFilters(t *testing.T) {
	for _, c := range []struct {
		filter, topic string
		want          bool
	}{
		{"#", "a/b", true}, {"a/#", "a/b/c", true}, {"a/#", "a", true}, {"a/#", "ab", false},
		{"a/+/c", "a/b/c", true}, {"a/+", "a/b/c", false}, {"a/b", "a/b", true}, {"a/b/c", "a/b", false},
	} {
		if got := (&listener{Topics: []string{"x", c.filter}}).subscribes(c.topic); got != c.want {
			t.Errorf("%s matches %s: %v", c.filter, c.topic, got)
		}
	}
}

// A wrong cell in any column of messages.csv is found, except in "len" and
// "strength", which are not checked (§8).
func TestTableColumnsAreChecked(t *testing.T) {
	for _, column := range tableColumns {
		switch column {
		case "frame", "len", "strength", "attack", "affected", "fault":
			continue
		}
		t.Run(column, func(t *testing.T) {
			t.Parallel()
			c := storeScene(cleanScript())
			c.step("store-2#12").line[column] = "17" // this message has a value in every column
			report, failed := audit(t, c.write(t))
			examples := strings.Join(report.Checks[7].Examples, "; ")
			if !slices.Equal(failed, []string{"labels"}) || !strings.Contains(examples, ": differs in column "+column) {
				t.Errorf("caught by %v: %s", failed, examples)
			}
		})
	}
}

// storeWithDates is the clean run with dates in the time column of the source,
// each the given fraction after a whole second.
func storeWithDates(fraction time.Duration) *scene {
	c := storeScene(cleanScript())
	start := time.Date(2026, 3, 5, 8, 0, 0, 0, time.UTC).Add(fraction)
	lines := strings.Split(c.files["store.csv"], "\n")
	for i := 1; i < len(lines); i++ {
		if _, rest, ok := strings.Cut(lines[i], ","); ok {
			at := start.Add(time.Duration(i-1) * time.Second)
			lines[i] = at.Format("02.01.2006 15:04:05.999") + "," + rest
		}
	}
	c.files["store.csv"] = strings.Join(lines, "\n")
	c.replace("run.json", `"unit":"s"`, `"unit":"date","format":"`+dayFirst+`"`)
	c.replace("run.json", `"from_us":100000000,"to_us":120000000`,
		fmt.Sprintf(`"from_us":%d,"to_us":%d`, start.UnixMicro(), start.Add(20*time.Second).UnixMicro()))
	return c
}

// With layout long, the source has one line per value.
func TestSourceWithLongLayout(t *testing.T) {
	t.Parallel()
	c := storeScene(cleanScript())
	lines := strings.Split(strings.TrimSpace(c.files["store.csv"]), "\n")
	titles := strings.Split(lines[0], ",")
	long := "clock,tag,reading\n"
	for _, line := range lines[1:] {
		cells := strings.Split(line, ",")
		for i, cell := range cells[1:] {
			long += cells[0] + "," + titles[i+1] + "," + cell + "\n"
		}
	}
	c.files["store.csv"] = long
	c.replace("run.json", `"layout":"rows"`, `"layout":"long"`)
	c.replace("run.json", `"missing":["-200"]`, `"sensor":"tag","value":"reading","missing":["-200"]`)
	report := expectPass(t, c, labels(0, 0, 0))
	if n := numbers(report, "source")["values"]; n != (40-4)+40+(20-2) {
		t.Errorf("%v values compared, want 94", n)
	}
}

func TestSourceWithDates(t *testing.T) {
	for name, fraction := range map[string]time.Duration{"whole seconds": 0, "fractions": 250 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			report, failed := audit(t, storeWithDates(fraction).write(t))
			if failed != nil {
				t.Errorf("a clean run fails %v", failed)
				logReport(t, report)
			}
		})
	}
	for name, change := range map[string][2]string{
		"wrong value":           {"08:00:04,21.7", "08:00:04,21.9"},
		"date wrong by an hour": {"08:00:04,", "09:00:04,"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := storeWithDates(0)
			c.replace("store.csv", change[0], change[1])
			report, failed := audit(t, c.write(t))
			if !slices.Contains(failed, "source") || report.Checks[0].Status != fail {
				t.Errorf("caught by %v", failed)
				logReport(t, report)
			}
		})
	}
	t.Run("unreadable date", func(t *testing.T) {
		t.Parallel()
		c := storeWithDates(0)
		c.replace("store.csv", "05.03.2026 08:00:04", "2026-03-05 08:00:04")
		report, _ := audit(t, c.write(t))
		source := report.Checks[0]
		want := `not possible: store.csv line 6: cannot read the time with format "` + dayFirst + `"`
		if source.Status != skipped || source.Summary != want {
			t.Errorf("%s: %s", source.Status, source.Summary)
		}
	})
}
