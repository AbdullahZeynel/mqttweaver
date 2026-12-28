// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// expectPass audits a scene, which must pass every check, and compares the
// number of labelled packets.
func expectPass(t *testing.T, c *scene, want map[string]int) *Report {
	t.Helper()
	report, failed := audit(t, c.write(t))
	if failed != nil {
		t.Errorf("fails %v", failed)
		logReport(t, report)
	}
	for _, l := range []string{"attack", "affected", "fault"} {
		if got := numbers(report, "labels")[l]; got != want[l] {
			t.Errorf("%s: %v packets, want %d", l, got, want[l])
		}
	}
	return report
}

// expectFailure audits a scene, which must fail exactly the given checks.
func expectFailure(t *testing.T, c *scene, checks ...string) {
	t.Helper()
	report, failed := audit(t, c.write(t))
	if !slices.Equal(failed, checks) {
		t.Errorf("caught by %v, want %v", failed, checks)
		logReport(t, report)
	}
}

// The packets that the module in storeScene leads to, copies included.
const moduleAttack, moduleAffected = 6, 2

// labels returns the expected number of labelled packets: those of the module
// and the given ones.
func labels(attack, affected, fault int) map[string]int {
	return map[string]int{"attack": moduleAttack + attack, "affected": moduleAffected + affected, "fault": fault}
}

// giveCommand adds a command for a device or for the external machine, and the
// lines in the log of the host that carried it out.
func (c *scene) giveCommand(event int, host, text, as, kind string, from, to float64) {
	c.appendLine("commands.jsonl", `{"at_us":%d,"event":%d,"device":%q,"text":%q,"as":%q,"from":"cli"}`,
		clockAt(from)+100, event, host, text, as)
	log := "devices/" + host + "/log.jsonl"
	if host == "guest" {
		log = "machines/guest/log.jsonl"
	}
	c.appendLine(log, `{"type":"command","at_us":%d,"event":%d,"text":%q,"as":%q,"kind":%q}`,
		clockAt(from), event, text, as, kind)
	c.appendLine(log, `{"type":"command-end","at_us":%d,"event":%d,"text":%q,"as":%q}`,
		clockAt(to), event, text, as)
}

// labelConn sets a label on all packets that a connection has so far.
func (c *scene) labelConn(k *sceneConn, label string) {
	for _, s := range c.steps {
		if s.conn == k {
			s.line[label] = "1"
		}
	}
}

// withExternalMachine adds an attack from 12.3 to 14.3, in which the external
// machine publishes a false value on the topic of store-1.
func withExternalMachine(s *script) *scene {
	c := storeScene(s)
	c.giveCommand(2, "guest", "run guest publisher", "attack", "program", 12.3, 14.3)
	k := c.dial("guest", clockAt(12.4), clockAt(14.2), connectData{client: "guest-1", keepalive: 10, clean: true}, "machine")
	c.labelConn(k, "attack")
	c.publishPackets("guest#1", "guest", k, clockAt(12.6), "store/1/data", `{"temp":99,"hum":1}`, 0, false, "attack", nil)
	return c
}

func TestExternalMachine(t *testing.T) {
	const machinePackets = 5 // CONNECT, CONNACK, DISCONNECT, PUBLISH and its copy
	t.Run("labels", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		s.store1[12].delay, s.store1[12].label = 300, "affected" // due at 13, during the attack
		s.store1[13].delay = 200                                 // late, but below the limit
		expectPass(t, withExternalMachine(s), labels(machinePackets, 2, 0))
	})
	t.Run("late message without a label", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		s.store1[12].delay = 300
		expectFailure(t, withExternalMachine(s), "labels")
	})
	// The messages of store-1 from 13 on and that of store-3 at 16.2 are sent during
	// the attack of the external machine. Those of store-2 are not counted, because
	// it had a command of its own.
	t.Run("timing under a command of another device", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		s.store1[13].delay, s.store1[14].delay = 60, 49
		timing := expectPass(t, withExternalMachine(s), labels(machinePackets, 0, 0)).Checks[2]
		if share, held := timing.Numbers["on_time_under_command_percent"], timing.Numbers["held_up_by_command"]; share != 87.5 || held != 8+2 ||
			!strings.HasSuffix(timing.Summary, " · sent under a command of another device: 8, on time 87.5% · not measured, sent under a command: 2") {
			t.Errorf("%v %% of %v messages on time: %s", share, held, timing.Summary)
		}
	})
	t.Run("packet of the machine without a label", func(t *testing.T) {
		t.Parallel()
		c := withExternalMachine(cleanScript())
		c.step("guest connack").line["attack"] = "0"
		expectFailure(t, c, "labels")
	})
	t.Run("device disconnected by the attack", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		before, after := s.store1[:12], s.store1[13:]
		s.store1 = before // up to the message due at 12
		c := withExternalMachine(s)
		c.connsOf("store-1")[0].to = 0
		c.dropSteps("store-1 disconnect")
		c.appendLine("devices/store-1/log.jsonl",
			`{"type":"withheld","at_us":%d,"group":"air","row":12,"due_us":%d,"reason":"offline"}`,
			clockAt(13)+300, clockAt(13))
		k := c.connect("store-1", clockAt(13.4), 0)
		c.publishWill(clockAt(13.4) + 150)
		c.status("store-1", k, clockAt(13.41), "online", "")
		for _, m := range after {
			c.publish("store-1", k, m)
		}
		expectPass(t, c, labels(machinePackets, 0, 0)) // without a cut, the reconnection has no label
	})
	t.Run("copy later than copyTimeout", func(t *testing.T) {
		t.Parallel()
		c := withExternalMachine(cleanScript())
		c.step("store-1#13 copy").at += 5500 * millisecond
		c.replace("listeners/panel/log.jsonl", `"at_us":1798340014000700,"topic":"store/1/data"`, `"at_us":1798340019500700,"topic":"store/1/data"`)
		expectPass(t, c, labels(machinePackets, 0, 0))
	})
	t.Run("copy lost during the attack", func(t *testing.T) {
		t.Parallel()
		c := withExternalMachine(cleanScript())
		c.dropSteps("store-1#13 copy")
		c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340014000700,"topic":"store/1/data"`)
		report := expectPass(t, c, labels(machinePackets, 0, 0))
		if n := numbers(report, "delivery")["excused_by_command"]; n != 1 {
			t.Errorf("%v losses attributed to the attack, want 1", n)
		}
	})
}

// publishWill lets the broker publish the last will of store-1.
func (c *scene) publishWill(at int64) {
	c.send("store-1 will", at, c.panel, false, publishPacket("store/1/LWT", "offline", 0, 0, false, false),
		map[string]string{"type": "PUBLISH", "topic": "store/1/LWT", "payload": "offline", "qos": "0", "retain": "0", "dup": "0"})
	c.appendLine("listeners/panel/log.jsonl",
		`{"type":"received","at_us":%d,"topic":"store/1/LWT","payload":"offline","qos":0}`, at+50)
}

// A program in the container of a device has the address of the device, but its
// own client name.
func TestProgramInDeviceContainer(t *testing.T) {
	program := connectData{client: "store-1-listen", keepalive: 10, clean: true}
	programScene := func(as, label string) *scene {
		c := storeScene(cleanScript())
		if as != "" {
			c.giveCommand(2, "store-1", "run store-1 listen for=600ms", as, "program", 3.3, 3.9)
		}
		c.labelConn(c.dial("store-1", clockAt(3.4), clockAt(3.8), program, "program"), label)
		return c
	}
	t.Run("attack", func(t *testing.T) {
		t.Parallel()
		expectPass(t, programScene("attack", "attack"), labels(3, 0, 0))
	})
	t.Run("normal", func(t *testing.T) {
		t.Parallel()
		expectPass(t, programScene("normal", ""), labels(0, 0, 0))
	})
	t.Run("copy lost during a normal program", func(t *testing.T) {
		t.Parallel()
		c := programScene("normal", "")
		c.dropSteps("store-1#4 copy")
		c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340004000700,"topic":"store/1/data"`)
		expectFailure(t, c, "delivery")
	})
	// The label is that of the program started last when the connection was
	// opened. Later commands do not change it.
	t.Run("other commands while the connection is open", func(t *testing.T) {
		t.Parallel()
		c := storeScene(cleanScript())
		c.giveCommand(2, "store-1", "run store-1 listen", "attack", "program", 3.3, 9)
		first := c.dial("store-1", clockAt(3.4), clockAt(8.8), program, "program")
		c.giveCommand(3, "store-1", "run store-1 filter as=normal", "normal", "module", 4.3, 8)
		second := c.dial("store-1", clockAt(5.4), clockAt(6), program, "program") // of the first program
		c.giveCommand(4, "store-1", "run store-1 count as=normal", "normal", "program", 6.3, 8)
		c.dial("store-1", clockAt(6.4), clockAt(7), program, "program") // of the second program
		c.send("store-1 listen ping", clockAt(8), first, true, pingreqPacket, map[string]string{"type": "PINGREQ"})
		c.labelConn(first, "attack")
		c.labelConn(second, "attack")
		expectPass(t, c, labels(4+3, 0, 0))
		c.step("store-1 listen ping").line["attack"] = "0" // the class of the last command
		expectFailure(t, c, "labels")
	})
	t.Run("copy to a program", func(t *testing.T) {
		t.Parallel()
		c := programScene("attack", "")
		k := c.conns[len(c.conns)-1]
		c.send("listen subscribe", clockAt(3.45), k, true, subscribePacket(1, "store/#", 0),
			map[string]string{"type": "SUBSCRIBE", "id": "1"})
		c.send("listen suback", clockAt(3.46), k, false, subackPacket(1, 0),
			map[string]string{"type": "SUBACK", "id": "1"})
		c.send("listen copy", clockAt(3.47), k, false, publishPacket("store/1/LWT", "online", 0, 0, true, false),
			map[string]string{"type": "PUBLISH", "topic": "store/1/LWT", "payload": "online", "qos": "0", "retain": "1", "dup": "0"})
		c.labelConn(k, "attack")
		expectPass(t, c, labels(6, 0, 0)) // rule 1 applies, although the original has no label
	})
	t.Run("connection after the end of the command", func(t *testing.T) {
		t.Parallel()
		c := programScene("attack", "attack")
		c.labelConn(c.dial("store-1", clockAt(6.4), clockAt(6.8), program, "program"), "attack")
		expectFailure(t, c, "identity")
	})
	t.Run("connection without a command", func(t *testing.T) {
		t.Parallel()
		report, failed := audit(t, programScene("", "").write(t))
		if len(failed) == 0 || failed[0] != "identity" {
			t.Errorf("caught by %v, want identity first", failed)
			logReport(t, report)
		}
	})
}

// withCut cuts the link of a device for three seconds.
func withCut(s *script, device string, at float64, as string) *scene {
	c := storeScene(s)
	c.giveCommand(2, device, "cut "+device+" for=3s", as, "", at, at+3)
	return c
}

// The link of store-1 is cut from 10.2 to 13.2 and the connection survives. TCP
// retransmits the messages of this time afterwards.
func TestCutConnectionSurvives(t *testing.T) {
	delayed := func(as, label string) (*script, func() *scene) {
		s := cleanScript()
		for i, wait := range map[int]float64{10: 2600, 11: 1600, 12: 600} {
			s.store1[i].delay, s.store1[i].label = wait, label
		}
		return s, func() *scene {
			c := withCut(s, "store-1", 10.2, as)
			c.dropSteps("store-1 ping", "store-1 pong")
			return c
		}
	}
	for as, label := range map[string]string{"fault": "fault", "attack": "affected"} {
		t.Run(as, func(t *testing.T) {
			t.Parallel()
			s, scene := delayed(as, label)
			s.store1[13].delay = 100 // after the cut, below the limit for a label
			want := labels(0, 0, 0)
			want[label] += 6
			report := expectPass(t, scene(), want)
			if n := numbers(report, "timing")["messages"]; n != 30-4 {
				t.Errorf("%v messages timed, want the 26 without a delay", n)
			}
		})
	}
	t.Run("late within a minute after the cut", func(t *testing.T) {
		t.Parallel()
		s, scene := delayed("fault", "fault")
		// Due at 18, also within attackTail of the attack on store-2. Fault has
		// precedence.
		s.store1[17].delay, s.store1[17].label = 300, "fault"
		expectPass(t, scene(), labels(0, 0, 8))
	})
	t.Run("delay longer than matchWindow", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		for i := 5; i <= 14; i++ { // due from 5 to 15, all sent shortly before 16
			s.store1[i].delay, s.store1[i].label = 1000*(15.9-s.store1[i].due)+float64(i), "fault"
		}
		c := storeScene(s)
		c.giveCommand(2, "store-1", "cut store-1 for=11s", "fault", "", 4.5, 15.5)
		c.dropSteps("store-1 ping", "store-1 pong")
		expectPass(t, c, labels(0, 0, 20))
	})
	t.Run("message lost after the cut", func(t *testing.T) {
		t.Parallel()
		_, scene := delayed("fault", "fault")
		c := scene()
		c.dropSteps("store-1#17", "store-1#17 copy")
		c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340018000700`)
		expectFailure(t, c, "expected", "log")
	})
	t.Run("wrong value during the cut", func(t *testing.T) {
		t.Parallel()
		s, scene := delayed("fault", "fault")
		s.store1[11].payload = `{"temp":29.9,"hum":43}`
		expectFailure(t, scene(), "expected", "labels")
	})
	t.Run("no reconnection", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		s.store1 = s.store1[:17] // up to the message due at 17
		c := storeScene(s)
		c.giveCommand(2, "store-1", "cut store-1 for=1s", "fault", "", 17.5, 18.5)
		c.connsOf("store-1")[0].to = 0
		c.dropSteps("store-1 disconnect")
		c.appendLine("devices/store-1/log.jsonl",
			`{"type":"withheld","at_us":%d,"group":"air","row":17,"due_us":%d,"reason":"offline"}`,
			clockAt(18)+300, clockAt(18))
		c.appendLine("devices/store-1/log.jsonl",
			`{"type":"withheld","at_us":%d,"group":"air","row":18,"due_us":%d,"reason":"offline"}`,
			clockAt(19)+300, clockAt(19))
		expectPass(t, c, labels(0, 0, 0))
	})
}

// The link of store-1 is cut from 10.2 to 11.7. The message of 11 stays in the
// kernel, which sends it after the cut, on a connection that the broker has
// closed in the meantime. The broker answers with a reset and never reads the
// message.
func TestMessageAfterBrokerClose(t *testing.T) {
	log, panelLog := "devices/store-1/log.jsonl", "listeners/panel/log.jsonl"
	// cutScene gets the moments at which the old message is sent and at which
	// the device reconnects.
	cutScene := func(sentAt, reconnectedAt float64) (*scene, *sceneConn) {
		s := cleanScript()
		before, after := s.store1[:10], s.store1[11:]
		if reconnectedAt > 12 { // the message of 12 is lost on the old connection, too
			after = after[1:]
		}
		s.store1 = before
		c := storeScene(s)
		c.giveCommand(2, "store-1", "cut store-1 for=1500ms", "fault", "", 10.2, 11.7)
		old := c.connsOf("store-1")[0]
		old.to = 0
		c.dropSteps("store-1 disconnect", "store-1 ping", "store-1 pong")
		c.publish("store-1", old,
			publication{due: 11, row: 10, payload: `{"temp":21.9,"hum":43}`, label: "fault", delay: (sentAt - 11) * 1000})
		c.dropSteps("store-1#10 copy")
		c.removeLine(panelLog, fmt.Sprintf(`"at_us":%d,`, clockAt(sentAt)+700))
		// In the log, the message is on time.
		c.replace(log, fmt.Sprintf(`"at_us":%d`, clockAt(sentAt)+300), fmt.Sprintf(`"at_us":%d`, clockAt(11)+300))
		if reconnectedAt > 12 {
			c.appendLine(log,
				`{"type":"message","at_us":%d,"conn":1,"group":"air","row":11,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.9,\"hum\":43}","cause":"reading"}`,
				clockAt(12)+300, clockAt(12))
		}
		k := c.connect("store-1", clockAt(reconnectedAt), clockAt(19.7))
		c.labelConn(k, "fault")
		c.steps[len(c.steps)-1].line["fault"] = "0" // DISCONNECT
		c.status("store-1", k, clockAt(reconnectedAt+0.01), "online", "fault")
		c.publishWill(clockAt(11.3) + 150)
		for _, m := range after {
			c.publish("store-1", k, m)
		}
		c.send("store-1 ping", clockAt(19.6), k, true, pingreqPacket, map[string]string{"type": "PINGREQ"})
		return c, old
	}
	expectLoss := func(t *testing.T, c *scene, want map[string]int, messages int) {
		t.Helper()
		report := expectPass(t, c, want)
		if n := numbers(report, "delivery"); n["excused_by_command"] != 1 || n["lost"] != 0 || n["after_close"] != 0 {
			t.Errorf("%v copies lost to the cut, want 1 (%v)", n["excused_by_command"], n)
		}
		if n := numbers(report, "log")["lost_to_command"]; n != messages {
			t.Errorf("%v messages never sent, want %d", n, messages)
		}
	}
	for name, flag := range map[string]float64{"FIN": fin, "RST": rst} {
		t.Run("broker sends "+name, func(t *testing.T) {
			t.Parallel()
			c, old := cutScene(11.9, 11.8)
			c.closeFromBroker(old, 11.3, flag)
			c.closeFromBroker(old, 11.6, flag) // retransmission
			c.closeFromBroker(old, 11.9007, rst)
			expectLoss(t, c, labels(0, 0, 1+2+2), 0) // the copy belongs to the next message, which has the same text
		})
	}
	t.Run("old message before the reconnection", func(t *testing.T) {
		t.Parallel()
		c, old := cutScene(11.9, 11.95)
		c.closeFromBroker(old, 11.3, fin)
		c.closeFromBroker(old, 11.9007, rst)
		expectLoss(t, c, labels(0, 0, 1+2+2), 0)
	})
	t.Run("old message after the next one", func(t *testing.T) {
		t.Parallel()
		c, old := cutScene(12.3, 11.8)
		c.closeFromBroker(old, 11.3, fin)
		c.closeFromBroker(old, 12.3007, rst)
		expectLoss(t, c, labels(0, 0, 1+2+2), 0)
	})
	t.Run("late reconnection", func(t *testing.T) {
		t.Parallel()
		c, old := cutScene(12.3, 12.5)
		c.closeFromBroker(old, 11.3, fin)
		c.closeFromBroker(old, 12.3007, rst)
		expectLoss(t, c, labels(0, 0, 1+2+2), 1)
	})
	t.Run("not closed before the message", func(t *testing.T) {
		t.Parallel()
		c, old := cutScene(11.9, 11.8)
		c.closeFromBroker(old, 11.9007, rst)
		c.step("store-1#11 copy").line["fault"] = "1" // it is matched with the old message
		expectFailure(t, c, "delivery")
	})
	t.Run("closed without a cut", func(t *testing.T) { // store-2 uses QoS 1
		t.Parallel()
		c := storeScene(cleanScript())
		c.dropSteps("store-2#19 ack", "store-2#19 copy", "store-2#19 copy ack")
		c.removeLine(panelLog, fmt.Sprintf(`"at_us":%d,`, clockAt(19)+700), `"topic":"store/2"`)
		k := c.connsOf("store-2")[0]
		c.closeFromBroker(k, 18.9, fin)
		report := expectPass(t, c, labels(0, 0, 0))
		if n := numbers(report, "delivery"); n["after_close"] != 2 || n["excused_by_command"] != 0 ||
			!strings.Contains(report.Checks[4].Summary, "the broker had closed: 2") {
			t.Errorf("no acknowledgement and no copy, but: %s", report.Checks[4].Summary)
		}
		c.closeFromBroker(k, 19.1, fin)
		c.steps = slices.DeleteFunc(c.steps, func(s *step) bool { return s.flags != 0 && s.at < clockAt(19) })
		expectFailure(t, c, "delivery") // closed after the message
	})
}

// A message sent after the broker closed the connection matches the oldest open
// line of that connection, unless a retransmission on a new connection does.
func TestMatchAfterBrokerClose(t *testing.T) {
	r, d := &run{}, &device{host: host{Name: "a"}}
	closed := &conn{logNumber: 2, closed: 5, role: "device", name: "a", device: d}
	open := &conn{logNumber: 3, role: "device", name: "a", device: d}
	logLine := func(conn int32, at float64) line {
		return line{Type: "message", Conn: conn, At: clockAt(at), Due: clockAt(at), Topic: "a", Payload: "20"}
	}
	publish := func(k *conn, frame uint32, at float64, dup bool) *outgoing {
		head := byte(qos1)
		if dup {
			head |= duplicate
		}
		return r.publish(packet{head: head, id: 1, conn: k, frame: frame, at: clockAt(at)}, "a", "20")
	}

	// The first line is of an earlier connection.
	r.writeLog(d, logLine(1, 90), logLine(2, 100), logLine(2, 101))
	late := publish(closed, 10, 110, false)
	d.matchLog()
	if late.row != d.log.at(1) || late.resent {
		t.Errorf("the late message is matched with the line at %d", (late.row.At-clockAt(0))/second)
	}

	// The client retransmits it on the new connection. The line belongs to the
	// retransmission, whichever is captured first.
	for _, frame := range []uint32{9, 11} {
		d.published = list[outgoing]{}
		r.writeLog(d, logLine(2, 100))
		var late, dup *outgoing
		if frame < 10 {
			dup = publish(open, frame, 100+float64(frame), true)
		}
		late = publish(closed, 10, 110, false)
		if frame > 10 {
			dup = publish(open, frame, 100+float64(frame), true)
		}
		d.matchLog()
		if line := d.log.at(0); line.packet != dup || dup.resent || !late.resent || late.row != line {
			t.Errorf("the line is not matched with the retransmission in frame %d", frame)
		}
	}

	// Packet identifiers are per connection: an acknowledgement on the new one
	// does not belong to a message on the old one.
	r.packets = list[packet]{}
	fresh := publish(open, 9, 109, false)
	late = publish(closed, 10, 110, false)
	r.packets.add(packet{head: typePuback << 4, id: 1, conn: open, frame: 11})
	r.matchAcks()
	if !fresh.acked || late.acked {
		t.Errorf("acknowledged: new message %v, old message %v", fresh.acked, late.acked)
	}

	// The loss is attributed to the cut only if the connection did not survive
	// it.
	cut := &command{Device: "a", verb: "cut", As: "fault", At: clockAt(60), end: clockAt(70), restored: clockAt(70)}
	d.cuts = []*command{cut}
	for after, lost := range map[float64]bool{69: true, 71: false} {
		closed.lastUse = clockAt(after)
		if got := r.lostToCommand(d, late); got != lost {
			t.Errorf("last packet at %v: lost to the cut %v, want %v", after, got, lost)
		}
	}

	// Two seconds after the old message, the device sends another one with the
	// same text. If the broker had closed the old connection, the copy belongs
	// to the new message, otherwise to the old one (§7, rule 3).
	for frame, want := range map[uint32]label{5: clean, 0: fault} {
		r.packets = list[packet]{}
		closed.closed = frame
		late, next := publish(closed, 10, 70.5, false), publish(open, 20, 72.5, false)
		late.row, next.row = r.row(logLine(2, 65)), r.row(logLine(3, 72.5))
		repeat := r.packets.add(packet{
			content: next.content, head: typePublish << 4,
			conn: &conn{role: "listener", name: "panel"}, frame: 21, at: next.at + 100,
		})
		r.Listeners = []*listener{{host: host{Name: "panel"}}}
		r.matchCopies()
		if got := r.label(repeat); got != want || r.label(late.packet) != fault || r.label(next.packet) != clean {
			t.Errorf("closed in frame %d: old message %v, new one %v, copy %v, want %v",
				frame, r.label(late.packet), r.label(next.packet), got, want)
		}
	}
}

// With a connection per message there is no reconnection to label. The
// handshake has a label if the message is late.
func TestCutPerMessageConnection(t *testing.T) {
	t.Run("no message during the cut", func(t *testing.T) {
		t.Parallel()
		expectPass(t, withCut(cleanScript(), "store-3", 7, "fault"), labels(0, 0, 0)) // the next is due at 11.2
	})
	t.Run("message delayed by the cut", func(t *testing.T) {
		t.Parallel()
		s := cleanScript()
		s.store3[2].delay, s.store3[2].label = 2500, "fault" // due at 11.2
		c := withCut(s, "store-3", 10.5, "fault")
		k := c.connsOf("store-3")[2]
		k.from = clockAt(13.6) // the connection is opened after the cut, too
		for _, s := range c.steps {
			if s.conn == k && (s.name == "store-3 connect" || s.name == "store-3 connack") {
				s.at += k.from - clockAt(11.2) - 100
				s.line["fault"] = "1"
			}
		}
		c.replace("devices/store-3/log.jsonl",
			fmt.Sprintf(`"at_us":%d,"conn":3`, clockAt(11.2)+350), fmt.Sprintf(`"at_us":%d,"conn":3`, k.from+250))
		expectPass(t, c, labels(0, 0, 4))
	})
}

// The connection of store-1 does not survive the cut. One message is lost on
// the dead connection, two readings are withheld, and the broker publishes the
// will.
func TestCutWithReconnect(t *testing.T) {
	t.Parallel()
	s := cleanScript()
	before, after := s.store1[:10], s.store1[13:]
	s.store1 = before
	c := withCut(s, "store-1", 10.2, "fault")
	log := "devices/store-1/log.jsonl"
	c.connsOf("store-1")[0].to = 0
	c.dropSteps("store-1 disconnect", "store-1 ping", "store-1 pong")
	c.appendLine(log,
		`{"type":"message","at_us":%d,"conn":1,"group":"air","row":10,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.9,\"hum\":43}","cause":"reading"}`,
		clockAt(11)+300, clockAt(11))
	c.appendLine(log, `{"type":"withheld","at_us":%d,"group":"air","row":11,"due_us":%d,"reason":"offline","event":2}`,
		clockAt(12)+300, clockAt(12))
	c.appendLine(log, `{"type":"withheld","at_us":%d,"group":"air","row":12,"due_us":%d,"reason":"offline"}`, // event is optional
		clockAt(13)+300, clockAt(13))

	// The first attempt gets no answer, the second one succeeds.
	failed := c.openConn("store-1", clockAt(13.3), gateways["store-1"].connect, "device")
	c.appendLine(log, `{"type":"connect-failed","at_us":%d,"local":"10.77.0.11:%d","reason":"timeout"}`,
		clockAt(13.35), failed.port)
	k := c.connect("store-1", clockAt(13.4), clockAt(19.7))
	c.labelConn(failed, "fault")
	c.labelConn(k, "fault")
	c.steps[len(c.steps)-1].line["fault"] = "0" // DISCONNECT is not part of the reconnection
	c.status("store-1", k, clockAt(13.41), "online", "fault")
	c.publishWill(clockAt(13.4) + 150)
	for _, m := range after {
		c.publish("store-1", k, m)
	}
	c.send("store-1 ping", clockAt(19.6), k, true, pingreqPacket, map[string]string{"type": "PINGREQ"})

	want := labels(0, 0, 1+2+2)
	report := expectPass(t, c, want)
	if n := numbers(report, "log")["lost_to_command"]; n != 1 {
		t.Errorf("%v messages lost to the cut, want 1", n)
	}
	c.step("store-1 ping").line["fault"] = "1"
	expectFailure(t, c, "labels")
	c.step("store-1 ping").line["fault"] = "0"
	c.connect("store-1", clockAt(19.75), clockAt(19.8)) // not caused by the cut
	expectFailure(t, c, "settings")
	c.removeLine(log, "connect-failed")
	expectFailure(t, c, "settings", "log")
}

func TestAcknowledgements(t *testing.T) {
	r, k := &run{}, &conn{role: "device", name: "a", device: &device{host: host{Name: "a"}}}
	answer := func(kind byte, up bool, id uint16) { r.packets.add(packet{conn: k, head: kind << 4, up: up, id: id}) }
	publish := func(head byte, id uint16, payload string) *outgoing {
		return r.publish(packet{conn: k, head: head, id: id}, "", payload)
	}
	first := publish(qos1, 1, "20")
	exactlyOnce := publish(qos2, 2, "21")
	answer(typePubrec, false, 2)
	unanswered := publish(qos1, 3, "22")
	answer(typePuback, true, 3) // from the device, not from the broker
	publish(qos1|duplicate, 1, "20")
	answer(typePuback, false, 1)
	r.matchAcks()
	if !first.acked || exactlyOnce.acked || unanswered.acked {
		t.Errorf("acknowledged: %v %v %v, want only the first", first.acked, exactlyOnce.acked, unanswered.acked)
	}
	answer(typePubcomp, false, 2)
	if r.matchAcks(); !exactlyOnce.acked {
		t.Error("PUBCOMP does not acknowledge a QoS 2 message")
	}
}

func TestPubackLostInCut(t *testing.T) {
	t.Parallel()
	c := withCut(cleanScript(), "store-2", 5.0006, "fault")
	c.dropSteps("store-2#5 ack")
	report := expectPass(t, c, labels(0, 0, 0))
	if n := numbers(report, "delivery")["excused_by_command"]; n != 1 {
		t.Errorf("%v losses attributed to the cut, want 1", n)
	}
}

// The device retransmits an unacknowledged message after the reconnection. The
// first attempt reached the broker in the first case, but not in the second.
func TestRetransmissionAfterReconnect(t *testing.T) {
	t.Parallel()
	for _, start := range []float64{5.0006, 4.9} {
		s := cleanScript()
		before, after := s.store2[:4], s.store2[4:]
		s.store2 = before // up to the message due at 5
		c := storeScene(s)
		c.giveCommand(2, "store-2", "cut store-2 for=1s", "fault", "", start, start+1)
		c.connsOf("store-2")[0].to = 0
		c.dropSteps("store-2 disconnect", "store-2#5 ack")
		id := c.packetIDs["store-2"]
		number, payload := strconv.Itoa(id), `{"temp":20.2,"hum":51}`
		k := c.connect("store-2", clockAt(6.5), 0)
		c.labelConn(k, "fault")
		columns := func(more map[string]string) map[string]string {
			line := map[string]string{
				"type": "PUBLISH", "topic": "store/2", "payload": payload,
				"qos": "1", "retain": "0", "fault": "1",
			}
			for column, v := range more {
				line[column] = v
			}
			return line
		}
		c.send("store-2#5 repeat", clockAt(6.51), k, true, publishPacket("store/2", payload, 1, id, false, true),
			columns(map[string]string{
				"dup": "1", "id": number, "group": "air", "row": "5", "cause": "reading",
				"due": "5.000000", "late_ms": "1510.000",
			}))
		c.send("store-2#5 repeat ack", clockAt(6.51)+100, k, false, pubackPacket(id),
			map[string]string{"type": "PUBACK", "id": number})
		c.send("store-2#5 repeat copy", clockAt(6.51)+150, c.panel, false, publishPacket("store/2", payload, 1, 99, false, false),
			columns(map[string]string{"dup": "0", "id": "99"}))
		c.appendLine("listeners/panel/log.jsonl", `{"type":"received","at_us":%d,"topic":"store/2","payload":%q,"qos":1}`,
			clockAt(6.51)+200, payload)
		for _, m := range after {
			c.publish("store-2", k, m)
		}
		if start < 5 { // the first attempt was lost, so the retransmission is matched with the log line
			c.dropSteps("store-2#5", "store-2#5 copy", "store-2#5 copy ack")
			c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340005000700,"topic":"store/2"`)
		}
		report := expectPass(t, c, labels(0, 0, 2+2))
		if lost, touched := numbers(report, "log")["lost_to_command"], numbers(report, "expected")["touched_by_command"]; lost != 0 || touched != 2 {
			t.Errorf("%v messages lost and %v touched by a command, want 0 and the module's 2", lost, touched)
		}
	}
}

// The panel subscribes after store-1 has published its status, and gets the
// retained message.
func TestRetainedMessageOnSubscribe(t *testing.T) {
	t.Parallel()
	c := storeScene(cleanScript())
	c.panel.from = clockAt(-1.5)
	for _, name := range []string{"panel connect", "panel connack", "panel subscribe", "panel suback"} {
		c.step(name).at += 3*second/2 + 100
	}
	late := c.step("store-1 online copy")
	late.at = clockAt(-1.2)
	late.data = publishPacket("store/1/LWT", "online", 0, 0, true, false)
	late.line["retain"] = "1"
	c.replace("listeners/panel/log.jsonl", `"at_us":1798339998100200`, `"at_us":1798339998800100`)
	expectPass(t, c, labels(0, 0, 0))

	// Without that copy nothing is missing, because the panel was not
	// subscribed.
	c.dropSteps("store-1 online copy")
	c.removeLine("listeners/panel/log.jsonl", "online")
	expectPass(t, c, labels(0, 0, 0))
}

// The external machine publishes the same text as store-1, whose own copy was
// lost. The next copy belongs to store-1, unless its message is older than
// copyTimeout.
func TestCopyTimeout(t *testing.T) {
	t.Parallel()
	replay := func(at float64) *scene {
		c := storeScene(cleanScript())
		c.giveCommand(2, "guest", "run guest replay", "attack", "program", 0.5, 12)
		k := c.dial("guest", clockAt(0.6), clockAt(11), connectData{client: "guest-1", keepalive: 60, clean: true}, "machine")
		c.labelConn(k, "attack")
		c.publishPackets("guest#1", "guest", k, clockAt(at), "store/1/data", `{"temp":21.6}`, 0, false, "attack", nil)
		c.dropSteps("store-1#2 copy") // the message of 2
		c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340002000700`)
		return c
	}
	expectPass(t, replay(7.5), labels(3+2, 0, 0))

	c := replay(5.5)
	c.step("guest#1 copy").line["attack"] = "0"
	expectPass(t, c, labels(3+1, 0, 0))
}

// "set every=" repeats the last reading. The repeats have the class of the
// command and do not replace the message of the reading.
func TestSetEvery(t *testing.T) {
	repeat := func(as, label string) *scene {
		c := storeScene(cleanScript())
		c.giveCommand(2, "store-1", "set store-1 every=200ms for=500ms", as, "", 3.2, 3.7)
		for i, due := range []float64{3.3, 3.5} {
			c.appendLine("devices/store-1/log.jsonl",
				`{"type":"message","at_us":%d,"conn":1,"group":"air","row":3,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.6,\"hum\":40}","cause":"repeat","event":2,"effect":"repeated"}`,
				clockAt(due)+300, clockAt(due))
			c.publishPackets(fmt.Sprintf("store-1#3 repeat %d", i), "store-1", c.connsOf("store-1")[0], clockAt(due)+500,
				"store/1/data", `{"temp":21.6,"hum":40}`, 0, false, label, map[string]string{
					"group": "air", "row": "3", "cause": "repeat", "due": fmt.Sprint(due), "late_ms": "0.500",
					"event": "2", "effect": "repeated",
				})
		}
		return c
	}
	t.Run("normal", func(t *testing.T) {
		t.Parallel()
		expectPass(t, repeat("normal", ""), labels(0, 0, 0))
	})
	t.Run("attack", func(t *testing.T) {
		t.Parallel()
		expectPass(t, repeat("attack", "attack"), labels(4, 0, 0))
	})
	// The command withholds the reading of 4. A late repeat with the same text
	// and without an event must not be matched with it.
	t.Run("repeat without an event", func(t *testing.T) {
		t.Parallel()
		log := "devices/store-1/log.jsonl"
		c := storeScene(cleanScript())
		c.giveCommand(2, "store-1", "set store-1 every=5s for=1500ms", "normal", "", 3.8, 5.3)
		c.dropSteps("store-1#4", "store-1#4 copy", "store-1#5", "store-1#5 copy")
		for _, row := range []int{4, 5} {
			c.removeLine(log, `"cause":"reading"`, fmt.Sprintf(`"row":%d,`, row))
			c.removeLine("listeners/panel/log.jsonl", fmt.Sprintf(`"at_us":179834000%d000700`, row))
			c.appendLine(log,
				`{"type":"withheld","at_us":%d,"group":"air","row":%d,"due_us":%d,"reason":"set","event":2}`,
				clockAt(float64(row))+300, row, clockAt(float64(row)))
		}
		expectPass(t, c, labels(0, 0, 0))

		c.appendLine(log,
			`{"type":"message","at_us":%d,"conn":1,"group":"air","row":4,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.7,\"hum\":41}","cause":"repeat"}`,
			clockAt(6.4)+300, clockAt(6.4))
		c.publishPackets("store-1#4 repeat", "store-1", c.connsOf("store-1")[0], clockAt(6.4)+500,
			"store/1/data", `{"temp":21.7,"hum":41}`, 0, false, "",
			map[string]string{"group": "air", "row": "4", "cause": "repeat", "due": "6.4", "late_ms": "0.500"})
		expectFailure(t, c, "expected", "labels")
	})
	// The beats do not coincide with the readings, so each reading waits for
	// the next beat and keeps its planned moment. The command is normal, so
	// there is no event in the log. Another device is under attack at the same
	// time.
	log := "devices/store-1/log.jsonl"
	offBeat := func(beats map[int]float64) *scene { // beats: row -> the beat in the log
		s := cleanScript()
		waits := map[int]float64{4: 700, 5: 1200, 6: 700} // in milliseconds, until 4.7, 6.2 and 7.7
		for row, wait := range waits {
			s.store1[row].delay = wait
		}
		c := storeScene(s)
		replaceInRow := func(row int, old, new string) {
			for i, line := range c.lines[log] {
				if strings.Contains(line, fmt.Sprintf(`"row":%d,`, row)) {
					c.lines[log][i] = strings.Replace(line, old, new, 1)
				}
			}
		}
		for row := range waits {
			replaceInRow(row, `"cause":"reading"`, `"cause":"tick"`)
			c.step(fmt.Sprintf("store-1#%d", row)).line["cause"] = "tick"
		}
		for row, beat := range beats {
			replaceInRow(row, `"cause":`, fmt.Sprintf(`"beat_us":%d,"cause":`, clockAt(beat)))
		}
		c.giveCommand(2, "store-1", "set store-1 every=1500ms for=4550ms", "normal", "", 3.2, 7.75)
		c.giveCommand(3, "store-3", "run store-3 delay", "attack", "module", 3.5, 8.2)
		return c
	}
	t.Run("beats between the readings", func(t *testing.T) {
		t.Parallel()
		report := expectPass(t, offBeat(map[int]float64{4: 4.7, 5: 6.2, 6: 7.7}), labels(0, 0, 0))
		if n := numbers(report, "timing")["messages"]; n != 30-3 {
			t.Errorf("%v messages timed, want the 27 that did not wait for a beat", n)
		}
	})
	t.Run("log without beats", func(t *testing.T) { // the delay counts from the reading
		t.Parallel()
		c := offBeat(nil)
		for _, name := range []string{"store-1#4", "store-1#5", "store-1#6"} {
			c.step(name).line["affected"], c.step(name + " copy").line["affected"] = "1", "1"
		}
		expectPass(t, c, labels(0, 6, 0))
	})
	for name, beats := range map[string]map[int]float64{ // the beats are at 3.2, 4.7, 6.2 and 7.7
		"not at a beat":       {4: 4.7, 5: 6, 6: 7.7},
		"beat after sending":  {4: 4.7, 5: 7.7, 6: 7.7}, // row 5 was sent at 6.2
		"beat before the set": {2: 1.7, 4: 4.7, 5: 6.2, 6: 7.7},
		"beat after its end":  {4: 4.7, 5: 6.2, 6: 7.7, 9: 9.2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			report, failed := audit(t, offBeat(beats).write(t))
			if examples := report.Checks[6].Examples; !slices.Equal(failed, []string{"log"}) ||
				len(examples) != 1 || !strings.Contains(examples[0], "beat") {
				t.Errorf("caught by %v: %v", failed, examples)
			}
		})
	}
	t.Run("repeats without the original message", func(t *testing.T) {
		t.Parallel()
		c := repeat("normal", "")
		c.dropSteps("store-1#3", "store-1#3 copy")
		c.removeLine("devices/store-1/log.jsonl", `"row":3`, `"cause":"reading"`)
		c.removeLine("listeners/panel/log.jsonl", `"at_us":1798340003000700`)
		expectFailure(t, c, "expected")
	})
}

// A module may send a message twice. The first one would have been sent without
// the module, the second one is an effect of it.
func TestModuleDuplicatesMessage(t *testing.T) {
	log := "devices/store-1/log.jsonl"
	duplicate := func(event string) *scene {
		c := storeScene(cleanScript())
		c.giveCommand(2, "store-1", "run store-1 copy for=500ms", "attack", "module", 3.7, 4.2)
		c.appendLine(log,
			`{"type":"message","at_us":%d,"conn":1,"group":"air","row":4,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.7,\"hum\":41}","cause":"reading"%s}`,
			clockAt(4)+600, clockAt(4), event)
		label, line := "", map[string]string{"group": "air", "row": "4", "cause": "reading", "due": "4", "late_ms": "0.800"}
		if event != "" {
			label, line["event"], line["effect"] = "attack", "2", "added"
		}
		c.publishPackets("store-1#4 repeat", "store-1", c.connsOf("store-1")[0], clockAt(4)+800,
			"store/1/data", `{"temp":21.7,"hum":41}`, 0, false, label, line)
		return c
	}
	t.Run("event on the second", func(t *testing.T) {
		t.Parallel()
		expectPass(t, duplicate(`,"event":2,"effect":"added"`), labels(2, 0, 0))
	})
	t.Run("event on both", func(t *testing.T) {
		t.Parallel()
		c := duplicate(`,"event":2,"effect":"added"`)
		for i, line := range c.lines[log] {
			if strings.Contains(line, `"row":4,`) && !strings.Contains(line, `"event"`) {
				c.lines[log][i] = strings.Replace(line, `"cause":"reading"`, `"cause":"reading","event":2,"effect":"added"`, 1)
			}
		}
		line := c.step("store-1#4").line
		line["event"], line["effect"], line["attack"], c.step("store-1#4 copy").line["attack"] = "2", "added", "1", "1"
		expectFailure(t, c, "labels")
	})
	t.Run("no event", func(t *testing.T) {
		t.Parallel()
		expectFailure(t, duplicate(""), "expected", "labels")
	})
}

// If a module drops a reading, a gateway with a timer sends the previous one.
// The message has the value of its reading, but not that of the original.
func TestModuleDropsReading(t *testing.T) {
	t.Parallel()
	s := cleanScript()
	s.store3[2].row, s.store3[2].payload, s.store3[2].original, s.store3[2].label = 8, `{"light":319}`, `{"light":320}`, "attack"
	c := storeScene(s)
	c.giveCommand(2, "store-3", "run store-3 drop", "attack", "module", 10.5, 12)
	c.replace("devices/store-3/log.jsonl", `"original":"{\"light\":320}"`,
		`"original":"{\"light\":320}","event":2,"effect":"changed","changed":["light"],"module":"drop"`)
	line := c.step("store-3#8").line
	line["event"], line["effect"], line["changed"], line["module"] = "2", "changed", "light", "drop"
	report := expectPass(t, c, labels(2, 0, 0))
	if n := numbers(report, "expected")["touched_by_command"]; n != 3 {
		t.Errorf("%v messages touched by a command, want 3", n)
	}
}

// If the previous reading has the same value, the message is the expected one and
// has no event. Only its row tells that the newest reading was lost.
func TestPreviousReadingWithSameValue(t *testing.T) {
	same := func(row int) *scene { // row: the reading of the message at 11.2 in the log
		s := cleanScript()
		s.store3[2].row, s.store3[2].payload = row, `{"light":319}`
		c := storeScene(s)
		c.replace("store.csv", "111,21.9,43,20.3,51,320", "111,21.9,43,20.3,51,319")
		c.replace("devices/store-3/source.jsonl", `["lux","320"]`, `["lux","319"]`)
		return c
	}
	t.Run("dropped by a module", func(t *testing.T) {
		t.Parallel()
		c := same(8)
		c.giveCommand(2, "store-3", "run store-3 drop", "attack", "module", 10.5, 12)
		expectPass(t, c, labels(0, 0, 0))
	})
	t.Run("lost in a pause", func(t *testing.T) {
		t.Parallel()
		c := same(8)
		c.giveCommand(2, "store-3", "pause store-3 for=600ms", "fault", "", 10.5, 11.1)
		expectPass(t, c, labels(0, 0, 0))
	})
	t.Run("no command", func(t *testing.T) {
		t.Parallel()
		expectFailure(t, same(8), "log")
	})
	t.Run("reading with another value", func(t *testing.T) {
		t.Parallel()
		c := same(7)
		c.giveCommand(2, "store-3", "run store-3 drop", "attack", "module", 10.5, 12)
		expectFailure(t, c, "log")
	})
}

// During a "set", the message of a gateway with a timer waits for the next beat. If
// a newer reading arrives before the beat, the message is withheld and the beat
// sends the newer reading (§4).
func TestSetOnGatewayWithTimer(t *testing.T) {
	type message struct {
		at, due float64
		row     int
		light   string
		cause   string
		more    string // the rest of the log line
	}
	scene := func(from float64, messages ...message) *scene {
		s := cleanScript()
		s.store3 = slices.Delete(s.store3, 1, 2) // the timer message planned at 6.2
		c := storeScene(s)
		c.giveCommand(2, "store-3", "set store-3 every=1500ms", "normal", "", from, 9)
		for _, m := range messages {
			payload := fmt.Sprintf(`{"light":%s}`, m.light)
			k := c.connect("store-3", clockAt(m.at)+100, clockAt(m.at)+5000)
			c.appendLine("devices/store-3/log.jsonl",
				`{"type":"message","at_us":%d,"conn":%d,"group":"light","row":%d,"due_us":%d,"topic":"store/3/light","qos":1,"retain":true,"payload":%q,"cause":%q%s}`,
				clockAt(m.at)+300, k.number, m.row, clockAt(m.due), payload, m.cause, m.more)
			line := map[string]string{
				"group": "light", "row": strconv.Itoa(m.row), "cause": m.cause,
				"due": fmt.Sprint(m.due), "late_ms": fmt.Sprintf("%.3f", (m.at-m.due)*1000+0.5),
			}
			if strings.Contains(m.more, `"event":2`) {
				line["event"], line["effect"] = "2", "repeated"
			}
			if strings.Contains(m.more, `"original"`) {
				line["original"], line["changed"], line["effect"] = `{"light":315}`, "lux", "changed"
			}
			c.publishPackets(fmt.Sprintf("store-3#%d", m.row), "store-3", k, clockAt(m.at)+500, "store/3/light", payload, 1, true, "", line)
		}
		return c
	}
	const repeated = `,"event":2,"effect":"repeated"`
	beat := func(at float64) string { return fmt.Sprintf(`,"beat_us":%d`, clockAt(at)) }
	withheld := fmt.Sprintf(`{"type":"withheld","at_us":%d,"group":"light","row":5,"due_us":%d,"reason":"set","event":2}`,
		clockAt(7.1)+300, clockAt(6.2))
	t.Run("no newer reading", func(t *testing.T) {
		t.Parallel()
		expectPass(t, scene(5.1,
			message{5.1, 5.1, 4, "314", "repeat", repeated},
			message{6.6, 6.2, 5, "315", "tick", beat(6.6)},
			message{8.1, 8.1, 7, "317", "repeat", repeated},
		), labels(0, 0, 0))
	})
	t.Run("newer reading", func(t *testing.T) {
		t.Parallel()
		c := scene(5.6,
			message{5.6, 5.6, 4, "314", "repeat", repeated},
			message{7.1, 7.1, 6, "316", "repeat", repeated},
			message{8.6, 8.6, 7, "317", "repeat", repeated},
		)
		c.appendLine("devices/store-3/log.jsonl", "%s", withheld)
		expectPass(t, c, labels(0, 0, 0))
	})
	t.Run("newer reading with the planned time of the timer", func(t *testing.T) {
		t.Parallel()
		c := scene(5.6,
			message{5.6, 5.6, 4, "314", "repeat", repeated},
			message{7.1, 6.2, 6, "316", "tick", beat(7.1) + `,"original":"{\"light\":315}","changed":["lux"],"event":2,"effect":"changed"`},
			message{8.6, 8.6, 7, "317", "repeat", repeated},
		)
		report, failed := audit(t, c.write(t))
		if examples := report.Checks[6].Examples; !slices.Equal(failed, []string{"log"}) ||
			len(examples) != 1 || !strings.Contains(examples[0], "planned time does not fit") {
			t.Errorf("caught by %v: %v", failed, examples)
		}
	})
}

// A module may delay a message, or send it twice and delay the second one. The
// planned moment stays that of the reading.
func TestModuleDelaysMessage(t *testing.T) {
	log, panelLog := "devices/store-1/log.jsonl", "listeners/panel/log.jsonl"
	delayCommand := func(c *scene) { c.giveCommand(2, "store-1", "run store-1 delay", "attack", "module", 1.5, 15) }
	// delayedOnly sends the message of 2 at 14.3.
	delayedOnly := func() *scene {
		c := storeScene(cleanScript())
		delayCommand(c)
		for _, name := range []string{"store-1#2", "store-1#2 copy"} {
			c.step(name).at += clockAt(14.3) - clockAt(2)
			c.step(name).line["attack"] = "1"
		}
		line := c.step("store-1#2").line
		line["late_ms"], line["event"], line["effect"] = "12300.500", "2", "delayed"
		c.replace(log, `"at_us":1798340002000300`, `"at_us":1798340014300300`)
		c.replace(log, `"due_us":1798340002000000`, `"event":2,"effect":"delayed","due_us":1798340002000000`)
		c.replace(panelLog, `"at_us":1798340002000700`, `"at_us":1798340014300700`)
		return c
	}
	// delayedDuplicate sends it at 2 and at 14.3.
	delayedDuplicate := func() *scene {
		c := storeScene(cleanScript())
		delayCommand(c)
		c.appendLine(log,
			`{"type":"message","at_us":%d,"conn":1,"group":"air","row":2,"due_us":%d,"topic":"store/1/data","payload":"{\"temp\":21.6}","cause":"reading","event":2,"effect":"delayed"}`,
			clockAt(14.3)+300, clockAt(2))
		c.publishPackets("store-1#2 repeat", "store-1", c.connsOf("store-1")[0], clockAt(14.3)+500,
			"store/1/data", `{"temp":21.6}`, 0, false, "attack", map[string]string{
				"group": "air", "row": "2", "cause": "reading", "due": "2.000000", "late_ms": "12300.500",
				"event": "2", "effect": "delayed",
			})
		return c
	}
	// attribute gives the message of 3, which is on time, the event of the
	// module.
	attribute := func(c *scene, effect string) *scene {
		c.replace(log, `"due_us":1798340003000000`, fmt.Sprintf(`"event":2,"effect":%q,"due_us":1798340003000000`, effect))
		line := c.step("store-1#3").line
		line["event"], line["effect"], line["attack"], c.step("store-1#3 copy").line["attack"] = "2", effect, "1", "1"
		return c
	}
	t.Run("delayed message", func(t *testing.T) {
		t.Parallel()
		report := expectPass(t, delayedOnly(), labels(2, 0, 0))
		if n := numbers(report, "expected")["touched_by_command"]; n != 3 {
			t.Errorf("%v messages touched by a command, want 3", n)
		}
	})
	t.Run("delayed duplicate", func(t *testing.T) {
		t.Parallel()
		expectPass(t, delayedDuplicate(), labels(2, 0, 0))
	})
	t.Run("message on time with effect delayed", func(t *testing.T) {
		t.Parallel()
		expectFailure(t, attribute(delayedOnly(), "delayed"), "labels")
	})
	t.Run("event on the message that is on time", func(t *testing.T) {
		t.Parallel()
		c := delayedDuplicate()
		c.replace(log, `"row":2,"due_us":1798340002000000,"topic":"store/1/data","qos"`,
			`"row":2,"event":2,"effect":"added","due_us":1798340002000000,"topic":"store/1/data","qos"`)
		line := c.step("store-1#2").line
		line["event"], line["effect"], line["attack"], c.step("store-1#2 copy").line["attack"] = "2", "added", "1", "1"
		expectFailure(t, c, "labels")
	})
}

func TestLabelRules(t *testing.T) {
	newCommand := func(as, verb string) *command {
		return &command{At: clockAt(100), end: clockAt(110), Event: 1, As: as, verb: verb}
	}
	attackRun, normalSet, faultPause := newCommand("attack", "run"), newCommand("normal", "set"), newCommand("fault", "pause")
	faultCut, attackCut, normalCut := newCommand("fault", "cut"), newCommand("attack", "cut"), newCommand("normal", "cut")
	r := &run{}

	// published returns a publication of a device, sent at the given second and
	// wait milliseconds late.
	published := func(cuts []*command, at, wait float64, cmd *command, effect string) *packet {
		d := &device{cuts: cuts}
		d.MQTT.Connection = "persistent"
		k := &conn{role: "device", device: d}
		p := r.publish(packet{conn: k, at: clockAt(at)}, "", "")
		l := line{Due: clockAt(at) - int64(wait*1000), Effect: effect, cmd: cmd}
		if cmd != nil {
			l.Event = cmd.Event
		}
		p.row = r.row(l)
		k.published = []*outgoing{p}
		return p.packet
	}
	// reconnect returns a packet of a connection opened after the cuts, whose
	// message is late by the given number of milliseconds.
	reconnect := func(connection string, cuts []*command, late float64, kind byte) *packet {
		p := published(cuts, 115, late, nil, "")
		p.conn.device.MQTT.Connection, p.conn.cuts = connection, cuts
		return &packet{head: kind << 4, conn: p.conn, at: clockAt(115)}
	}
	// afterBeat sets the beat of the message on the connection of p, so many
	// milliseconds before it was sent.
	afterBeat := func(p *packet, after float64) *packet {
		message := p.conn.published[0]
		message.row.rareFields = &rareFields{Beat: message.at - int64(after*1000)}
		return p
	}
	openedAt := func(p *packet, at float64) *packet {
		p.conn.opened = clockAt(at)
		return p
	}
	onConn := func(role string, cmd *command) *packet {
		return r.publish(packet{conn: &conn{role: role, cmd: cmd}, at: clockAt(105)}, "", "").packet
	}
	cut, cuts := []*command{faultCut}, func(c ...*command) []*command { return c }

	for i, c := range []struct {
		p    *packet
		want label
	}{
		// Rule 1: programs and external machines.
		{onConn("program", attackRun), attack},
		{onConn("machine", normalSet), clean},
		{onConn("machine", nil), clean},
		// Rule 2: effects of a command.
		{published(nil, 105, 1, attackRun, "changed"), attack},
		{published(nil, 105, 1, attackRun, "after"), affected},
		{published(nil, 105, 1, faultPause, "added"), fault},
		{published(nil, 105, 1, faultPause, "after"), fault},
		{published(cut, 105, 400, attackRun, "after"), affected}, // rule 4 does not apply
		{published(nil, 105, 1, normalSet, "repeated"), clean},
		{published(nil, 105, 400, normalSet, "repeated"), affected}, // rule 5 applies under a normal command
		{published(cut, 105, 400, normalSet, "repeated"), fault},    // and so does rule 4
		// Rule 4: a cut from 100 to 110.
		{published(cut, 105, 251, nil, ""), fault},
		{published(cut, 105, 250, nil, ""), clean},
		{published(cuts(attackCut), 105, 251, nil, ""), affected},
		{published(cuts(normalCut), 105, 251, nil, ""), affected}, // because of rule 5
		{published(cut, 99.5, 500, nil, ""), fault},               // due one second before the cut
		{published(cut, 99.499, 500, nil, ""), clean},
		{published(cut, 170, 251, nil, ""), fault}, // sent one minute after its end
		{published(cut, 170.001, 251, nil, ""), clean},
		{published(cut, 105, 251, attackRun, "changed"), attack},
		{published(cuts(attackCut, faultCut), 105, 251, nil, ""), fault},
		{reconnect("persistent", cut, 1, typeConnect), fault},
		{reconnect("persistent", cut, 1, typeConnack), fault},
		{reconnect("persistent", cut, 1, typePingreq), clean},
		{reconnect("persistent", cuts(attackCut), 1, typeConnect), affected},
		{openedAt(reconnect("persistent", cut, 1, typeConnect), 170), fault}, // one minute after its end
		{openedAt(reconnect("persistent", cut, 1, typeConnect), 170.001), clean},
		{reconnect("per-message", cut, 1, typeConnect), clean},
		{reconnect("per-message", cut, 251, typeConnect), fault},
		{reconnect("per-message", cut, 251, typeConnack), fault},
		{reconnect("per-message", cut, 251, typeDisconnect), clean},
		{afterBeat(reconnect("per-message", cut, 1700, typeConnect), 250), clean}, // the delay counts from the beat
		{afterBeat(reconnect("per-message", cut, 1700, typeConnect), 251), fault},
		{afterBeat(published(cut, 105, 1700, nil, ""), 250), clean},
		{afterBeat(published(cut, 105, 1700, nil, ""), 251), fault},
		// Rule 5: an attack from 100 to 110.
		{published(nil, 99.9, 300, nil, ""), clean},
		{published(nil, 100, 300, nil, ""), affected},
		{published(nil, 105, 250, nil, ""), clean},
		{published(nil, 120, 251, nil, ""), affected}, // ten seconds after its end
		{published(nil, 120.001, 251, nil, ""), clean},
		{afterBeat(published(nil, 105, 1700, nil, ""), 250), clean},
		{afterBeat(published(nil, 105, 1700, nil, ""), 251), affected},
		{afterBeat(published(nil, 105, 251, nil, ""), 1700), affected}, // a beat before the planned moment is ignored
	} {
		r.give(attackRun)
		if got := r.label(c.p); got != c.want {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
		if c.p.conn.role == "device" && c.p.kind() == typePublish { // rule 3: a copy has the label of its original
			if got := r.label(&packet{head: typePublish << 4, conn: &conn{role: "listener"}, original: c.p.original}); got != c.want {
				t.Errorf("case %d: its copy is %v, want %v", i, got, c.want)
			}
		}
	}
	if got := (&run{}).label(&packet{head: typePublish << 4, conn: &conn{role: "listener"}}); got != clean {
		t.Errorf("a copy without an original is %v", got)
	}

	// With a usual delay of 400 ms, the limit is 650 ms.
	for _, c := range []struct {
		p       *packet
		command *command
		want    label
	}{
		{published(nil, 105, 650, nil, ""), attackRun, clean},
		{published(nil, 105, 651, nil, ""), attackRun, affected},
		{published(nil, 105, 651, nil, ""), faultPause, clean}, // rule 5 is about attacks only
		{published(cut, 105, 650, nil, ""), faultCut, clean},
		{published(cut, 105, 651, nil, ""), faultCut, fault},
		{reconnect("per-message", cut, 650, typeConnect), faultCut, clean},
		{reconnect("per-message", cut, 651, typeConnect), faultCut, fault},
		{afterBeat(published(cut, 100.8, 1700, nil, ""), 651), faultCut, fault}, // due one second before the cut
		{afterBeat(published(cut, 100.6, 1700, nil, ""), 651), faultCut, clean}, // due earlier, although the beat is not
	} {
		r.give(c.command)
		c.p.conn.device.usualDelay = 400 * millisecond
		if got := r.label(c.p); got != c.want {
			t.Errorf("with a usual delay of 400 ms: %v, want %v", got, c.want)
		}
	}
}

// A reading that waited for a beat of "set every=" is found through its log
// line, however late it is, but only if its values are those of the source.
func TestReadingSentOnBeat(t *testing.T) {
	set := func(device string, from, to float64) *command {
		return &command{Device: device, verb: "set", At: clockAt(from), end: clockAt(to)}
	}
	for _, c := range []struct {
		name    string
		command *command
		cause   string
		payload string
		found   bool
	}{
		{"due during the set", set("a-1", -5, 50), "tick", `{"temp":21}`, true},
		{"due at the end of the set", set("a-1", -5, 1), "tick", `{"temp":21}`, true},
		{"due at the start of the set", set("a-1", 1, 50), "tick", `{"temp":21}`, true},
		{"wrong value", set("a-1", -5, 50), "tick", `{"temp":22}`, false},
		{"due after the set", set("a-1", -5, 0.9), "tick", `{"temp":21}`, false},
		{"due before the set", set("a-1", 1.1, 50), "tick", `{"temp":21}`, false},
		{"set of another device", set("b", -5, 50), "tick", `{"temp":21}`, false},
		{"pause", &command{Device: "a-1", verb: "pause", At: clockAt(-5), end: clockAt(50)}, "tick", `{"temp":21}`, false},
	} {
		d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"21"})
		r := handmade([]*command{c.command}, d)
		p := r.publish(packet{at: clockAt(26), conn: &conn{role: "device", device: d}}, "a", c.payload)
		p.row = r.row(line{
			Type: "message", Group: "g", Row: 1, At: clockAt(26), Due: clockAt(1),
			Topic: "a", Payload: c.payload, Cause: c.cause,
		})
		r.expect(d)
		r.matchExpected(d)
		if (p.want != nil) != c.found || c.found && p.want.due != clockAt(1) {
			t.Errorf("%s: recognised %v, want %v", c.name, p.want != nil, c.found)
		}
	}

	// The same holds for a message that is sent on a closed connection.
	d := newDevice(fieldsOf("temp"), []string{"20"}, []string{"21"})
	r := handmade(nil, d)
	p := r.publish(packet{at: clockAt(100), frame: 9, conn: &conn{role: "device", device: d, closed: 8}}, "a", `{"temp":21}`)
	p.row = r.row(line{
		Type: "message", Group: "g", Row: 1, At: clockAt(1), Due: clockAt(1),
		Topic: "a", Payload: p.payload, Cause: "reading",
	})
	r.expect(d)
	r.matchExpected(d)
	if p.want == nil || !r.mayBeDelayed(p) {
		t.Error("a message sent on a closed connection is not recognised")
	}
}

// Only calm messages count (§7): those without an event, an attack or a cut.
func TestUsualDelay(t *testing.T) {
	attackRun := &command{Device: "b", At: clockAt(100), end: clockAt(110), As: "attack", verb: "run"}
	faultCut := &command{Device: "a", At: clockAt(300), end: clockAt(310), As: "fault", verb: "cut"}
	usual := func(waits map[float64]float64, event int, beat float64) int64 {
		d := &device{host: host{Name: "a"}}
		d.MQTT.Connection = "persistent"
		r := handmade([]*command{attackRun, faultCut}, d)
		k := &conn{role: "device", name: "a", device: d}
		for at, wait := range waits {
			p := r.publish(packet{conn: k, at: clockAt(at)}, "", "")
			l := line{Type: "message", Due: clockAt(at) - int64(wait*1000), Event: event}
			if beat > 0 {
				l.Beat = p.at - int64(beat*1000)
			}
			p.row, k.lastUse = r.row(l), max(k.lastUse, p.at)
		}
		if len(waits) > 0 {
			r.conns = []*conn{k}
		}
		r.explain(d)
		return d.usualDelay / millisecond
	}
	many := map[float64]float64{}
	for i := range 41 { // 0 to 40 ms, so the 95th percentile is at index 38
		many[float64(i)] = float64(i)
	}
	for _, c := range []struct {
		name  string
		waits map[float64]float64
		event int
		want  int64
	}{
		{"95th percentile", many, 0, 38},
		{"single message", map[float64]float64{5: 7}, 0, 7},
		{"no message", nil, 0, 0},
		{"messages with events", many, 1, 0},
		{"under attack", map[float64]float64{100: 900, 120: 900}, 0, 0},
		{"before and after an attack", map[float64]float64{99.9: 9, 120.1: 9}, 0, 9},
		{"around a cut", map[float64]float64{300: 900, 370: 5}, 0, 0},
		{"before and after a cut", map[float64]float64{298: 3, 371: 3}, 0, 3},
		{"negative delay", map[float64]float64{5: -4}, 0, 0},
	} {
		if got := usual(c.waits, c.event, 0); got != c.want {
			t.Errorf("%s: %d ms, want %d", c.name, got, c.want)
		}
	}
	if got := usual(map[float64]float64{5: 1500, 7: 1500}, 0, 4); got != 4 {
		t.Errorf("after a beat: %d ms, want 4", got)
	}
}

// While d1 is under attack, a normal "set every=" slows d2 down. The time that
// its readings wait for a beat does not make them affected.
func TestBeatWaitIsNotLate(t *testing.T) {
	slower := &command{Device: "d2", At: clockAt(120), end: clockAt(140), every: 2 * second, As: "normal", verb: "set"}
	d := &device{host: host{Name: "d2"}}
	d.MQTT.Connection = "persistent"
	r := handmade([]*command{{Device: "d1", At: clockAt(100), end: clockAt(200), As: "attack", verb: "run"}, slower}, d)
	k := &conn{role: "device", name: "d2", device: d, opened: clockAt(-1)}
	r.conns = []*conn{k}
	for due := 0.0; due < 220; due += 2 {
		l := line{Type: "message", Due: clockAt(due), At: clockAt(due) + 300}
		if due >= 120 && due < 140 {
			l.Beat = clockAt(due + 1.5)
			l.At = l.Beat + 300
		}
		r.publish(packet{conn: k, at: l.At + 200}, "", "").row = d.log.add(*r.row(l))
	}
	r.explain(d)
	count := func() (n int) {
		for _, p := range d.published.all() {
			if r.label(p.packet) == affected {
				n++
			}
		}
		return n
	}
	if n := count(); n != 0 {
		t.Errorf("%d messages affected, want none", n)
	}
	d.published.at(65).at += 251 * millisecond // late, counted from its beat
	if n := count(); n != 1 {
		t.Errorf("%d messages affected, want the one that is late", n)
	}
	for _, l := range d.log.all() {
		l.rareFields = &noRareFields // without beats in the log, the delay counts from the reading
	}
	if n := count(); n != 10 {
		t.Errorf("%d messages affected, want all ten that waited", n)
	}
}

// A reconnection later than cutTail after the cut is still attributed to it, so
// check 6 accepts it, but its packets have no label.
func TestReconnectAfterCutTail(t *testing.T) {
	cut := &command{Device: "a", At: clockAt(100), end: clockAt(110), As: "fault", verb: "cut"}
	d := &device{}
	d.MQTT.Connection = "persistent"
	before := &conn{device: d, opened: clockAt(0), accepted: true, lastUse: clockAt(99)}
	for opened, want := range map[float64]int{170: 1, 170.001: 0} {
		k := &conn{device: d, opened: clockAt(opened), accepted: true}
		r := &run{conns: []*conn{before, k}}
		r.findReconnect(d, cut)
		if len(k.cuts) != 1 || cut.restored != k.opened {
			t.Errorf("the reconnection at %v is not attributed to the cut", opened)
		}
		for _, p := range []*packet{
			{head: typeConnect << 4}, {head: typeConnack << 4}, {head: typePublish << 4, original: &outgoing{status: true}},
		} {
			if n := len(k.recoversFrom(p)); n != want {
				t.Errorf("reconnection at %v: %s belongs to %d cuts, want %d", opened, typeNames[p.kind()], n, want)
			}
		}
	}
}

// With a configured link delay the capture shows every message late, and the
// time in the log counts. The delay is longer than the time between two
// messages with the same text, which must not be confused.
func TestSlowLink(t *testing.T) {
	slow := func(link string) *scene {
		s := cleanScript()
		for i := range s.store1 {
			s.store1[i].delay = 1300
		}
		c := storeScene(s)
		c.panel.to += 2 * second
		c.step("panel disconnect").at += 2 * second
		c.connsOf("store-1")[0].to += second
		c.step("store-1 disconnect").at += second
		c.replace("run.json", `"name":"store-1","kind"`, `"name":"store-1","link":`+link+`,"kind"`)
		for i, line := range c.lines["devices/store-1/log.jsonl"] { // the device itself is on time
			for row, m := range s.store1 {
				if strings.Contains(line, fmt.Sprintf(`"row":%d,`, row)) {
					late := fmt.Sprintf(`"at_us":%d`, clockAt(m.due)+500+1300*1000-200)
					c.lines["devices/store-1/log.jsonl"][i] = strings.Replace(line, late, fmt.Sprintf(`"at_us":%d`, clockAt(m.due)+300), 1)
				}
			}
		}
		return c
	}
	t.Run("configured delay", func(t *testing.T) {
		t.Parallel()
		report := expectPass(t, slow(`{"delay_us":1300000}`), labels(0, 0, 0)) // also during the attack on store-2
		if n := numbers(report, "timing")["messages"]; n != 30 {
			t.Errorf("%v messages timed, want 30", n)
		}
	})
	t.Run("delay without a setting", func(t *testing.T) {
		t.Parallel()
		expectFailure(t, slow(`{"delay_us":0}`), "timing")
	})
	t.Run("missing message", func(t *testing.T) { // the second of two with the same text
		t.Parallel()
		c := slow(`{"delay_us":1300000}`)
		c.dropSteps("store-1#11", "store-1#11 copy")
		c.removeLine("devices/store-1/log.jsonl", `"row":11,`)
		c.removeLine("listeners/panel/log.jsonl", fmt.Sprintf(`"at_us":%d`, clockAt(12)+1300*1000+700))
		report, failed := audit(t, c.write(t))
		if !slices.Equal(failed, []string{"expected"}) ||
			!strings.Contains(report.Checks[1].Examples[0], "row 11: not on the network") {
			t.Errorf("caught by %v", failed)
			logReport(t, report)
		}
	})
}

func TestCommandTimes(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "run.json", fmt.Sprintf(`{"end_us":%d,"devices":[{"name":"a"}]}`, clockAt(50)))
	writeFile(t, dir, "devices/a/log.jsonl", fmt.Sprintf(`{"type":"command","event":2,"at_us":%d,"kind":"module"}
{"type":"command-end","event":2,"at_us":%d}
{"type":"command","event":3,"at_us":%d,"kind":"program"}
`, clockAt(4.9), clockAt(9), clockAt(5.1)))
	for _, c := range []struct {
		event    int
		text     string
		from, to float64
		kind     string
	}{
		{5, "set a every=1500ms for=4s", 5, 9, ""},
		{1, "pause a for=1m30s", 5, 95, ""},
		{2, "run a heat for=20s", 4.9, 9, "module"}, // the log of the device has precedence
		{3, "run a heat", 5, 50, "program"},
		{4, "stop a heat", 5, 5, ""}, // no duration
	} {
		writeFile(t, dir, "commands.jsonl", fmt.Sprintf(`{"at_us":%d,"event":%d,"device":"a","text":%q}`, clockAt(5), c.event, c.text))
		r, err := open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.commands[0]; got.At != clockAt(c.from) || got.end != clockAt(c.to) || got.kind != c.kind {
			t.Errorf("%s: from %d to %d, kind %q", c.text, got.At-clockAt(0), got.end-clockAt(0), got.kind)
		}
		if got := r.commands[0]; got.verb == "set" && got.every != 1500*millisecond {
			t.Errorf("%s: a beat every %d", c.text, got.every)
		}
	}
}

// deadBandFiles is the run folder of a gateway that only sends changes of at
// least one degree. The source rises slowly, with a reading every ten seconds.
// From 15 to 25 a module adds three degrees, so 23.2 is sent at 20 and 20.4 at
// 30. From then on the gateway compares with 20.4, although without the command
// it would still compare with 20. A rejoin ends this after-effect a minute
// after the command.
var deadBandFiles = map[string]string{
	"run.json": `{"start_us":1798340000000000,"end_us":1798340130000000,"speed":1,"window":{"from_us":0,"to_us":130000000},
 "data":{"dir":"DIR","layout":"rows","file":"meter.csv","time":{"column":"clock","unit":"s"},"delimiter":",","missing":[]},
 "broker":{"ip":"10.77.0.2","mac":"02:00:00:00:00:02","port":1883,"tls":false},
 "devices":[{"name":"store-2","kind":"meter","via":"dead-band","ip":"10.77.0.12","mac":"02:00:00:00:00:0c","client":"store-2","topic":"store/2",
   "send":{"when":"on-change","min_change":1,"as":"json","topic_form":"{topic}"},
   "mqtt":{"qos":1,"retain":false,"keepalive_s":60,"clean_session":true,"connection":"persistent","transport":"tcp"},
   "messages":[{"name":"air","fields":[{"name":"temp","key":"temp","unit":"C","decimals":1,"source":"temp"}]}]}],
 "listeners":[{"name":"panel","ip":"10.77.0.3","mac":"02:00:00:00:00:03","client":"panel","topics":["store/#"],"qos":1}],"machines":[]}`,
	"project.yaml":                    "devices: [ { name: store-2, kind: meter, via: dead-band, from: { temp: temp } } ]\n",
	"library/devices/meter.yaml":      "messages: { air: { fields: { temp: { unit: C, decimals: 1 } } } }\n",
	"library/gateways/dead-band.yaml": "send: { when: on-change, min_change: 1 }\nmqtt: { clean_session: true }\nqos: { value: 1 }\n",
	"meter.csv":                       "clock,temp\n0,20.0\n10,20.0\n20,20.2\n30,20.4\n40,20.4\n50,20.6\n60,20.8\n70,20.9\n80,20.9\n90,21.1\n100,21.3\n110,21.9\n120,22.2\n",
	"devices/store-2/skipped.json":    "{}",
	"capture.log":                     "0 packets dropped by kernel\n",
}

// deadBandScene returns this run with the rejoin at the given second.
func deadBandScene(rejoin float64) *scene {
	c := panelScene(deadBandFiles, 130)
	log := "devices/store-2/log.jsonl"
	for row, temp := range []string{"20", "20", "20.2", "20.4", "20.4", "20.6", "20.8", "20.9", "20.9", "21.1", "21.3", "21.9", "22.2"} {
		c.appendLine("devices/store-2/source.jsonl", `{"row":%d,"t_us":%d,"group":"air","v":[["temp",%q]]}`, row, row*10000000, temp)
	}
	k := c.connect("store-2", clockAt(-1), clockAt(131))
	c.giveCommand(1, "store-2", "run store-2 heat strength=3 for=10s", "attack", "module", 15, 25)
	for _, m := range []publication{
		{due: 0, row: 0, payload: `{"temp":20}`},
		{due: 20, row: 2, payload: `{"temp":23.2}`, effect: "changed", label: "attack"},
		{due: 30, row: 3, payload: `{"temp":20.4}`, effect: "after", label: "affected"},
	} {
		c.publish("store-2", k, m)
	}
	c.appendLine(log, `{"type":"rejoin","at_us":%d,"due_us":%d}`, clockAt(rejoin)+400, clockAt(rejoin))
	// 21.9 is 1.5 above 20.4. Without the command, 21.1 would be sent at 90.
	c.publish("store-2", k, publication{due: 110, row: 11, payload: `{"temp":21.9}`})
	return c
}

func TestAfterEffectEnds(t *testing.T) {
	t.Run("rejoin after a minute", func(t *testing.T) {
		t.Parallel()
		report := expectPass(t, deadBandScene(85.5), map[string]int{"attack": 2, "affected": 2})
		if n := numbers(report, "expected"); n["expected"] != 2 || n["found"] != 2 {
			t.Errorf("%v messages expected and %v found, want the ones at 0 and at 110", n["expected"], n["found"])
		}
	})
	t.Run("no rejoin", func(t *testing.T) {
		t.Parallel()
		c := deadBandScene(85.5)
		c.removeLine("devices/store-2/log.jsonl", "rejoin")
		expectFailure(t, c, "expected", "labels")
	})
	t.Run("rejoin too early", func(t *testing.T) {
		t.Parallel()
		report, failed := audit(t, deadBandScene(75).write(t))
		if !slices.Contains(failed, "labels") || numbers(report, "labels")["untrue_events"] != 1 {
			t.Errorf("caught by %v", failed)
			logReport(t, report)
		}
	})
	t.Run("wrong value after the rejoin", func(t *testing.T) {
		t.Parallel()
		c := deadBandScene(85.5)
		for _, name := range []string{"store-2#11", "store-2#11 copy"} {
			s := c.step(name)
			s.data = bytes.Replace(s.data, []byte("21.9"), []byte("27.9"), 1)
			s.line["payload"] = `{"temp":27.9}`
		}
		c.replace("devices/store-2/log.jsonl", `{\"temp\":21.9}`, `{\"temp\":27.9}`)
		c.replace("listeners/panel/log.jsonl", `{\"temp\":21.9}`, `{\"temp\":27.9}`)
		expectFailure(t, c, "expected", "labels")
	})
	t.Run("missing message after the rejoin", func(t *testing.T) {
		t.Parallel()
		c := deadBandScene(85.5)
		c.dropSteps("store-2#11", "store-2#11 ack", "store-2#11 copy", "store-2#11 copy ack")
		c.removeLine("devices/store-2/log.jsonl", "21.9")
		c.removeLine("listeners/panel/log.jsonl", "21.9")
		expectFailure(t, c, "expected")
	})
}

// shelfFiles is the run folder of a device with two groups that use the same
// keys. Both shelves have the same values, except for the last humidity.
var shelfFiles = map[string]string{
	"run.json": `{"start_us":1798340000000000,"end_us":1798340003000000,"speed":1,"window":{"from_us":0,"to_us":3000000},
 "data":{"dir":"DIR","layout":"rows","file":"shelves.csv","time":{"column":"clock","unit":"s"},"delimiter":",","missing":[]},
 "broker":{"ip":"10.77.0.2","mac":"02:00:00:00:00:02","port":1883,"tls":false},
 "devices":[{"name":"store-2","kind":"shelves","via":"per-reading","ip":"10.77.0.12","mac":"02:00:00:00:00:0c","client":"store-2","topic":"store/2",
   "send":{"when":"every-reading","as":"json","topic_form":"{topic}/{message}"},
   "mqtt":{"qos":1,"retain":false,"keepalive_s":60,"clean_session":true,"connection":"persistent","transport":"tcp"},
   "messages":[
    {"name":"top","fields":[{"name":"top_temp","key":"temp","source":"temp_1"},{"name":"top_hum","key":"hum","source":"hum_1"}]},
    {"name":"bottom","fields":[{"name":"bottom_temp","key":"temp","source":"temp_2"},{"name":"bottom_hum","key":"hum","source":"hum_2"}]}]}],
 "listeners":[{"name":"panel","ip":"10.77.0.3","mac":"02:00:00:00:00:03","client":"panel","topics":["store/#"],"qos":1}],"machines":[]}`,
	"project.yaml": `devices:
  - name: store-2
    kind: shelves
    via: per-reading
    from: { top_temp: temp_1, top_hum: hum_1, bottom_temp: temp_2, bottom_hum: hum_2 }
    names: { top_temp: temp, top_hum: hum, bottom_temp: temp, bottom_hum: hum }
`,
	"library/devices/shelves.yaml":      "messages: { top: { fields: { top_temp: {}, top_hum: {} } }, bottom: { fields: { bottom_temp: {}, bottom_hum: {} } } }\n",
	"library/gateways/per-reading.yaml": "mqtt: { clean_session: true }\nqos: { value: 1 }\ntopic_form: { pattern: \"{topic}/{message}\" }\n",
	"shelves.csv":                       "clock,temp_1,hum_1,temp_2,hum_2\n0,4,50,4,50\n1,5,50,5,50\n2,6,50,6,51\n",
	"devices/store-2/source.jsonl": `{"row":0,"t_us":0,"group":"top","v":[["top_temp","4"],["top_hum","50"]]}
{"row":0,"t_us":0,"group":"bottom","v":[["bottom_temp","4"],["bottom_hum","50"]]}
{"row":1,"t_us":1000000,"group":"top","v":[["top_temp","5"],["top_hum","50"]]}
{"row":1,"t_us":1000000,"group":"bottom","v":[["bottom_temp","5"],["bottom_hum","50"]]}
{"row":2,"t_us":2000000,"group":"top","v":[["top_temp","6"],["top_hum","50"]]}
{"row":2,"t_us":2000000,"group":"bottom","v":[["bottom_temp","6"],["bottom_hum","51"]]}
`,
	"devices/store-2/skipped.json": "{}",
	"capture.log":                  "0 packets dropped by kernel\n",
}

// Two groups may use the same keys. A message must then not be compared with
// the fields of the other group, nor with its messages if they share a topic.
func TestTwoGroupsWithSameKeys(t *testing.T) {
	for _, form := range []string{"{topic}/{message}", "{topic}"} {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			c := panelScene(shelfFiles, 3)
			c.replace("run.json", "{topic}/{message}", form)
			c.replace("library/gateways/per-reading.yaml", "{topic}/{message}", form)
			k := c.connect("store-2", clockAt(-1), clockAt(4))
			c.giveCommand(1, "store-2", "run store-2 lower-temp strength=3 for=1s", "attack", "module", 0.5, 1.5)
			for _, m := range []publication{
				{group: "top", due: 0, row: 0, payload: `{"temp":4,"hum":50}`},
				{group: "bottom", due: 0, row: 0, payload: `{"temp":4,"hum":50}`, delay: 1},
				{group: "top", due: 1, row: 1, payload: `{"temp":5,"hum":50}`},
				{group: "bottom", due: 1, row: 1, payload: `{"temp":2,"hum":50}`, delay: 1,
					original: `{"temp":5,"hum":50}`, effect: "changed", changed: "bottom_temp", label: "attack"},
				{group: "top", due: 2, row: 2, payload: `{"temp":6,"hum":50}`},
				{group: "bottom", due: 2, row: 2, payload: `{"temp":6,"hum":51}`, delay: 1},
			} {
				m.topic = strings.NewReplacer("{topic}", "store/2", "{message}", m.group).Replace(form)
				c.publish("store-2", k, m)
			}
			expectPass(t, c, map[string]int{"attack": 2})
		})
	}
}
