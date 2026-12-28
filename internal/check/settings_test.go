// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const pcGateway = `gateway: Made-up program on a PC
reads: [any]
send: { when: every-reading, as: template, missing: "-", template: '[{items}]', item: '{"v":"{fixed}"}' }
mqtt: { keepalive: 15s, retain: true, clean_session: true, connection: per-message }
qos: { value: 1 }
status: { enabled: false }
buffer: { seconds: unlimited }
topic_form: { pattern: "{topic}/Numerics1" }
transport: { value: websocket }
client: { id: "{guid}" }
`

const monitor = `device: Made-up monitor
no_value: { how: code, codes: [127, -999] }
messages:
  vitals:
    within: 150ms
    fields: { hr: { unit: /min, decimals: 0 }, bt: { unit: C } }
`

func TestTemplatesMatchRun(t *testing.T) {
	absent := text("-")
	for _, c := range []struct {
		name   string
		change func(d *device, project *string)
		want   string // part of the problem, "" for none
	}{
		{"no difference", func(*device, *string) {}, ""},
		{"item", func(d *device, _ *string) { d.Send.Item = `{"v":"{value}"}` }, "send.item"},
		{"no text for missing fields", func(d *device, _ *string) { d.Send.Missing = nil }, "send.missing"},
		{"transport", func(d *device, _ *string) { d.MQTT.Transport = "tcp" }, "transport.value"},
		{"topic form", func(d *device, _ *string) { d.Send.TopicForm = "{topic}" }, "topic_form.pattern"},
		{"every instead of when", func(d *device, _ *string) { d.Send.When, d.Send.Every = "", 5*second }, "send.when"},
		{"QoS", func(d *device, _ *string) { d.MQTT.QoS = 0 }, "qos.value"},
		{"merge window", func(d *device, _ *string) { d.Messages[0].Within = 15000 }, "messages.vitals.within"},
		{"codes", func(d *device, _ *string) { d.NoValue.Codes = d.NoValue.Codes[:1] }, "no_value.codes"},
		{"status message enabled", func(d *device, _ *string) {
			d.Status.Enabled, d.Status.Topic = true, "room/1/LWT"
			d.Status.Online, d.Status.Offline, d.Status.Retain = "online", "offline", true
		}, "status.enabled"},
		{"decimals not in the template", func(d *device, _ *string) { d.Messages[0].Fields[1].Decimals = digits(1) }, "bt.decimals"},
		{"field not in the template", func(d *device, _ *string) { d.Messages[0].Fields[1].Name = "spo2" }, "spo2 is not in the template"},
		{"override of the send rule", func(d *device, p *string) {
			d.Send.When, d.Send.Every = "", 5*second
			*p = strings.Replace(*p, "topic: room/1", "topic: room/1, override: { send: { every: 5s } }", 1)
		}, ""},
		{"entry with each", func(d *device, p *string) {
			d.MQTT.Keepalive = 30
			*p = strings.Replace(*p, "name: room-1", "each: room, override: { mqtt: { keepalive: 30s } }", 1)
		}, ""},
	} {
		d := &device{
			host: host{Name: "room-1", Client: "0b5c"}, Kind: "monitor", Via: "pc", Topic: "room/1",
			Messages: []group{{Name: "vitals", Within: 150000, Fields: []field{
				{Name: "hr", Key: "hr", Unit: "/min", Decimals: digits(0)},
				{Name: "bt", Key: "bt", Unit: "C"},
			}}},
		}
		d.NoValue.How, d.NoValue.Codes = "code", []text{"127", "-999"}
		d.Send.When, d.Send.As, d.Send.Template, d.Send.Item = "every-reading", "template", "[{items}]", `{"v":"{fixed}"}`
		d.Send.Missing, d.Send.TopicForm = &absent, "{topic}/Numerics1"
		d.MQTT.QoS, d.MQTT.Retain, d.MQTT.Keepalive, d.MQTT.Clean = 1, true, 15, true
		d.MQTT.Connection, d.MQTT.Transport = "per-message", "websocket"
		project := "devices: [ { name: room-1, kind: monitor, via: pc, topic: room/1, from: { hr: x/hr.csv } } ]\n"
		c.change(d, &project)

		r := &run{dir: t.TempDir()}
		r.Data.Layout = "files"
		writeFile(t, r.dir, "library/gateways/pc.yaml", pcGateway)
		writeFile(t, r.dir, "library/devices/monitor.yaml", monitor)
		writeFile(t, r.dir, "project.yaml", project)
		check := &Check{}
		compared := r.checkTemplates(check, d)
		problem := strings.Join(check.Examples, "; ") + check.skipReason
		if problem == "" && c.want == "" && compared > 20 {
			continue
		}
		if c.want == "" || check.problems != 1 || !strings.Contains(problem, c.want) {
			t.Errorf("%s: %d compared, %q, want %q", c.name, compared, problem, c.want)
		}
	}
}

// newPlug returns a device that speaks MQTT itself, so it has a single template.
// Its settings are those of a template that only has the sensors.
func newPlug() *device {
	d := &device{
		host: host{Name: "a"}, Kind: "plug", Topic: "home/plug",
		Messages: []group{{Name: "all", Fields: []field{{Name: "power", Unit: "W", Decimals: digits(1)}}}},
	}
	d.Send.When, d.Send.As, d.Send.TopicForm = "every-reading", "json", "{topic}"
	d.MQTT.Keepalive, d.MQTT.Connection = 60, "persistent"
	return d
}

// checkPlug compares a plug with a template that has the given settings, and with
// a project that has the given override. It returns the number of comparisons and
// the differences.
func checkPlug(t *testing.T, d *device, settings, override string) (int, []string) {
	t.Helper()
	r := &run{dir: t.TempDir()}
	writeFile(t, r.dir, "library/devices/plug.yaml", "sensors: { power: { unit: W, decimals: 1 } }\n"+settings)
	writeFile(t, r.dir, "project.yaml", "devices: [ { name: a, kind: plug, override: { "+override+" } } ]\n")
	check := &Check{}
	n := r.checkTemplates(check, d)
	if check.skipReason != "" {
		t.Fatal(check.skipReason)
	}
	return n, check.Examples
}

func TestShortTemplate(t *testing.T) {
	const settings = `send: { every: 10s, as: number }
qos: { value: 2 }
status: { enabled: true, topic: "{topic}/state", online: Online, offline: Offline, retain: false }
`
	d := newPlug()
	d.Send.When, d.Send.Every, d.Send.As, d.MQTT.QoS = "", 10*second, "number", 2
	d.Status.Enabled, d.Status.Topic, d.Status.Online, d.Status.Offline = true, "home/plug/state", "Online", "Offline"
	if n, problems := checkPlug(t, d, settings, ""); len(problems) > 0 || n < 15 {
		t.Errorf("%d compared, %v", n, problems)
	}
	d.Status.Topic, d.MQTT.QoS = "home/plug/LWT", 1
	if _, problems := checkPlug(t, d, settings, ""); len(problems) != 2 {
		t.Errorf("two differences, but %v", problems)
	}
}

// An override may set the QoS of a device whose own template has none.
func TestQoSOverride(t *testing.T) {
	d := newPlug()
	d.MQTT.QoS = 1
	if _, problems := checkPlug(t, d, "", "qos: { value: 1 }"); len(problems) > 0 {
		t.Errorf("with the override: %v", problems)
	}
	_, problems := checkPlug(t, d, "", "")
	if len(problems) != 1 || !strings.Contains(problems[0], "qos.value is 0 in the template, 1 in run.json") {
		t.Errorf("without the override: %v", problems)
	}
}

func TestStatusDefaults(t *testing.T) {
	defaults := func(d *device) {
		d.Status.Enabled, d.Status.Topic = true, "home/plug/LWT"
		d.Status.Online, d.Status.Offline, d.Status.Retain = "online", "offline", true
	}
	for _, c := range []struct {
		name               string
		settings, override string
		change             func(d *device)
		want               []string // the settings that differ
	}{
		{"block without enabled", `status: { topic: "{topic}/state" }`, "", func(*device) {}, nil},
		{"enabled in the template", "status: { enabled: true }", "", defaults, nil},
		{"enabled in the project", "", "status: { enabled: true }", defaults, nil},
		{"enabled in the project, text in the template", "status: { enabled: false, online: up }", "status: { enabled: true }",
			func(d *device) {
				defaults(d)
				d.Status.Online = "up"
			}, nil},
		{"enabled only in run.json", "", "", defaults, []string{"status.enabled"}},
		{"other values than the defaults", "", "status: { enabled: true }",
			func(d *device) {
				d.Status.Enabled, d.Status.Topic, d.Status.QoS = true, "home/plug/state", 1
				d.Status.Online, d.Status.Offline = "up", "down"
			}, []string{"status.topic", "status.online", "status.offline", "status.qos", "status.retain"}},
	} {
		d := newPlug()
		c.change(d)
		_, problems := checkPlug(t, d, c.settings, c.override)
		var got []string
		for _, p := range problems {
			setting, _, _ := strings.Cut(strings.TrimPrefix(p, "a: "), " is ")
			got = append(got, setting)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v differ, want %v", c.name, problems, c.want)
		}
	}
}

func TestAsDuration(t *testing.T) {
	for v, want := range map[any]any{"60s": time.Minute, 90: 90 * time.Second, "150ms": 150 * time.Millisecond, "never": "never"} {
		if got := asDuration(v); got != want {
			t.Errorf("%v is read as %v", v, got)
		}
	}
}

// The templates in the library must be readable for the auditor.
func TestShippedTemplatesAreReadable(t *testing.T) {
	library := filepath.Join("..", "..", "library")
	if _, err := os.Stat(library); err != nil {
		t.Skip("library not found")
	}
	for _, kind := range []string{"devices", "gateways"} {
		files, _ := filepath.Glob(filepath.Join(library, kind, "*.yaml"))
		for _, file := range files {
			r := &run{dir: t.TempDir()}
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, r.dir, "library/devices/a.yaml", string(text))
			writeFile(t, r.dir, "project.yaml", "devices: [ { name: a } ]\n")
			check := &Check{}
			if r.checkTemplates(check, &device{host: host{Name: "a"}, Kind: "a"}); check.skipReason != "" {
				t.Errorf("%s: %s", file, check.skipReason)
			}
		}
	}
}
