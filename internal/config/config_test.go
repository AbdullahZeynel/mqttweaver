// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type columns map[string][]string // name -> distinct values

func (c columns) Has(ref string) bool                    { _, ok := c[ref]; return ok }
func (c columns) Distinct(name string) ([]string, error) { return c[name], nil }

func resolve(t *testing.T, project string, templates map[string]string, data columns) (*Spec, error) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range templates {
		path := filepath.Join(dir, "library", name+".yaml")
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(text), 0o644)
	}
	os.WriteFile(filepath.Join(dir, "project.yaml"), []byte(project), 0o644)
	p, err := Load(dir, filepath.Join(dir, "none"))
	if err != nil {
		return nil, err
	}
	return p.Resolve(data)
}

const (
	data   = "name: store\ndata: { file: d.csv, time: { column: t } }\n"
	sensor = "device: Store\nsensors: { temp: { unit: C, decimals: 1 }, hum: { unit: \"%\" } }\n"
	modbus = "gateway: Modbus gateway\nreads: [modbus]\nsend: { when: on-change, as: json, source: manual }\nqos: { value: 1, source: assumed }\n" +
		"network: { mac_prefix: \"00:90:E8\" }\nclient: { id: \"gw-{device}\" }\n"
)

func TestResolve(t *testing.T) {
	s, err := resolve(t, data+`devices:
  - { name: d1, kind: store, via: modbus, topic: store/1, from: { temp: t1, hum: h1 }, names: { temp: temperature } }
  - { name: d2, kind: store, topic: store/2, from: "{FIELD}", override: { send: { every: 5s }, mqtt: { keepalive: 30 } } }
listeners: [ { name: panel, topics: ["store/#"] } ]
`, map[string]string{"devices/store": sensor, "gateways/modbus": modbus}, columns{"t1": nil, "h1": nil, "TEMP": nil})
	if err != nil {
		t.Fatal(err)
	}
	a, b := s.Devices[0], s.Devices[1]
	if a.Send.When != "on-change" || a.MQTT.QoS != 1 || a.Client != "gw-d1" || !strings.HasPrefix(a.MAC, "00:90:e8:") || a.Messages[0].Fields[0].Key != "temperature" {
		t.Errorf("gateway not applied: %+v", a)
	}
	if !strings.Contains(a.Warning, "cannot read this device") {
		t.Errorf("no warning for a device without Modbus behind a Modbus gateway: %q", a.Warning)
	}
	if b.Send.When != "" || b.Send.EveryUS != 5e6 || b.MQTT.KeepAliveS != 30 || b.MQTT.QoS != 0 || b.TickPhaseUS >= 5e6 {
		t.Errorf("override not applied: %+v", b)
	}
	if strings.Join(b.Absent, ",") != "hum" || len(b.Messages[0].Fields) != 1 {
		t.Errorf("fields not found by the pattern: got %v, want hum", b.Absent)
	}
	if a.IP == b.IP || a.IP != "10.77.0.11" || s.Listeners[0].IP != "10.77.0.3" || s.Broker.IP != "10.77.0.2" {
		t.Errorf("addresses: %s %s %s", a.IP, b.IP, s.Listeners[0].IP)
	}
}

func TestEach(t *testing.T) {
	s, err := resolve(t, data+"devices:\n  - { each: no, name: \"d-{no}\", kind: store, topic: \"store/{no}\", from: { temp: x, hum: y } }\n",
		map[string]string{"devices/store": sensor}, columns{"x": nil, "y": nil, "no": {"A1", "A2"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Devices) != 2 || s.Devices[1].Name != "d-a2" || s.Devices[1].Topic != "store/A2" || s.Devices[1].Where["no"] != "A2" {
		t.Errorf("%+v", s.Devices)
	}
}

// Errors name the setting that caused them.
func TestInvalidProjects(t *testing.T) {
	one := func(extra string) string {
		return data + "devices:\n  - { name: d1, kind: store, topic: d/1, from: { temp: t1 }" + extra + " }\n"
	}
	for _, c := range []struct{ name, project, want string }{
		{"unknown key", data + "devices: []\nspeedy: 3\n", "speedy"},
		{"unknown column", strings.Replace(one(""), "t1", "t9", 1), "t9"},
		{"unknown field", one(", names: { pressure: b }"), "pressure"},
		{"unknown template", strings.Replace(one(""), "kind: store", "kind: nosuch", 1), "nosuch"},
		{"when and every", one(", override: { send: { when: on-change, every: 5s } }"), "not both"},
		{"split without {field}", one(", override: { send: { split: field } }"), "topic_form"},
		{"bad rule", one(", override: { send: { when: sometimes } }"), "sometimes"},
		{"same name", data + "devices:\n  - { name: d1, kind: store, topic: d/1, from: { temp: t1 } }\n  - { name: d1, kind: store, topic: d/2, from: { temp: t1 } }\n", "twice"},
		{"small network", one("") + "network: { subnet: 10.0.0.0/29 }\n", "no address left"},
	} {
		_, err := resolve(t, c.project, map[string]string{"devices/store": sensor}, columns{"t1": nil})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", c.name, err, c.want)
		}
	}
}

// All templates in the library load.
func TestLibrary(t *testing.T) {
	root := "../../library"
	for _, sort := range []string{"devices", "gateways"} {
		files, _ := filepath.Glob(filepath.Join(root, sort, "*.yaml"))
		if len(files) == 0 {
			t.Fatal("library is empty")
		}
		p := &Project{Library: root}
		for _, f := range files {
			name := strings.TrimSuffix(filepath.Base(f), ".yaml")
			var err error
			if sort == "devices" {
				_, err = p.kind(name)
			} else {
				g := defaults()
				if err = p.template(sort, name, &g); err == nil {
					err = g.check()
				}
			}
			if err != nil {
				t.Errorf("%s: %v", f, err)
			}
		}
	}
}

func TestAddressesDependOnSeed(t *testing.T) {
	a, b := &Project{Seed: 1}, &Project{Seed: 2}
	if a.mac("x", "") != a.mac("x", "") {
		t.Error("the same seed gives different addresses")
	}
	if a.mac("x", "") == b.mac("x", "") {
		t.Error("different seeds give the same address")
	}
}
