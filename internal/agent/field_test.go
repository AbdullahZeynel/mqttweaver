// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"slices"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

func init() {
	registerFunc("select-shift", func(m device.Message, s float64) []device.Message {
		for name := range m.Values {
			if m.Selects(name) {
				m.Values[name] -= s
			}
		}
		return []device.Message{m}
	})
}

func TestSelectedFields(t *testing.T) {
	cases := map[string][]string{
		"":             nil,
		"temp":         {"temp"},
		"temp,hum":     {"temp", "hum"},
		" temp , hum ": {"temp", "hum"},
		"temp,,hum":    {"temp", "hum"},
	}
	for in, want := range cases {
		if got := selectedFields(in); !slices.Equal(got, want) {
			t.Errorf("selectedFields(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestApplySetsSelectedFields(t *testing.T) {
	var seen device.Message
	mod := &module{
		Command: Command{Event: 1, Name: "capture", Args: map[string]string{"field": " temp , hum "}},
		mod: moduleFunc(func(m device.Message, _ float64) []device.Message {
			seen = m
			return []device.Message{m}
		}),
	}
	if _, err := apply(mod, device.Message{Values: map[string]float64{"temp": 1, "hum": 2}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen.Selected, []string{"temp", "hum"}) {
		t.Errorf("Selected = %v, want [temp hum]", seen.Selected)
	}
	if !seen.Selects("temp") || !seen.Selects("hum") || seen.Selects("sbp") {
		t.Errorf("Selects returned wrong answers for %v", seen.Selected)
	}
}

func TestRunFieldSelectionReachesModule(t *testing.T) {
	rs := []source.Reading{
		reading(0, 0, "a", "temp", "20", "hum", "50"),
		reading(1, 1, "a", "temp", "21", "hum", "51"),
		reading(2, 2, "a", "temp", "22", "hum", "52"),
	}
	payloads := func(r *recorder) (out []string) {
		for _, l := range r.sent() {
			out = append(out, *l.Payload)
		}
		return out
	}
	runWith := func(field string) action {
		return command(0.2, Command{
			Event: 1, Do: "run", Name: "select-shift", As: "attack", Strength: 5,
			Args: map[string]string{"field": field},
		})
	}
	cases := []struct {
		name  string
		field string
		want  []string
	}{
		{"single field", "temp", []string{`{"temp":20,"hum":50}`, `{"temp":16,"hum":51}`, `{"temp":17,"hum":52}`}},
		{"multiple fields", "temp,hum", []string{`{"temp":20,"hum":50}`, `{"temp":16,"hum":46}`, `{"temp":17,"hum":47}`}},
		{"missing field", "sbp", []string{`{"temp":20,"hum":50}`, `{"temp":21,"hum":51}`, `{"temp":22,"hum":52}`}},
	}
	for _, c := range cases {
		got := payloads(replay(t, testDevice(everyReading), rs, 3, runWith(c.field)))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: payloads = %v, want %v", c.name, got, c.want)
		}
	}
	// Without field= every field is selected, as before.
	got := payloads(replay(t, testDevice(everyReading), rs, 3,
		command(0.2, Command{Event: 1, Do: "run", Name: "select-shift", As: "attack", Strength: 5})))
	want := []string{`{"temp":20,"hum":50}`, `{"temp":16,"hum":46}`, `{"temp":17,"hum":47}`}
	if !slices.Equal(got, want) {
		t.Errorf("absent field: payloads = %v, want %v", got, want)
	}
}
