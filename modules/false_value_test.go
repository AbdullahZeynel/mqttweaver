// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"math"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func TestFalseValueWritesFixedTargetFromUsual(t *testing.T) {
	fields := map[string]device.Field{
		"sbp":  {Usual: [2]float64{90, 150}, Limits: [2]float64{90, 140}},
		"temp": {Usual: [2]float64{10, 30}},
	}
	for _, orig := range []float64{84, 120, 135} {
		m := biasMessage(0, fields,
			map[string]float64{"sbp": orig, "temp": 20},
			map[string]float64{"sbp": orig, "temp": 20},
		)
		out := (falseValue{}).Apply(m, 50)
		if got := out[0].Values["sbp"]; got != 120 {
			t.Errorf("orig %v: sbp = %v, want 120 (midpoint, fixed)", orig, got)
		}
		if got := out[0].Values["temp"]; got != 20 {
			t.Errorf("orig %v: temp = %v, want 20", orig, got)
		}
	}
	m := biasMessage(0, fields, map[string]float64{"sbp": 84, "temp": 20}, map[string]float64{"sbp": 84, "temp": 20})
	if got := (falseValue{}).Apply(m, 100)[0].Values["sbp"]; got != 150 {
		t.Errorf("100%% target = %v, want 150 (past Limits[1]=140, not clamped)", got)
	}
	m = biasMessage(0, fields, map[string]float64{"sbp": 84, "temp": 20}, map[string]float64{"sbp": 84, "temp": 20})
	if got := (falseValue{}).Apply(m, 25)[0].Values["sbp"]; got != 105 {
		t.Errorf("25%% target = %v, want 105", got)
	}
}

func TestFalseValueEmptyUsualConstantAndMissingField(t *testing.T) {
	fields := map[string]device.Field{
		"temp":  {},                        // Usual empty: strength is units
		"inco2": {Usual: [2]float64{1, 1}}, // constant: stays 1
	}
	m := biasMessage(0, fields,
		map[string]float64{"temp": 20, "inco2": 1},
		map[string]float64{"temp": 20, "inco2": 1},
	)
	out := (falseValue{}).Apply(m, 7.5)
	if got := out[0].Values["temp"]; got != 7.5 {
		t.Errorf("temp = %v, want 7.5 (raw strength)", got)
	}
	if got := out[0].Values["inco2"]; got != 1 {
		t.Errorf("inco2 = %v, want 1", got)
	}
	if _, ok := out[0].Values["extra"]; ok {
		t.Error("module created a field that was not in the message")
	}

	// Field present in Values but absent from Fields: empty Usual, raw strength.
	m = biasMessage(0, map[string]device.Field{"temp": {}},
		map[string]float64{"temp": 20, "hum": 50},
		map[string]float64{"temp": 20, "hum": 50},
	)
	out = (falseValue{}).Apply(m, 12)
	if got := out[0].Values["hum"]; math.Abs(got-12) > 1e-9 {
		t.Errorf("hum = %v, want 12", got)
	}
}

func TestFalseValueZeroNegativeAndHigh(t *testing.T) {
	fields := map[string]device.Field{"temp": {Usual: [2]float64{10, 30}}}
	for _, s := range []float64{0, -5} {
		m := biasMessage(0, fields, map[string]float64{"temp": 22}, map[string]float64{"temp": 22})
		out := (falseValue{}).Apply(m, s)
		if got := out[0].Values["temp"]; got != 22 {
			t.Errorf("strength %v: temp = %v, want unchanged 22", s, got)
		}
	}
	m := biasMessage(0, fields, map[string]float64{"temp": 22}, map[string]float64{"temp": 22})
	if got := (falseValue{}).Apply(m, 150)[0].Values["temp"]; got != 30 {
		t.Errorf("strength 150: temp = %v, want 30 (clamped percentile)", got)
	}
}

func TestFalseValueRegistered(t *testing.T) {
	if _, ok := device.NewModule("false-value"); !ok {
		t.Error("false-value not registered")
	}
}

func TestFalseValueFieldSelection(t *testing.T) {
	fields := map[string]device.Field{
		"temp": {Usual: [2]float64{0, 10}},
		"hum":  {Usual: [2]float64{0, 100}},
	}
	mk := func(selected []string) device.Message {
		m := biasMessage(0, fields,
			map[string]float64{"temp": 20, "hum": 40},
			map[string]float64{"temp": 20, "hum": 40},
		)
		m.Selected = selected
		return m
	}

	out := (falseValue{}).Apply(mk([]string{"temp"}), 50)
	if out[0].Values["temp"] != 5 || out[0].Values["hum"] != 40 {
		t.Errorf("selected temp = %v, want temp 5, hum 40", out[0].Values)
	}
	out = (falseValue{}).Apply(mk([]string{"temp", "hum"}), 50)
	if out[0].Values["temp"] != 5 || out[0].Values["hum"] != 50 {
		t.Errorf("selected temp+hum = %v, want temp 5, hum 50", out[0].Values)
	}
	out = (falseValue{}).Apply(mk([]string{"sbp"}), 50)
	if out[0].Values["temp"] != 20 || out[0].Values["hum"] != 40 || len(out[0].Values) != 2 {
		t.Errorf("selected missing field = %v, want unchanged with no new key", out[0].Values)
	}
	out = (falseValue{}).Apply(mk(nil), 50)
	if out[0].Values["temp"] != 5 || out[0].Values["hum"] != 50 {
		t.Errorf("absent Selected = %v, want all fields changed", out[0].Values)
	}
}
