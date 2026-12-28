// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"math"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func biasMessage(t time.Duration, fields map[string]device.Field, orig, values map[string]float64) device.Message {
	return device.Message{Time: t, Fields: fields, Original: orig, Values: values}
}

func TestBiasFixedUsesEachFieldsUsualRange(t *testing.T) {
	m := biasMessage(0,
		map[string]device.Field{
			"sbp":  {Usual: [2]float64{90, 150}}, // 60 wide; 10% = 6
			"temp": {Usual: [2]float64{10, 30}},  // 20 wide; 10% = 2
		},
		map[string]float64{"sbp": 120, "temp": 20},
		map[string]float64{"sbp": 120, "temp": 20},
	)
	out := (biasFixed{}).Apply(m, 10)
	if len(out) != 1 {
		t.Fatalf("got %d messages, want 1", len(out))
	}
	if got := out[0].Values["sbp"]; got != 126 {
		t.Errorf("sbp = %v, want 126", got)
	}
	if got := out[0].Values["temp"]; got != 22 {
		t.Errorf("temp = %v, want 22", got)
	}
}

func TestBiasFixedEmptyUsualUsesRawStrength(t *testing.T) {
	m := biasMessage(0,
		map[string]device.Field{"temp": {}},
		map[string]float64{"temp": 20},
		map[string]float64{"temp": 20},
	)
	out := (biasFixed{}).Apply(m, 4)
	if got := out[0].Values["temp"]; got != 24 {
		t.Errorf("temp = %v, want 24 (strength in units)", got)
	}
}

func TestBiasFixedNegativeStrengthAndLimitsNotClamped(t *testing.T) {
	m := biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}, Limits: [2]float64{0, 25}}},
		map[string]float64{"temp": 24},
		map[string]float64{"temp": 24},
	)
	out := (biasFixed{}).Apply(m, 20) // +2 -> 26, past Limits[1]=25
	if got := out[0].Values["temp"]; got != 26 {
		t.Errorf("temp = %v, want 26 (limits not clamped)", got)
	}
	m = biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}, Limits: [2]float64{0, 25}}},
		map[string]float64{"temp": 24},
		map[string]float64{"temp": 24},
	)
	out = (biasFixed{}).Apply(m, -20)
	if got := out[0].Values["temp"]; got != 22 {
		t.Errorf("temp = %v, want 22", got)
	}
}

func TestBiasFixedMissingFieldUntouched(t *testing.T) {
	// Only temp is in Values; no other key may be created.
	m := biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}}},
		map[string]float64{"temp": 20},
		map[string]float64{"temp": 20},
	)
	out := (biasFixed{}).Apply(m, 10)
	if got := out[0].Values["temp"]; got != 21 {
		t.Errorf("temp = %v, want 21", got)
	}
	if len(out[0].Values) != 1 {
		t.Errorf("Values gained a key: %v", out[0].Values)
	}

	// A field present in Values but absent from Fields has empty Usual.
	m = biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}}},
		map[string]float64{"temp": 20, "hum": 50},
		map[string]float64{"temp": 20, "hum": 50},
	)
	out = (biasFixed{}).Apply(m, 10)
	if got := out[0].Values["temp"]; got != 21 {
		t.Errorf("temp = %v, want 21", got)
	}
	if got := out[0].Values["hum"]; got != 60 {
		t.Errorf("hum = %v, want 60 (raw strength)", got)
	}
}

func TestBiasFixedAddsToCurrentSentValue(t *testing.T) {
	m := biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}}},
		map[string]float64{"temp": 20},
		map[string]float64{"temp": 25},
	)
	out := (biasFixed{}).Apply(m, 10)
	if got := out[0].Values["temp"]; got != 26 {
		t.Errorf("temp = %v, want 26 (25 + 1)", got)
	}
}

func TestBiasFixedStrengthZeroLeavesValuesAlone(t *testing.T) {
	m := biasMessage(0,
		map[string]device.Field{"temp": {Usual: [2]float64{0, 10}}},
		map[string]float64{"temp": 20},
		map[string]float64{"temp": 20, "extra": 7},
	)
	out := (biasFixed{}).Apply(m, 0)
	if got := out[0].Values["temp"]; got != 20 {
		t.Errorf("temp = %v, want 20", got)
	}
	if got := out[0].Values["extra"]; got != 7 {
		t.Errorf("extra = %v, want 7", got)
	}
}

func TestBiasSlowFirstReadingHasNoJump(t *testing.T) {
	mod := newBiasSlow(slowRamp)
	f := map[string]device.Field{"temp": {Usual: [2]float64{0, 100}}}
	m := biasMessage(2*time.Second, f, map[string]float64{"temp": 50}, map[string]float64{"temp": 50})
	out := mod.Apply(m, 10)
	if got := out[0].Values["temp"]; got != 50 {
		t.Errorf("first temp = %v, want 50 (no jump)", got)
	}
}

func TestBiasSlowRampsAndCaps(t *testing.T) {
	mod := newBiasSlow(slowRamp)
	fields := map[string]device.Field{"temp": {Usual: [2]float64{0, 100}}} // full offset 10
	at := func(d time.Duration) float64 {
		m := biasMessage(d, fields, map[string]float64{"temp": 50}, map[string]float64{"temp": 50})
		return mod.Apply(m, 10)[0].Values["temp"]
	}
	if got := at(2 * time.Second); got != 50 {
		t.Fatalf("start = %v, want 50", got)
	}
	start := 2 * time.Second
	check := func(name string, got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("quarter", at(start+slowRamp/4), 52.5)
	check("half", at(start+slowRamp/2), 55)
	check("full", at(start+slowRamp), 60)
	check("beyond", at(start+2*slowRamp), 60)
}

func TestBiasSlowEmptyUsualMissingFieldAndZero(t *testing.T) {
	fields := map[string]device.Field{"temp": {}} // Usual empty: strength is units
	mod := newBiasSlow(slowRamp)
	msg := func(d time.Duration, s float64) device.Message {
		return biasMessage(d, fields,
			map[string]float64{"temp": 20},
			map[string]float64{"temp": 20},
		)
	}
	out := mod.Apply(msg(0, 4), 4)
	if got := out[0].Values["temp"]; got != 20 {
		t.Fatalf("first = %v, want 20", got)
	}
	out = mod.Apply(msg(slowRamp, 4), 4)
	if got := out[0].Values["temp"]; got != 24 {
		t.Errorf("full temp = %v, want 24", got)
	}
	if _, ok := out[0].Values["extra"]; ok {
		t.Errorf("module wrote a field that was not in the message: %v", out[0].Values)
	}

	zero := newBiasSlow(slowRamp)
	out = zero.Apply(msg(0, 0), 0)
	out = zero.Apply(msg(slowRamp, 0), 0)
	if got := out[0].Values["temp"]; got != 20 {
		t.Errorf("strength 0 temp = %v, want 20", got)
	}
}

func TestBiasSlowStateIsPerInstance(t *testing.T) {
	f := map[string]device.Field{"temp": {Usual: [2]float64{0, 100}}}
	mk := func(d time.Duration) device.Message {
		return biasMessage(d, f, map[string]float64{"temp": 50}, map[string]float64{"temp": 50})
	}
	first, second := newBiasSlow(slowRamp), newBiasSlow(slowRamp)
	first.Apply(mk(0), 10)
	// The second instance starts its own clock.
	out := second.Apply(mk(slowRamp), 10)
	if got := out[0].Values["temp"]; got != 50 {
		t.Errorf("second instance first temp = %v, want 50", got)
	}
}

func TestBiasSkipsConstantUsual(t *testing.T) {
	fields := map[string]device.Field{
		"inco2": {Usual: [2]float64{1, 1}},   // constant sensor: no bias
		"temp":  {Usual: [2]float64{10, 30}}, // 20 wide; 10% = 2
	}
	mk := func(d time.Duration) device.Message {
		return biasMessage(d, fields,
			map[string]float64{"inco2": 1, "temp": 20},
			map[string]float64{"inco2": 1, "temp": 20},
		)
	}

	out := (biasFixed{}).Apply(mk(0), 10)
	if got := out[0].Values["inco2"]; got != 1 {
		t.Errorf("biasFixed inco2 = %v, want 1 (constant field untouched)", got)
	}
	if got := out[0].Values["temp"]; got != 22 {
		t.Errorf("biasFixed temp = %v, want 22", got)
	}

	slow := newBiasSlow(slowRamp)
	out = slow.Apply(mk(0), 10)
	out = slow.Apply(mk(slowRamp/2), 10)
	if got := out[0].Values["inco2"]; got != 1 {
		t.Errorf("biasSlow inco2 = %v, want 1 (constant field untouched)", got)
	}
	if math.Abs(out[0].Values["temp"]-21) > 1e-9 {
		t.Errorf("biasSlow temp = %v, want 21", out[0].Values["temp"])
	}
}

func TestBiasSlowRampVariants(t *testing.T) {
	cases := []struct {
		name string
		ramp time.Duration
	}{
		{"bias-slow", slowRamp},
		{"bias-slow-2m", slowRamp2m},
		{"bias-slow-5m", slowRamp5m},
	}
	fields := map[string]device.Field{"temp": {Usual: [2]float64{0, 100}}}
	mk := func(d time.Duration) device.Message {
		return biasMessage(d, fields, map[string]float64{"temp": 50}, map[string]float64{"temp": 50})
	}
	for _, c := range cases {
		mod, ok := device.NewModule(c.name)
		if !ok {
			t.Errorf("module %q not registered", c.name)
			continue
		}
		if got := mod.Apply(mk(0), 10)[0].Values["temp"]; got != 50 {
			t.Errorf("%s first = %v, want 50", c.name, got)
		}
		if got := mod.Apply(mk(c.ramp/2), 10)[0].Values["temp"]; math.Abs(got-55) > 1e-9 {
			t.Errorf("%s half = %v, want 55", c.name, got)
		}
		if got := mod.Apply(mk(c.ramp), 10)[0].Values["temp"]; math.Abs(got-60) > 1e-9 {
			t.Errorf("%s full = %v, want 60", c.name, got)
		}
	}
}

func TestBiasRegistered(t *testing.T) {
	for _, name := range []string{"bias", "bias-slow", "bias-slow-2m", "bias-slow-5m"} {
		if _, ok := device.NewModule(name); !ok {
			t.Errorf("module %q not registered", name)
		}
	}
}

func TestBiasFieldSelection(t *testing.T) {
	fields := map[string]device.Field{
		"temp": {Usual: [2]float64{0, 10}},
		"hum":  {Usual: [2]float64{0, 100}},
	}
	mk := func(selected []string) device.Message {
		m := biasMessage(0, fields,
			map[string]float64{"temp": 20, "hum": 50},
			map[string]float64{"temp": 20, "hum": 50},
		)
		m.Selected = selected
		return m
	}

	out := (biasFixed{}).Apply(mk([]string{"temp"}), 10)
	if out[0].Values["temp"] != 21 || out[0].Values["hum"] != 50 {
		t.Errorf("selected temp = %v, want temp 21, hum 50", out[0].Values)
	}
	out = (biasFixed{}).Apply(mk([]string{"temp", "hum"}), 10)
	if out[0].Values["temp"] != 21 || out[0].Values["hum"] != 60 {
		t.Errorf("selected temp+hum = %v, want temp 21, hum 60", out[0].Values)
	}
	out = (biasFixed{}).Apply(mk([]string{"sbp"}), 10)
	if out[0].Values["temp"] != 20 || out[0].Values["hum"] != 50 || len(out[0].Values) != 2 {
		t.Errorf("selected missing field = %v, want unchanged with no new key", out[0].Values)
	}
	out = (biasFixed{}).Apply(mk(nil), 10)
	if out[0].Values["temp"] != 21 || out[0].Values["hum"] != 60 {
		t.Errorf("absent Selected = %v, want all fields changed", out[0].Values)
	}

	slow := newBiasSlow(slowRamp)
	slow.Apply(mk([]string{"temp"}), 10)
	later := mk([]string{"temp"})
	later.Time = slowRamp
	out = slow.Apply(later, 10)
	if out[0].Values["temp"] != 21 || out[0].Values["hum"] != 50 {
		t.Errorf("bias-slow selected temp = %v, want temp 21, hum 50", out[0].Values)
	}
}
