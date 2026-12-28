// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func staleMessage(group string, t int, v map[string]float64) device.Message {
	return device.Message{
		Group:    group,
		Row:      t,
		Original: cloneValues(v),
		Values:   cloneValues(v),
		Fields:   map[string]device.Field{"temp": {Usual: [2]float64{0, 50}}},
	}
}

func TestStaleReplayBuffersThenRepeatsInOrder(t *testing.T) {
	mod := &staleReplay{}
	// strength 2: first two readings pass live and are buffered.
	if got := mod.Apply(staleMessage("a", 0, map[string]float64{"temp": 10}), 2)[0].Values["temp"]; got != 10 {
		t.Fatalf("first = %v, want 10", got)
	}
	if got := mod.Apply(staleMessage("a", 1, map[string]float64{"temp": 11}), 2)[0].Values["temp"]; got != 11 {
		t.Fatalf("second = %v, want 11", got)
	}
	// Then the buffer repeats: 10, 11, 10.
	for i, want := range []float64{10, 11, 10} {
		got := mod.Apply(staleMessage("a", 2+i, map[string]float64{"temp": 99}), 2)[0].Values["temp"]
		if got != want {
			t.Errorf("stale output %d = %v, want %v", i, got, want)
		}
	}
}

func TestStaleReplayGroupsAndMissingKeys(t *testing.T) {
	mod := &staleReplay{}
	mod.Apply(staleMessage("a", 0, map[string]float64{"temp": 10, "hum": 40}), 1)
	mod.Apply(staleMessage("b", 0, map[string]float64{"temp": 80}), 1)
	if got := mod.Apply(staleMessage("a", 1, map[string]float64{"temp": 99, "hum": 99, "extra": 7}), 1)[0].Values; got["temp"] != 10 || got["hum"] != 40 || got["extra"] != 7 {
		t.Errorf("group a stale output = %v, want temp 10, hum 40, extra 7 untouched", got)
	}
	out := mod.Apply(staleMessage("b", 1, map[string]float64{"temp": 5}), 1)
	if got := out[0].Values["temp"]; got != 80 {
		t.Errorf("group b stale output = %v, want 80 (separate buffer)", got)
	}
	if _, ok := out[0].Values["hum"]; ok {
		t.Error("module wrote a field that was not in the message")
	}
}

func TestStaleReplayZeroNegativeAndCopies(t *testing.T) {
	for _, s := range []float64{0, -2} {
		m := staleMessage("a", 0, map[string]float64{"temp": 22})
		if got := (&staleReplay{}).Apply(m, s)[0].Values["temp"]; got != 22 {
			t.Errorf("strength %v: temp = %v, want 22", s, got)
		}
	}
	mod := &staleReplay{}
	stored := staleMessage("a", 0, map[string]float64{"temp": 10})
	mod.Apply(stored, 1)
	// Mutating the message after storing must not change the buffer.
	stored.Values["temp"] = 77
	if got := mod.Apply(staleMessage("a", 1, map[string]float64{"temp": 99}), 1)[0].Values["temp"]; got != 10 {
		t.Errorf("stale output = %v, want 10 (buffer copied)", got)
	}
}

func TestStaleReplayRegistered(t *testing.T) {
	if _, ok := device.NewModule("stale-replay"); !ok {
		t.Error("stale-replay not registered")
	}
}

func TestStaleReplayFieldSelection(t *testing.T) {
	// Only selected fields are replayed; the others keep the live reading.
	mod := &staleReplay{}
	first := staleMessage("a", 0, map[string]float64{"temp": 10, "hum": 40})
	first.Selected = []string{"temp"}
	mod.Apply(first, 1)
	second := staleMessage("a", 1, map[string]float64{"temp": 99, "hum": 88})
	second.Selected = []string{"temp"}
	out := mod.Apply(second, 1)
	if out[0].Values["temp"] != 10 || out[0].Values["hum"] != 88 {
		t.Errorf("selected temp = %v, want temp 10, hum 88", out[0].Values)
	}

	// Several selected fields are replayed.
	mod = &staleReplay{}
	first = staleMessage("a", 0, map[string]float64{"temp": 10, "hum": 40})
	first.Selected = []string{"temp", "hum"}
	mod.Apply(first, 1)
	second = staleMessage("a", 1, map[string]float64{"temp": 99, "hum": 88})
	second.Selected = []string{"temp", "hum"}
	out = mod.Apply(second, 1)
	if out[0].Values["temp"] != 10 || out[0].Values["hum"] != 40 {
		t.Errorf("selected temp+hum = %v, want temp 10, hum 40", out[0].Values)
	}

	// A selected field missing from the reading is not created.
	mod = &staleReplay{}
	first = staleMessage("a", 0, map[string]float64{"temp": 10})
	first.Selected = []string{"sbp"}
	mod.Apply(first, 1)
	second = staleMessage("a", 1, map[string]float64{"temp": 99})
	second.Selected = []string{"sbp"}
	out = mod.Apply(second, 1)
	if out[0].Values["temp"] != 99 || len(out[0].Values) != 1 {
		t.Errorf("selected missing field = %v, want unchanged reading with no new key", out[0].Values)
	}

	// The buffer keeps all values; selection only controls overwriting.
	mod = &staleReplay{}
	first = staleMessage("a", 0, map[string]float64{"temp": 10, "hum": 40})
	first.Selected = []string{"temp"}
	mod.Apply(first, 1)
	second = staleMessage("a", 1, map[string]float64{"temp": 99, "hum": 88})
	second.Selected = []string{"temp", "hum"}
	out = mod.Apply(second, 1)
	if out[0].Values["temp"] != 10 || out[0].Values["hum"] != 40 {
		t.Errorf("buffer values = %v, want temp 10, hum 40", out[0].Values)
	}

	// Without Selected every field behaves as before.
	mod = &staleReplay{}
	mod.Apply(staleMessage("a", 0, map[string]float64{"temp": 10, "hum": 40}), 1)
	out = mod.Apply(staleMessage("a", 1, map[string]float64{"temp": 99, "hum": 88}), 1)
	if out[0].Values["temp"] != 10 || out[0].Values["hum"] != 40 {
		t.Errorf("absent Selected = %v, want temp 10, hum 40", out[0].Values)
	}
}
