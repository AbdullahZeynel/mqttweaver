// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func dropMessage(v float64) device.Message {
	return device.Message{
		Original: map[string]float64{"temp": v},
		Values:   map[string]float64{"temp": v},
		Fields:   map[string]device.Field{"temp": {Usual: [2]float64{0, 50}}},
	}
}

func TestDropPercentPattern(t *testing.T) {
	mod := &drop{}
	var kept []int
	for i := range 6 {
		out := mod.Apply(dropMessage(float64(10+i)), 50)
		if len(out) == 0 {
			continue
		}
		kept = append(kept, i)
		if out[0].Values["temp"] != float64(10+i) {
			t.Errorf("reading %d value = %v, want unchanged", i, out[0].Values["temp"])
		}
	}
	if len(kept) != 3 || kept[0] != 0 || kept[1] != 2 || kept[2] != 4 {
		t.Errorf("kept = %v, want [0 2 4]", kept)
	}
}

func TestDropQuarterAndAllNone(t *testing.T) {
	mod := &drop{}
	dropped := 0
	for i := range 8 {
		if len(mod.Apply(dropMessage(float64(i)), 25)) == 0 {
			dropped++
		}
	}
	if dropped != 2 {
		t.Errorf("25%% dropped %d of 8, want 2", dropped)
	}
	for _, s := range []float64{100, 150} {
		all := &drop{}
		for i := range 4 {
			if out := all.Apply(dropMessage(float64(i)), s); len(out) != 0 {
				t.Errorf("strength %v should drop all, kept %d", s, len(out))
			}
		}
	}
	for _, s := range []float64{0, -10} {
		none := &drop{}
		for i := range 4 {
			out := none.Apply(dropMessage(float64(i)), s)
			if len(out) != 1 || out[0].Values["temp"] != float64(i) {
				t.Errorf("strength %v should pass reading unchanged, got %v", s, out)
			}
		}
	}
}

func TestDropStateIsPerInstance(t *testing.T) {
	a, b := &drop{}, &drop{}
	if len(a.Apply(dropMessage(1), 50)) != 1 {
		t.Fatal("first instance first reading should pass")
	}
	// A fresh instance starts its own accumulator.
	if len(b.Apply(dropMessage(2), 50)) != 1 {
		t.Error("second instance first reading should pass")
	}
	if len(a.Apply(dropMessage(3), 50)) != 0 {
		t.Error("first instance second reading should be dropped")
	}
}

func TestDropRegistered(t *testing.T) {
	if _, ok := device.NewModule("drop"); !ok {
		t.Error("drop not registered")
	}
}
