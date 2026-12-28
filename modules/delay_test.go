// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func TestDelaySetsDelayInSeconds(t *testing.T) {
	m := device.Message{
		Original: map[string]float64{"temp": 20.5},
		Values:   map[string]float64{"temp": 20.5},
		Fields:   map[string]device.Field{"temp": {Usual: [2]float64{0, 50}}},
	}
	out := (delay{}).Apply(m, 2.5)
	if len(out) != 1 {
		t.Fatalf("got %d messages, want 1", len(out))
	}
	if out[0].Delay != 2500*time.Millisecond {
		t.Errorf("Delay = %v, want 2.5s", out[0].Delay)
	}
	if out[0].Values["temp"] != 20.5 {
		t.Errorf("value = %v, want unchanged 20.5", out[0].Values["temp"])
	}
}

func TestDelayZeroAndNegativeAddNoDelay(t *testing.T) {
	for _, s := range []float64{0, -3} {
		out := (delay{}).Apply(device.Message{Values: map[string]float64{"temp": 20}}, s)
		if len(out) != 1 || out[0].Delay != 0 {
			t.Errorf("strength %v: Delay = %v, want 0", s, out[0].Delay)
		}
	}
}

func TestDelayMissingFieldsAndUsual(t *testing.T) {
	// No Fields, Original or Values: still one delayed message.
	out := (delay{}).Apply(device.Message{}, 3)
	if len(out) != 1 {
		t.Fatalf("got %d messages, want 1", len(out))
	}
	if out[0].Delay != 3*time.Second {
		t.Errorf("Delay = %v, want 3s", out[0].Delay)
	}
	// Empty Usual and a field absent from Fields do not matter.
	m := device.Message{
		Original: map[string]float64{"temp": 21},
		Values:   map[string]float64{"temp": 21, "extra": 4},
		Fields:   map[string]device.Field{"temp": {}},
	}
	out = (delay{}).Apply(m, 1)
	if out[0].Delay != time.Second {
		t.Errorf("Delay = %v, want 1s", out[0].Delay)
	}
	if out[0].Values["temp"] != 21 || out[0].Values["extra"] != 4 {
		t.Errorf("values changed: %v", out[0].Values)
	}
}

func TestDelayRegistered(t *testing.T) {
	if _, ok := device.NewModule("delay"); !ok {
		t.Error("delay not registered")
	}
}
