// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

// Ramp length is encoded in the module name because Apply only gets strength.
const (
	slowRamp   = 15 * time.Minute
	slowRamp2m = 2 * time.Minute
	slowRamp5m = 5 * time.Minute
)

func init() {
	device.RegisterModule("bias", func() device.Module { return biasFixed{} })
	device.RegisterModule("bias-slow", func() device.Module { return newBiasSlow(slowRamp) })
	device.RegisterModule("bias-slow-2m", func() device.Module { return newBiasSlow(slowRamp2m) })
	device.RegisterModule("bias-slow-5m", func() device.Module { return newBiasSlow(slowRamp5m) })
}

// biasFixed adds a fixed offset to m.Values. strength is a percentage of
// Fields[name].Usual, or the offset in units when Usual is empty; a constant
// Usual gets no offset. Limits are not clamped.
type biasFixed struct{}

func (biasFixed) Apply(m device.Message, strength float64) []device.Message {
	addBias(m, strength)
	return []device.Message{m}
}

// biasSlow ramps the offset from zero over time. Its clock lives in the struct.
type biasSlow struct {
	ramp    time.Duration
	start   time.Duration
	started bool
}

func newBiasSlow(ramp time.Duration) *biasSlow { return &biasSlow{ramp: ramp} }

func (b *biasSlow) Apply(m device.Message, strength float64) []device.Message {
	if !b.started {
		b.start, b.started = m.Time, true
	}
	elapsed := m.Time - b.start
	if elapsed <= 0 {
		return []device.Message{m}
	}
	ramp := b.ramp
	if ramp <= 0 {
		ramp = slowRamp
	}
	share := float64(elapsed) / float64(ramp)
	if share > 1 {
		share = 1
	}
	addBias(m, strength*share)
	return []device.Message{m}
}

// addBias only touches selected fields already present in m.Values.
func addBias(m device.Message, strength float64) {
	if strength == 0 {
		return
	}
	for name := range m.Values {
		if !m.Selects(name) {
			continue
		}
		m.Values[name] += biasOffset(m.Fields[name], strength)
	}
}

// biasOffset: zero range means units, equal nonzero ends mean a constant field.
func biasOffset(f device.Field, strength float64) float64 {
	lo, hi := f.Usual[0], f.Usual[1]
	switch {
	case lo == 0 && hi == 0:
		return strength
	case hi <= lo:
		return 0
	default:
		return strength / 100 * (hi - lo)
	}
}
