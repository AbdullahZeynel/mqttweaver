// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import "github.com/AbdullahZeynel/mqttweaver/device"

func init() {
	device.RegisterModule("false-value", func() device.Module { return falseValue{} })
}

// falseValue writes one fixed target per field (FDI), ignoring the live value.
// strength is a position inside Fields[name].Usual (0 ignored, 100 upper end,
// 50 midpoint); with empty Usual it is the target in units. A constant Usual
// keeps its value. Targets are not clamped to Limits.
type falseValue struct{}

func (falseValue) Apply(m device.Message, strength float64) []device.Message {
	if !(strength > 0) {
		return []device.Message{m}
	}
	if strength > 100 {
		strength = 100
	}
	for name := range m.Values {
		if !m.Selects(name) {
			continue
		}
		m.Values[name] = falseValueTarget(m.Fields[name], strength)
	}
	return []device.Message{m}
}

func falseValueTarget(f device.Field, strength float64) float64 {
	lo, hi := f.Usual[0], f.Usual[1]
	switch {
	case lo == 0 && hi == 0:
		return strength
	case hi <= lo:
		return lo
	default:
		return lo + (strength/100)*(hi-lo)
	}
}
