// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import "github.com/AbdullahZeynel/mqttweaver/device"

func init() {
	device.RegisterModule("drop", func() device.Module { return &drop{} })
}

// drop drops strength percent of readings: 100 drops all, 50 drops every
// other reading, 0 or negative drops none. The accumulator lives in the struct.
type drop struct{ acc float64 }

func (d *drop) Apply(m device.Message, strength float64) []device.Message {
	if !(strength > 0) { // zero, negative or NaN: no drop
		return []device.Message{m}
	}
	if strength >= 100 {
		return nil
	}
	d.acc += strength
	if d.acc >= 100 {
		d.acc -= 100
		return nil
	}
	return []device.Message{m}
}
