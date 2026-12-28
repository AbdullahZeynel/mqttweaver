// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterModule("delay", func() device.Module { return delay{} })
}

// delay holds each message for strength seconds via m.Delay; Apply never
// sleeps. Zero or negative strength adds no delay. Values and Limits are
// untouched.
type delay struct{}

func (delay) Apply(m device.Message, strength float64) []device.Message {
	if strength <= 0 {
		m.Delay = 0
		return []device.Message{m}
	}
	m.Delay = time.Duration(strength * float64(time.Second))
	return []device.Message{m}
}
