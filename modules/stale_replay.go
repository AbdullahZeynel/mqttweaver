// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"math"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterModule("stale-replay", func() device.Module { return &staleReplay{} })
}

// staleReplay buffers the first round(strength) readings per message group and
// then repeats those old values in order. Zero or negative leaves readings
// unchanged. The buffer lives in the struct, per group. Only selected keys
// already in m.Values are overwritten.
type staleReplay struct {
	byGroup map[string]*staleRing
}

type staleRing struct {
	buf  []map[string]float64
	next int
}

func (t *staleReplay) Apply(m device.Message, strength float64) []device.Message {
	if !(strength > 0) {
		return []device.Message{m}
	}
	limit := int(math.Round(strength))
	if limit < 1 {
		limit = 1
	}
	if t.byGroup == nil {
		t.byGroup = map[string]*staleRing{}
	}
	ring := t.byGroup[m.Group]
	if ring == nil {
		ring = &staleRing{}
		t.byGroup[m.Group] = ring
	}
	if len(ring.buf) < limit {
		ring.buf = append(ring.buf, cloneValues(m.Values))
		return []device.Message{m}
	}
	old := ring.buf[ring.next%len(ring.buf)]
	ring.next++
	for name := range m.Values {
		if !m.Selects(name) {
			continue
		}
		if v, ok := old[name]; ok {
			m.Values[name] = v
		}
	}
	return []device.Message{m}
}

func cloneValues(src map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
