// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import "sync"

// payloadCapture stores the first non-empty payload and its QoS, copied so later
// changes to the source slice do not affect it. It is safe for concurrent use
// from an MQTT callback and the publishing loop.
type payloadCapture struct {
	mu      sync.Mutex
	payload []byte
	qos     byte
	ok      bool
}

// offer stores payload and qos if nothing has been captured yet. Empty payloads
// are ignored and return false.
func (c *payloadCapture) offer(payload []byte, qos byte) bool {
	if len(payload) == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok {
		return false
	}
	c.payload = append([]byte(nil), payload...)
	c.qos = qos
	c.ok = true
	return true
}

// snapshot returns a copy of the captured payload and its QoS. ok is false
// until a payload has been captured.
func (c *payloadCapture) snapshot() (payload []byte, qos byte, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ok {
		return nil, 0, false
	}
	return append([]byte(nil), c.payload...), c.qos, true
}
