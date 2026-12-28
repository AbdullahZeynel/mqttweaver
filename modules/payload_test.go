// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"testing"
)

func TestPayloadCaptureCopiesFirstPayloadAndQoS(t *testing.T) {
	var c payloadCapture
	if _, _, ok := c.snapshot(); ok {
		t.Fatal("empty capture reported ok")
	}
	src := []byte(`{"temp":20}`)
	if !c.offer(src, 1) {
		t.Fatal("first payload was not accepted")
	}
	src[0] = 'X'
	stored, qos, ok := c.snapshot()
	if !ok || string(stored) != `{"temp":20}` || qos != 1 {
		t.Errorf("snapshot = %q qos %d ok %v, want copied payload and qos 1", stored, qos, ok)
	}
	if c.offer([]byte(`{"temp":21}`), 2) {
		t.Error("a later payload replaced the first")
	}
	stored[0] = 'Y'
	again, qos, ok := c.snapshot()
	if !ok || string(again) != `{"temp":20}` || qos != 1 {
		t.Errorf("second snapshot = %q qos %d ok %v, want copied first payload", again, qos, ok)
	}
}

func TestPayloadCaptureIgnoresEmpty(t *testing.T) {
	var c payloadCapture
	if c.offer(nil, 1) || c.offer([]byte{}, 2) {
		t.Fatal("empty payload was accepted")
	}
	if _, _, ok := c.snapshot(); ok {
		t.Fatal("capture reported ok after only empty payloads")
	}
	if !c.offer([]byte("0"), 0) {
		t.Fatal("non-empty payload was rejected")
	}
	if got, qos, ok := c.snapshot(); !ok || string(got) != "0" || qos != 0 {
		t.Errorf("snapshot = %q qos %d ok %v, want payload 0 and qos 0", got, qos, ok)
	}
}
