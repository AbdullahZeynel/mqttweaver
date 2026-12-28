// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func TestFalsePublishCandidate(t *testing.T) {
	own := map[string]bool{"or/1/bis": true}
	cases := []struct {
		topic string
		want  bool
	}{
		{"or/1/monitor", true},
		{"or/1/bis", false},
		{"$SYS/broker/uptime", false},
		{"", false},
	}
	for _, c := range cases {
		if got := falsePublishCandidate(c.topic, own); got != c.want {
			t.Errorf("falsePublishCandidate(%q) = %v, want %v", c.topic, got, c.want)
		}
	}
}

func TestFalsePublishPeriod(t *testing.T) {
	if got, err := falsePublishPeriod(2); err != nil || got != 500*time.Millisecond {
		t.Errorf("falsePublishPeriod(2) = %v, %v; want 500ms", got, err)
	}
	for _, s := range []float64{0, -1} {
		if _, err := falsePublishPeriod(s); err == nil {
			t.Errorf("falsePublishPeriod(%v) should fail", s)
		}
	}
}

func TestFalsePublishRejectsZeroStrength(t *testing.T) {
	if err := (&falsePublish{}).Run(context.Background(), device.Env{Device: "climate", Strength: 0}); err == nil {
		t.Error("strength 0 should be rejected")
	}
}

func TestFalsePublishRegistered(t *testing.T) {
	if _, ok := device.NewProgram("false-publish"); !ok {
		t.Error("false-publish not registered")
	}
}
