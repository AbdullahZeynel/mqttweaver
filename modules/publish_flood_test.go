// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func TestPublishFloodPeriod(t *testing.T) {
	cases := []struct {
		strength float64
		want     time.Duration
	}{
		{20, 50 * time.Millisecond},
		{2.5, 400 * time.Millisecond},
		{1, time.Second},
	}
	for _, c := range cases {
		got, err := floodPeriod(c.strength)
		if err != nil || got != c.want {
			t.Errorf("floodPeriod(%v) = %v, %v; want %v", c.strength, got, err, c.want)
		}
	}
	for _, s := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		if _, err := floodPeriod(s); err == nil {
			t.Errorf("floodPeriod(%v) should fail", s)
		}
	}
}

func TestPublishFloodRunRejectsMissingTopicOrStrength(t *testing.T) {
	if err := (publishFlood{}).Run(context.Background(), device.Env{Strength: 10}); err == nil {
		t.Error("no topics should be rejected")
	}
	if err := (publishFlood{}).Run(context.Background(), device.Env{Topics: []string{"t"}, Strength: 0}); err == nil {
		t.Error("strength 0 should be rejected")
	}
}

func TestPublishFloodRegistered(t *testing.T) {
	if _, ok := device.NewProgram("publish-flood"); !ok {
		t.Error("publish-flood program not registered")
	}
}
