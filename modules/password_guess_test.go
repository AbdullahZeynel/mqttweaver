// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func TestPasswordGuessPeriod(t *testing.T) {
	cases := []struct {
		s float64
		w time.Duration
	}{
		{10, 100 * time.Millisecond},
		{2, 500 * time.Millisecond},
	}
	for _, c := range cases {
		got, err := guessPeriod(c.s)
		if err != nil || got != c.w {
			t.Errorf("guessPeriod(%v) = %v, %v; want %v", c.s, got, err, c.w)
		}
	}
	for _, s := range []float64{0, -1} {
		if _, err := guessPeriod(s); err == nil {
			t.Errorf("guessPeriod(%v) should fail", s)
		}
	}
}

func TestPasswordGuessCredentials(t *testing.T) {
	deviceEnv := device.Env{Device: "cpu", Username: "cpu", Password: "pw"}
	if u, p := guessCredentials(deviceEnv, 0, false); u != "cpu" || p != "pw-wrong" {
		t.Errorf("default attempt = %q/%q, want cpu/pw-wrong", u, p)
	}
	if _, p := guessCredentials(deviceEnv, 999, false); p == "pw" {
		t.Error("default program must never try the right password")
	}
	if _, p := guessCredentials(deviceEnv, 0, true); p != "pw-wrong" {
		t.Errorf("success first pass = %q, want wrong", p)
	}
	if _, p := guessCredentials(deviceEnv, passwordGuessSuccess, true); p != "pw" {
		t.Errorf("success at threshold = %q, want valid", p)
	}
	guest := device.Env{Device: "guest"}
	if u, p := guessCredentials(guest, 0, false); u != "guest" || p != "wrong" {
		t.Errorf("guest attempt = %q/%q, want guest/wrong", u, p)
	}
	if _, p := guessCredentials(guest, 999, true); p != "wrong" {
		t.Error("guest has no password, must keep failing")
	}
}

func TestPasswordGuessRejectsZeroStrength(t *testing.T) {
	if err := (passwordGuess{}).Run(context.Background(), device.Env{Device: "cpu", Strength: 0}); err == nil {
		t.Error("strength 0 should be rejected")
	}
}

func TestPasswordGuessRegistered(t *testing.T) {
	for _, name := range []string{"password-guess", "password-guess-success"} {
		if _, ok := device.NewProgram(name); !ok {
			t.Errorf("%s not registered", name)
		}
	}
}
