// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	d, c, err := parse("run  store-1 cool-down strength=2.5 for=6m as=normal")
	if err != nil || d != "store-1" || c.Name != "cool-down" || c.Strength != 2.5 || c.ForUS != 360e6 || c.As != "normal" {
		t.Errorf("%s %+v %v", d, c, err)
	}
	for text, class := range map[string]string{"run d m": "attack", "cut d for=5s": "fault", "pause d": "fault", "set d every=1s": "normal"} {
		if _, c, err := parse(text); err != nil || c.As != class {
			t.Errorf("%s: %v %v", text, c.As, err)
		}
	}
	for text, want := range map[string]string{
		"set d": "every", "cut d": "for=", "run d": "module", "fly d": "unknown", "set d speed=3": "speed",
		"run": "incomplete", "run d m as=bad": "bad", "set d every=1s for=abc": "abc",
	} {
		if _, _, err := parse(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want something about %q", text, err, want)
		}
	}
}

func TestParseRejectsBadNumbers(t *testing.T) {
	for _, text := range []string{"run d1 m for=-5s", "run d1 m for=nan", "run d1 m for=0", "run d1 m strength=nan"} {
		if _, c, err := parse(text); err == nil {
			t.Errorf("%q is accepted with for_us=%d; a command ends only if for_us > 0", text, c.ForUS)
		}
	}
}

func TestParseFieldSelection(t *testing.T) {
	_, c, err := parse("run d m strength=2 field=temp,hum")
	if err != nil || c.Strength != 2 || c.Args["field"] != "temp,hum" {
		t.Fatalf("got %+v, %v", c, err)
	}
	for _, text := range []string{"run d m field=", "run d m field=,", "run d m field=temp,", "run d m field=temp,,hum"} {
		if _, _, err := parse(text); err == nil || !strings.Contains(err.Error(), "field") {
			t.Errorf("%q: got %v, want an error about field", text, err)
		}
	}
	if _, _, err := parse("set d field=temp"); err == nil || !strings.Contains(err.Error(), "setting") {
		t.Errorf("set with field=: got %v, want an error about the setting", err)
	}
}
