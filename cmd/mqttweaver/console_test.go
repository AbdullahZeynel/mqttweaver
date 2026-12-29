// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"testing"
)

func TestSplit(t *testing.T) {
	for line, want := range map[string][]string{
		"":                                  nil,
		"  plan  projects/operating-room ":  {"plan", "projects/operating-room"},
		`init "my data.csv" 'projects/a b'`: {"init", "my data.csv", "projects/a b"},
		`set pump-1 every=20ms ""`:          {"set", "pump-1", "every=20ms", ""},
	} {
		if got, err := split(line); err != nil || !slices.Equal(got, want) {
			t.Errorf("split(%q) = %q, %v; want %q", line, got, err, want)
		}
	}
	if _, err := split(`plan "a b`); err == nil {
		t.Error("an open quote was accepted")
	}
}

func TestComplete(t *testing.T) {
	t.Chdir("../..")
	for line, want := range map[string]string{
		"pl":                     "plan ",
		"up oper":                "up operating-room ",
		"check oper":             "check oper",
		"p":                      "p", // plan, ps and pause
		"rep":                    "replay ",
		"plan proj":              "plan projects/",
		"plan projects/oper":     "plan projects/operating-room/",
		"plan projects/nothing":  "plan projects/nothing",
		"plan projects/x --summ": "plan projects/x --summ",
	} {
		if got, pos, ok := complete(line, len(line), '\t'); !ok || got != want || pos != len(want) {
			t.Errorf("complete(%q) = %q, %d; want %q", line, got, pos, want)
		}
	}
	if _, _, ok := complete("pl", 2, 'a'); ok {
		t.Error("an ordinary key was handled")
	}
}
