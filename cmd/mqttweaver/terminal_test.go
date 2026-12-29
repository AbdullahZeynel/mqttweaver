// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/assets/terminal"
	"github.com/AbdullahZeynel/mqttweaver/internal/run"
)

func TestWelcome(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm-256color")
	for _, tc := range []struct {
		cols, rows int
		art        string
	}{
		{211, 51, "medium"}, {117, 35, "medium"},
		{117 - 1, 35, "compact"}, {117, 34, "compact"}, {80, 24, "compact"}, {0, 0, "compact"},
		{80, 23, "compact"}, {79, 35, "compact"}, {36, 35, "compact"},
		{69, 24, "compact"}, {68, 24, ""}, {80, 22, ""}, {68, 27, ""}, {35, 60, ""}, {40, 12, ""},
	} {
		s := newScreen(tc.cols, tc.rows)
		var out strings.Builder
		s.welcome(&out)
		text := out.String()
		if strings.Contains(text, "\x1b") || !strings.Contains(text, "MQTTWeaver  v"+run.Version) || !strings.Contains(text, "help") {
			t.Errorf("unexpected plain welcome at %dx%d:\n%s", s.cols, s.rows, text)
		}
		if strings.Count(text, "\n") >= s.rows {
			t.Errorf("welcome exceeds %d rows", s.rows)
		}
		for line := range strings.SplitSeq(text, "\n") {
			if len(line) >= s.cols {
				t.Errorf("line wraps at %d columns: %q", s.cols, line)
			}
		}
		for name, art := range map[string]string{"medium": terminal.Medium, "compact": terminal.Compact} {
			missing := 0
			lines, _ := terminal.Ink{}.Paint(art)
			for _, line := range lines {
				if !strings.Contains(text, line) {
					missing++
				}
			}
			if (missing == 0) != (name == tc.art) {
				t.Errorf("%dx%d: %d of %d lines of the %s spider are missing", s.cols, s.rows, missing, len(lines), name)
			}
		}
	}
}

func TestTerminalColours(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	for _, tc := range []struct{ term, colour, red, lit, dark string }{
		{"xterm-256color", "truecolor", "\x1b[38;2;229;27;36m", "\x1b[38;2;255;78;84m", "\x1b[38;2;128;16;22m"},
		{"xterm-256color", "", "\x1b[38;5;196m", "\x1b[38;5;203m", "\x1b[38;5;88m"},
		{"linux", "", "\x1b[31m", "\x1b[31m", "\x1b[31m"},
	} {
		if runtime.GOOS == "windows" && tc.colour == "" {
			continue // always 24-bit colours
		}
		t.Setenv("TERM", tc.term)
		t.Setenv("COLORTERM", tc.colour)
		var out strings.Builder
		newScreen(80, 24).welcome(&out)
		if !strings.Contains(out.String(), tc.red+"Weaver\x1b[0m") {
			t.Errorf("missing colour on %s, %s", tc.term, tc.colour)
		}
		// The first line has two nodes, the second one ends in a dark shade.
		for _, part := range []string{"\x1b[1m        \x1b[39m(@)", tc.lit + "@" + tc.dark + ":  "} {
			if !strings.Contains(out.String(), part) {
				t.Errorf("%s, %s: missing %q", tc.term, tc.colour, part)
			}
		}
	}
}

func TestPipeGetsPlainHelpAndNoHeading(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	t.Setenv("NO_COLOR", "")
	t.Setenv("MQTTWEAVER_NO_BANNER", "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	var out strings.Builder
	screenFor(w).heading(&out, "plan")
	if out.Len() != 0 {
		t.Fatalf("unexpected output in a pipe:\n%s", out.String())
	}
}

// The text next to a spider starts on its first line and ends on its last one.
func TestGuideIsAsTallAsTheSpider(t *testing.T) {
	for name, tc := range map[string]struct {
		art   string
		large bool
	}{"medium": {terminal.Medium, true}, "compact": {terminal.Compact, false}} {
		art, _ := terminal.Ink{}.Paint(tc.art)
		if text := (screen{}).guide(tc.large, hintWidth); len(text) != len(art) || text[len(text)-1] == "" {
			t.Errorf("%s: %d lines of text next to %d lines", name, len(text), len(art))
		}
	}
	for _, line := range (screen{}).guide(true, hintWidth) {
		if len(line) > hintWidth {
			t.Errorf("wider than %d columns: %q", hintWidth, line)
		}
	}
	for _, line := range (screen{}).guide(false, commandWidth) {
		if len(line)-len("v"+run.Version) > commandWidth {
			t.Errorf("wider than %d columns: %q", commandWidth, line)
		}
	}
}

func TestExamplePlan(t *testing.T) {
	t.Setenv("MQTTWEAVER_HOME", "../..")
	const project = "operating-room"
	for _, args := range [][]string{
		{project, "--for", "2m", "--summary"},
		{"--summary", "../../projects/" + project, "--for", "2m"},
		{project, "--for", "2m"},
	} {
		o, err := options("plan", args)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		o.Out = &out
		if err := run.Plan(o); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, "5 devices, 1 listener, will take 00:02:00") || !strings.HasSuffix(text, "441 messages in all.\n") {
			t.Errorf("unexpected plan for %v:\n%s", args, text)
		}
		for _, sample := range []string{"10.77.0.11", "ge-solar-8000m", "or/1/monitor", "first messages"} {
			if strings.Contains(text, sample) == slices.Contains(args, "--summary") {
				t.Errorf("unexpected visibility of %q for %v", sample, args)
			}
		}
	}
	for _, name := range []string{"up", "replay"} {
		if _, err := options(name, []string{project, "--summary"}); err == nil {
			t.Errorf("%s accepted --summary", name)
		}
	}
}
