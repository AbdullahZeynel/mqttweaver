// SPDX-License-Identifier: AGPL-3.0-or-later

// Package check audits a finished run: whether the recorded traffic follows
// from the source data and the gateway rules, and whether the labels are right.
//
// It is written against docs/formats.md alone and shares no code with the
// player, so an error in either of them shows up as a difference. A § in the
// comments refers to a section of that document.
package check

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
)

const (
	pass    = "pass"
	fail    = "fail"
	skipped = "skipped"
)

// Report is the content of check.json.
type Report struct {
	Passed bool     `json:"passed"`
	Checks []*Check `json:"checks"`
}

// Check is the result of one of the nine checks (§8).
type Check struct {
	ID       int            `json:"id"`
	Name     string         `json:"name"`
	Status   string         `json:"status"`
	Summary  string         `json:"summary"`
	Numbers  map[string]any `json:"numbers"`
	Examples []string       `json:"examples"`

	problems   int    // violations found
	skipReason string // the first piece of evidence that was missing
}

// failf records one violation. The example names the place (device, group, row,
// field, frame) but no measured value, because the source may be private.
func (c *Check) failf(format string, args ...any) {
	c.problems++
	example := fmt.Sprintf(format, args...)
	if len(c.Examples) < 5 && !slices.Contains(c.Examples, example) {
		c.Examples = append(c.Examples, example)
	}
}

// include adds the violations found by another check. The order of the examples stays
// the same as if this one had found them.
func (c *Check) include(other *Check) {
	c.problems += other.problems
	for _, example := range other.Examples {
		if len(c.Examples) < 5 && !slices.Contains(c.Examples, example) {
			c.Examples = append(c.Examples, example)
		}
	}
}

// skipf records that evidence is missing. The check can then no longer pass,
// but it still fails if it found a violation.
func (c *Check) skipf(format string, args ...any) {
	if c.skipReason == "" {
		c.skipReason = fmt.Sprintf(format, args...)
	}
}

func (c *Check) summaryf(format string, args ...any) { c.Summary = fmt.Sprintf(format, args...) }

func (c *Check) setStatus() {
	switch {
	case c.problems > 0:
		c.Status = fail
	case c.skipReason != "":
		c.Status = skipped
		c.Summary = "not possible: " + c.skipReason
	default:
		c.Status = pass
	}
}

// Write saves the report as check.json.
func (r *Report) Write(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

var marks = map[string]string{pass: "✓", fail: "✗", skipped: "–"}

// Print writes the report for the terminal: one line per check, and the
// examples below a failed one.
func (r *Report) Print(w io.Writer) {
	count := map[string]int{}
	for _, c := range r.Checks {
		count[c.Status]++
		fmt.Fprintf(w, "%s %d %-8s  %s\n", marks[c.Status], c.ID, c.Name, c.Summary)
		if c.Status == fail {
			for _, e := range c.Examples {
				fmt.Fprintf(w, "      %s\n", e)
			}
		}
	}
	fmt.Fprintf(w, "checks: %d passed, %d failed, %d not possible\n", count[pass], count[fail], count[skipped])
}

// num formats a count with thousands separators: 12,345.
func num(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// dec formats a number with one decimal: 0.4.
func dec(v float64) string {
	return strconv.FormatFloat(v, 'f', 1, 64)
}
