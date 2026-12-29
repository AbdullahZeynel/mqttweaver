// SPDX-License-Identifier: AGPL-3.0-or-later

// Package terminal holds the spiders of the welcome screen.
package terminal

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

var (
	//go:embed compact.txt
	Compact string
	//go:embed medium.txt
	Medium string
)

// shades are the characters of a drawing, from its lit parts to its dark ones.
const shades = "@%x+:."

// Ink holds the escape sequences a drawing is painted with. An empty Ink
// leaves the drawing plain.
type Ink struct {
	Start, Reset string              // around every line
	Nodes        string              // the clients at the feet
	Shades       [len(shades)]string // one for each character of shades
}

var runs = regexp.MustCompile(`\(@\)|@+|%+|x+|\++|:+|\.+`)

// Paint splits a drawing into lines of equal width and colours them.
func (ink Ink) Paint(art string) (lines []string, width int) {
	lines = strings.Split(strings.TrimSuffix(art, "\n"), "\n")
	for _, line := range lines {
		width = max(width, len(line))
	}
	for i, line := range lines {
		line = runs.ReplaceAllStringFunc(fmt.Sprintf("%-*s", width, line), func(run string) string {
			if run[0] == '(' {
				return ink.Nodes + run
			}
			return ink.Shades[strings.IndexByte(shades, run[0])] + run
		})
		lines[i] = ink.Start + line + ink.Reset
	}
	return lines, width
}
