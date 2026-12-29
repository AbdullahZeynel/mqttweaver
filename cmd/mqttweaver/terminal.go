// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/term"

	"github.com/AbdullahZeynel/mqttweaver/assets/terminal"
	"github.com/AbdullahZeynel/mqttweaver/internal/run"
)

type screen struct {
	cols, rows             int
	red, grey, bold, reset string
	ink                    terminal.Ink // for the spider
}

// The reds of the spider, from its lit parts to its dark ones, as 24-bit
// colours and as numbers of the 256-colour palette.
var (
	reds24  = []string{"2;255;78;84", "2;236;34;43", "2;196;23;31", "2;170;19;27", "2;128;16;22", "2;105;14;19"}
	reds256 = []string{"5;203", "5;196", "5;160", "5;124", "5;88", "5;52"}
)

// Inspect stdout itself. A terminal on stdin or stderr says nothing about
// whether the caller is piping the output to another program.
func screenFor(out *os.File) screen {
	cols, rows, err := term.GetSize(int(out.Fd()))
	if err != nil || os.Getenv("TERM") == "dumb" || os.Getenv("MQTTWEAVER_NO_BANNER") != "" {
		return screen{}
	}
	enableColours(out)
	return newScreen(cols, rows)
}

func newScreen(cols, rows int) screen {
	// Some pseudo-terminals report a size of zero.
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	s := screen{cols: cols, rows: rows}
	if os.Getenv("NO_COLOR") != "" {
		return s
	}
	s.bold, s.reset = "\x1b[1m", "\x1b[0m"
	var reds []string
	colours := strings.ToLower(os.Getenv("COLORTERM"))
	if runtime.GOOS == "windows" { // sets neither COLORTERM nor TERM
		colours = "truecolor"
	}
	switch colours {
	case "truecolor", "24bit":
		s.red = "\x1b[38;2;229;27;36m" // #E51B24
		s.grey = "\x1b[38;2;128;128;128m"
		reds = reds24
	default:
		if strings.Contains(os.Getenv("TERM"), "256color") {
			s.red, s.grey = "\x1b[38;5;196m", "\x1b[38;5;244m"
			reds = reds256
		} else {
			s.red = "\x1b[31m"
		}
	}
	s.ink = terminal.Ink{Start: s.bold, Reset: s.reset, Nodes: "\x1b[39m"}
	for i := range s.ink.Shades {
		s.ink.Shades[i] = s.red
		if reds != nil {
			s.ink.Shades[i] = "\x1b[38;" + reds[i] + "m"
		}
	}
	return s
}

func (s screen) title() string {
	return s.bold + "MQTT" + s.red + "Weaver" + s.reset + "  " + s.grey + "v" + run.Version + s.reset
}

// Keep repeated commands short. Status queries and container subprocesses
// never request a banner.
func (s screen) heading(w io.Writer, command string) {
	if s.cols >= 32 {
		fmt.Fprintf(w, "%s  /  %s\n\n", s.title(), command)
	}
}

// The commands on the welcome screen. A line of the second list is only shown next
// to the larger spider. Together with the title, each list is as tall as its spider.
type hint struct {
	text, what string
	large      bool
}

var hints = []hint{
	{text: "Start with the example"},
	{text: "plan operating-room", what: "preview it offline"},
	{text: "up operating-room", what: "record the network"},
	{},
	{text: "Use your own data"},
	{text: "init <data> <project>", what: "draft a project"},
	{text: "modules", what: "list faults and attacks", large: true},
	{},
	{text: "While it records"},
	{text: "ps", what: "state of the devices"},
	{text: "run <device> <module>", what: "start a module"},
	{text: "set <device> every=1s", what: "change its pace", large: true},
	{text: "pause <device>", what: "hold its messages", large: true},
	{text: "cut <device>", what: "unplug it"},
	{text: "shell <device>", what: "look inside", large: true},
	{},
	{text: "Afterwards"},
	{text: "check <run>", what: "verify the labels"},
	{text: "replay <run>", what: "record it again"},
	{text: "export <run>", what: "write messages.csv", large: true},
	{text: "decrypt <run>", what: "open a TLS capture", large: true},
	{},
	{text: "In this console", large: true},
	{text: "Tab", what: "complete a command", large: true},
	{text: "Up", what: "earlier commands", large: true},
	{text: "Ctrl+C", what: "end what is running", large: true},
	{text: "exit", what: "leave", large: true},
	{large: true},
	{text: "help", what: "all commands"},
}

// guide lays the hints out in lines of at most width columns.
func (s screen) guide(large bool, width int) []string {
	text := []string{s.title(), "Replay sensor data over MQTT", ""}
	for _, h := range hints {
		switch {
		case h.large && !large:
		case h.text == "":
			text = append(text, "")
		case h.what == "":
			text = append(text, s.grey+h.text+s.reset)
		case width < hintWidth:
			text = append(text, h.text)
		default:
			text = append(text, fmt.Sprintf("%-23s%s%s%s", h.text, s.grey, h.what, s.reset))
		}
	}
	return text
}

func (s screen) welcome(w io.Writer) {
	medium, wide := s.ink.Paint(terminal.Medium)
	compact, narrow := s.ink.Paint(terminal.Compact)
	const margin = 2 + 3 + 1 // two spaces, a gap of three and a free column, so that nothing wraps
	var text []string
	switch {
	case s.cols >= wide+margin+hintWidth && s.rows >= len(medium)+3:
		text = beside(medium, s.guide(true, hintWidth))
	case s.cols >= narrow+margin+commandWidth && s.rows >= len(compact)+3:
		text = beside(compact, s.guide(false, s.cols-narrow-margin))
	default:
		text = []string{s.title(), "Replay sensor data over MQTT", "", "help" + s.grey + "  all commands" + s.reset}
		if s.cols > narrow && s.rows >= len(compact)+len(text)+4 { // the text goes below the spider
			text = slices.Concat([]string{""}, compact, []string{""}, text, []string{""})
		}
	}
	fmt.Fprintln(w, strings.Join(text, "\n"))
}

const (
	commandWidth = 28 // the longest line without explanations
	hintWidth    = 46 // the longest line with them
)

// beside puts the text to the right of the spider. Both start on the same line.
func beside(art, text []string) []string {
	for i := range art {
		art[i] = "  " + art[i]
		if i < len(text) {
			art[i] += "   " + text[i]
		}
	}
	return slices.Concat([]string{""}, art, []string{""})
}
