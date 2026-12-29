// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"

	"github.com/AbdullahZeynel/mqttweaver/internal/run"
)

// The commands that the console completes with Tab. A trailing space means that
// an argument follows.
var consoleCommands = []string{
	"plan ", "up ", "ps", "set ", "run ", "pause ", "resume ", "cut ", "stop ", "shell ",
	"replay ", "check ", "decrypt ", "export ", "init ", "modules", "down", "version", "help", "clear", "exit",
}

// console shows the welcome screen and then reads commands until exit or Ctrl-D.
// Each command runs as a separate process, so that Ctrl-C ends the command and
// not the console.
func console() error {
	in, out := int(os.Stdin.Fd()), os.Stdout
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s := screenFor(out)
	s.welcome(out)
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{os.Stdin, out}, s.prompt())
	t.AutoCompleteCallback = complete

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt) // Ctrl-C reaches the running command directly
	defer signal.Stop(interrupts)
	for {
		if cols, rows, err := term.GetSize(int(out.Fd())); err == nil && cols > 0 {
			t.SetSize(cols, rows)
		}
		state, err := term.MakeRaw(in)
		if err != nil {
			return err
		}
		line, err := t.ReadLine()
		if restored := term.Restore(in, state); restored != nil {
			return restored
		}
		if errors.Is(err, io.EOF) { // Ctrl-D, or Ctrl-C at the prompt
			fmt.Fprintln(out)
			return nil
		}
		if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
			return err
		}
		args, err := split(line)
		if err != nil {
			fmt.Fprintln(out, "✗ "+err.Error())
			continue
		}
		if len(args) > 0 && strings.TrimSuffix(filepath.Base(args[0]), ".exe") == "mqttweaver" { // pasted from the documentation
			args = args[1:]
		}
		if len(args) == 0 {
			continue
		}
		switch args[0] {
		case "exit", "quit":
			return nil
		case "clear":
			fmt.Fprint(out, "\x1b[H\x1b[2J")
			continue
		}
		c := exec.Command(exe, args...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, out, os.Stderr
		c.Env = append(os.Environ(), "MQTTWEAVER_NO_BANNER=1") // the spider is already on the screen
		var failed *exec.ExitError
		if err := c.Run(); errors.As(err, &failed) {
			if failed.ExitCode() == -1 { // ended by a signal, after ^C on the same line
				fmt.Fprintln(out)
			}
		} else if err != nil {
			fmt.Fprintln(out, "✗ "+err.Error())
		}
		fmt.Fprintln(out)
	}
}

func (s screen) prompt() string { return s.red + "mqttweaver" + s.reset + " > " }

// split separates a line into words. Quotes keep spaces together.
func split(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	var quote rune
	open := false
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '"' || r == '\'':
			quote, open = r, true
		case r == ' ' || r == '\t':
			if open {
				words, open = append(words, word.String()), false
				word.Reset()
			}
		default:
			word.WriteRune(r)
			open = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is not closed")
	}
	if open {
		words = append(words, word.String())
	}
	return words, nil
}

// complete fills in the command, or a path after it, as far as it is unambiguous.
func complete(line string, pos int, key rune) (string, int, bool) {
	if key != '\t' {
		return "", 0, false
	}
	start := strings.LastIndex(line[:pos], " ") + 1
	word := line[start:pos]
	var found []string
	if strings.TrimSpace(line[:start]) == "" {
		for _, c := range consoleCommands {
			if strings.HasPrefix(c, word) {
				found = append(found, c)
			}
		}
	} else if word != "" && !strings.HasPrefix(word, "-") {
		if first := strings.Fields(line)[0]; first == "plan" || first == "up" {
			for _, name := range run.Examples() {
				if strings.HasPrefix(name, word) {
					found = append(found, name+" ")
				}
			}
		}
		dir, name := filepath.Split(word)
		entries, _ := os.ReadDir(filepath.Join(".", dir))
		if filepath.IsAbs(dir) {
			entries, _ = os.ReadDir(dir)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), name) && (name != "" || e.Name()[0] != '.') {
				path := dir + e.Name()
				if e.IsDir() {
					path += "/"
				}
				found = append(found, path)
			}
		}
	}
	if len(found) == 0 {
		return line, pos, true
	}
	// The first and the last name in order share only what all of them share.
	first, last := slices.Min(found), slices.Max(found)
	n := 0
	for n < len(first) && n < len(last) && first[n] == last[n] {
		n++
	}
	return line[:start] + first[:n] + line[pos:], start + n, true
}
