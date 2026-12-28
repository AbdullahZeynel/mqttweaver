// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// run is a run folder: run.json and the evidence the checks work on.
type run struct {
	Start  int64   `json:"start_us"`
	End    int64   `json:"end_us"`
	Speed  float64 `json:"speed"`
	Window struct {
		From int64 `json:"from_us"`
		To   int64 `json:"to_us"`
	} `json:"window"`
	Data struct {
		Dir       string `json:"dir"`
		Layout    string `json:"layout"`
		File      string `json:"file"`
		Delimiter string `json:"delimiter"`
		Time      struct {
			Column string `json:"column"`
			Unit   string `json:"unit"`
			Format string `json:"format"` // unit date: Go time layout
		} `json:"time"`
		Sensor  string `json:"sensor"` // layout long: column with the field name
		Value   string `json:"value"`  // layout long: column with the value
		Missing []text `json:"missing"`
	} `json:"data"`
	Broker struct {
		host
		Port   int  `json:"port"`
		WSPort int  `json:"ws_port"` // MQTT inside WebSocket; 0 if unused
		TLS    bool `json:"tls"`
	} `json:"broker"`
	Devices   []*device   `json:"devices"`
	Listeners []*listener `json:"listeners"`
	Machines  []*host     `json:"machines"`

	dir          string
	commands     []*command
	attacks      timeline // all attacks
	interference timeline // the attacks and faults with traffic of their own

	sourceErr   error // the source data could not be read
	infiniteErr error // the source data holds an infinite value

	frames    frames
	framesErr error // capture.pcap could not be read

	contents   contents       // of all publications: expected, logged and captured
	packets    list[packet]   // in capture order
	conns      []*conn        // in the order of their first packet
	foreign    list[outgoing] // the publications of programs and external machines
	packetsErr error          // the packets could not be read
}

// host is a participant of the network. All but the broker have a log.
type host struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Client string `json:"client"`

	log    list[logRow]
	logErr error
}

type device struct {
	host
	Kind    string          `json:"kind"`
	Via     string          `json:"via"`
	Topic   string          `json:"topic"`
	Phase   int64           `json:"tick_phase_us"`
	Where   map[string]text `json:"where"`
	NoValue struct {
		How   string `json:"how"`
		Field string `json:"field"`
		Codes []text `json:"codes"`
	} `json:"no_value"`
	Send struct {
		When      string  `json:"when"`
		Every     int64   `json:"every_us"`
		MinChange float64 `json:"min_change"`
		Merge     bool    `json:"merge"`
		Split     string  `json:"split"`
		As        string  `json:"as"`
		Template  string  `json:"template"`
		Item      string  `json:"item"`
		Missing   *text   `json:"missing"` // text for an absent field; nil leaves the field out
		TopicForm string  `json:"topic_form"`
	} `json:"send"`
	MQTT struct {
		QoS        byte   `json:"qos"`
		Retain     bool   `json:"retain"`
		Keepalive  int    `json:"keepalive_s"`
		Clean      bool   `json:"clean_session"`
		Connection string `json:"connection"`
		Transport  string `json:"transport"`
	} `json:"mqtt"`
	Status struct {
		Enabled bool   `json:"enabled"`
		Topic   string `json:"topic"`
		Online  string `json:"online"`
		Offline string `json:"offline"`
		QoS     byte   `json:"qos"`
		Retain  bool   `json:"retain"`
	} `json:"status"`
	Messages []group        `json:"messages"`
	Link     map[string]any `json:"link"` // configured delay, jitter, loss and rate

	readings []readings      // per group, rebuilt from the source
	skips    map[string]skip // per field
	outside  int             // number of values outside the window

	commands   []*command // those given to it
	cuts       []*command
	rejoins    []*logRow      // valid rejoin lines: the after-effect of all commands is over
	usualDelay int64          // the usual delay of its messages (§7)
	expected   []message      // in order of time
	merged     [][]groupRow   // the readings of the expected messages, if the gateway merges its groups
	published  list[outgoing] // its own publications in the capture
}

// group is a set of fields that the device reports in one message.
type group struct {
	Name   string  `json:"name"`
	Within int64   `json:"within_us"` // the time span M of §2.4
	Fields []field `json:"fields"`
}

type field struct {
	Name     string `json:"name"`
	Key      string `json:"key"` // name in the payload
	Unit     string `json:"unit"`
	Decimals *int   `json:"decimals"` // resolution of the device; nil if unknown
	Source   string `json:"source"`   // column, field name or file in the source
	Shift    int64  `json:"shift_us"` // added to the recorded time
	Missing  []text `json:"missing"`  // codes for "no value", in addition to those of the source
}

type listener struct {
	host
	Topics []string `json:"topics"`
}

// command is one line of commands.jsonl.
type command struct {
	At     int64  `json:"at_us"`
	Event  int    `json:"event"`
	Device string `json:"device"`
	Text   string `json:"text"`
	As     string `json:"as"`

	verb       string
	kind       string // of run: module or program
	every      int64  // of set: the time between two beats
	end        int64
	restored   int64 // of cut: when the device was reachable again
	hasTraffic bool  // it opened connections of its own
}

// text is a string that may also be written as a bare JSON number.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	if b[0] != '"' {
		*t = text(b)
		return nil
	}
	return json.Unmarshal(b, (*string)(t))
}

// open reads the run folder. Only run.json is required; the error of a missing
// log is kept and blocks the checks that need this log.
func open(dir string) (*run, error) {
	data, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		return nil, err
	}
	r := &run{dir: dir}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("run.json: %w", err)
	}
	if r.Speed == 0 {
		r.Speed = 1
	}
	for _, d := range r.Devices {
		r.readLog(&d.host, "devices")
	}
	for _, m := range r.Machines {
		r.readLog(m, "machines")
	}
	err = eachJSON(filepath.Join(dir, "commands.jsonl"), func(c *command) {
		given := *c
		given.verb, _, _ = strings.Cut(c.Text, " ")
		r.commands = append(r.commands, &given)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) { // without a command there is no file
		return nil, err
	}
	r.resolveCommands()
	r.assignCommands()
	return r, nil
}

func (r *run) readLog(h *host, kind string) {
	rows := logReader{contents: &r.contents, common: map[commonFields]*commonFields{}}
	h.logErr = eachJSON(filepath.Join(r.dir, kind, h.Name, "log.jsonl"), func(l *logLine) { h.log.add(rows.row(l)) })
	if h.logErr != nil {
		h.log = list[logRow]{}
	}
}

// resolveCommands determines what the commands were from their lines in the logs of
// all hosts.
func (r *run) resolveCommands() {
	var lines []*logRow
	collect := func(h *host) {
		for _, l := range h.log.all() {
			if l.Type == "command" || l.Type == "command-end" {
				lines = append(lines, l)
			}
		}
	}
	for _, d := range r.Devices {
		collect(&d.host)
	}
	for _, m := range r.Machines {
		collect(m)
	}
	for _, c := range r.commands {
		r.resolve(c, lines)
	}
}

// assignCommands gives every device its commands.
func (r *run) assignCommands() {
	for _, d := range r.Devices {
		d.commands = slices.DeleteFunc(slices.Clone(r.commands), func(c *command) bool { return c.Device != d.Name })
	}
	r.attacks = newTimeline(r.commands, func(c *command) bool { return c.class() == attack })
}

// resolve determines when a command began and ended and whether it was a module
// or a program. The log of the host that carried it out has precedence. Without
// such a line, "for=" gives the end; without that, a command lasts until the
// end of the run, or ends at once if it has no duration, like "stop".
func (r *run) resolve(c *command, lines []*logRow) {
	c.end = c.At
	if c.lasts() {
		c.end = max(r.End, c.At)
	}
	for word := range strings.FieldsSeq(c.Text) {
		name, value, _ := strings.Cut(word, "=")
		duration, err := time.ParseDuration(value)
		if err == nil && name == "for" {
			c.end = c.At + duration.Microseconds()
		}
		if err == nil && name == "every" {
			c.every = duration.Microseconds()
		}
	}
	for _, l := range lines {
		switch {
		case l.Event != c.Event:
		case l.Type == "command":
			c.At, c.kind = min(c.At, l.At), l.Kind
		default:
			c.end = l.At
		}
	}
}

// lasts reports whether the command has a duration.
func (c *command) lasts() bool {
	return slices.Contains([]string{"run", "set", "pause", "cut"}, c.verb)
}

// timeline tells which command was active at a moment or had ended less than
// attackTail ago. If there are several, it is the first one of the list.
type timeline struct {
	from   []int64    // when the answer changes
	active []*command // from that moment on, nil for none
}

func newTimeline(commands []*command, counts func(*command) bool) timeline {
	commands = slices.DeleteFunc(slices.Clone(commands), func(c *command) bool { return !counts(c) })
	var t timeline
	for _, c := range commands {
		t.from = append(t.from, c.At, c.end+attackTail+1)
	}
	slices.Sort(t.from)
	t.from = slices.Compact(t.from)
	for _, at := range t.from {
		var active *command
		for _, c := range slices.Backward(commands) {
			if c.At <= at && at <= c.end+attackTail {
				active = c
			}
		}
		t.active = append(t.active, active)
	}
	return t
}

func (t *timeline) at(at int64) *command {
	i, exact := slices.BinarySearch(t.from, at)
	if exact {
		i++
	}
	if i == 0 {
		return nil
	}
	return t.active[i-1]
}
