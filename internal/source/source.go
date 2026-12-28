// SPDX-License-Identifier: AGPL-3.0-or-later

// Package source reads the recorded sensor data and splits it into readings:
// the values one device produced at the same moment.
//
// Missing values and "no value" codes are dropped and counted; all other values
// keep their value and time stamp.
package source

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

// Value is a field name and the text that will be sent; in JSON ["tv","412"].
// Was is the recorded text; the player sets it before a module can change Text.
type Value struct{ Field, Text, Was string }

func (v Value) MarshalJSON() ([]byte, error) { return json.Marshal([2]string{v.Field, v.Text}) }

func (v *Value) UnmarshalJSON(b []byte) error {
	var a [2]string
	err := json.Unmarshal(b, &a)
	v.Field, v.Text = a[0], a[1]
	return err
}

// Reading is one line of source.jsonl.
type Reading struct {
	Row   int     `json:"row"`
	T     int64   `json:"t_us"`
	Group string  `json:"group"`
	V     []Value `json:"v"`

	By   []int    `json:"-"` // commands that touched this reading, in order
	Gone []string `json:"-"` // fields a module took out
	Held *Hold    `json:"-"` // set when a module held it back
}

// Hold records the command that delayed a reading, the original send time and
// the length of the delay.
type Hold struct {
	Event    int
	Due, For int64
}

// Skip counts the values of one field that were not used, and why.
type Skip struct {
	Missing int `json:"missing"`
	NoValue int `json:"no_value"`
}

// Stream holds the readings of one device, in a compact form.
type Stream struct {
	Skipped map[string]Skip
	Late    int // rows that were out of time order in the file
	groups  []groupReadings
}

// groupReadings holds the readings of one message group, in order of time.
type groupReadings struct {
	name   string
	fields []string
	times  []int64
	texts  []string // of every field of every reading; "" without a value
}

// Len returns the number of readings.
func (s *Stream) Len() (n int) {
	for _, g := range s.groups {
		n += len(g.times)
	}
	return n
}

// Readings yields the readings in order of time; at the same time, in the order of
// the groups in the template.
func (s *Stream) Readings(yield func(Reading) bool) {
	next := make([]int, len(s.groups))
	for {
		first := -1
		for i, g := range s.groups {
			if next[i] < len(g.times) && (first < 0 || g.times[next[i]] < s.groups[first].times[next[first]]) {
				first = i
			}
		}
		if first < 0 {
			return
		}
		g, row := s.groups[first], next[first]
		next[first]++
		r := Reading{Row: row, T: g.times[row], Group: g.name}
		for i, text := range g.texts[row*len(g.fields) : (row+1)*len(g.fields)] {
			if text != "" {
				r.V = append(r.V, Value{Field: g.fields[i], Text: text})
			}
		}
		if !yield(r) {
			return
		}
	}
}

// Text writes v with the device's resolution, if that does not change it. All
// other values keep the text of the recording.
func Text(v float64, raw string, decimals *int) string {
	raw = strings.TrimSpace(raw)
	if decimals != nil && Fits(v, *decimals) {
		return strconv.FormatFloat(Round(v, *decimals), 'f', -1, 64)
	}
	if jsonNumber.MatchString(raw) {
		return raw
	}
	return strconv.FormatFloat(v, 'f', -1, 64) // ".5" and "+5.2" are not valid JSON
}

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// Fits reports whether v is a number with d decimals. Recordings often store
// 36.3 as 36.29999924, the nearest float32. Such a value fits only if it matches
// that float32 up to the last written digit. If the error is below 1% of the
// resolution, the adjacent float32 values are accepted too, as left by
// arithmetic in 32 bits.
func Fits(v float64, d int) bool {
	s := Round(v, d)
	if math.Abs(s-v) <= math.Abs(v)*1e-12 { // exact, or float64 rounding error
		return true
	}
	written := 0
	if t := strconv.FormatFloat(v, 'f', -1, 64); strings.Contains(t, ".") {
		written = len(t) - strings.IndexByte(t, '.') - 1
	}
	near := 0.5*math.Pow(10, -float64(written)) + math.Abs(v)*1e-15
	exact := float32(s)
	if math.Abs(float64(exact)-v) <= near {
		return true
	}
	up, down := math.Nextafter32(exact, math.MaxFloat32), math.Nextafter32(exact, -math.MaxFloat32)
	next := math.Abs(float64(up)-v) <= near || math.Abs(float64(down)-v) <= near
	return next && math.Abs(v-s) <= 0.01*math.Pow(10, -float64(d))
}

// Round rounds to d decimals and never returns a negative zero.
func Round(v float64, d int) float64 {
	p := math.Pow(10, float64(d))
	if r := math.Round(v*p) / p; r != 0 {
		return r
	}
	return 0
}

// Set is an opened dataset. It implements config.Catalog.
type Set struct {
	data    config.Data
	columns map[string]int
	sensors map[string]bool
}

func Open(d config.Data) (*Set, error) {
	s := &Set{data: d}
	if d.Layout == "files" {
		if st, err := os.Stat(d.Dir); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("data folder not found: %s", d.Dir)
		}
		return s, nil
	}
	t, err := OpenTable(filepath.Join(d.Dir, d.File), d.Comma)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	s.columns = t.columns
	for _, c := range []string{d.Time.Column, d.Sensor, d.Value} {
		if _, ok := s.columns[c]; c != "" && !ok {
			return nil, fmt.Errorf("there is no column %q in the data. Columns: %s", c, strings.Join(t.header, ", "))
		}
	}
	if d.Layout == "long" {
		names, err := s.Distinct(d.Sensor)
		if err != nil {
			return nil, err
		}
		s.sensors = map[string]bool{}
		for _, n := range names {
			s.sensors[n] = true
		}
	}
	return s, nil
}

func (s *Set) Has(ref string) bool {
	switch s.data.Layout {
	case "files":
		st, err := os.Stat(filepath.Join(s.data.Dir, ref))
		return err == nil && !st.IsDir()
	case "long":
		return s.sensors[ref]
	}
	_, ok := s.columns[ref]
	return ok
}

func (s *Set) Distinct(column string) ([]string, error) {
	if s.data.Layout == "files" {
		return nil, errors.New("each does not work with layout: files")
	}
	t, err := OpenTable(filepath.Join(s.data.Dir, s.data.File), s.data.Comma)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	i, ok := t.columns[column]
	if !ok {
		return nil, fmt.Errorf("there is no column %q in the data", column)
	}
	seen := map[string]bool{}
	var out []string
	err = t.Each(func(_ int, r []string) error {
		if v := strings.TrimSpace(r[i]); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
		return nil
	})
	slices.Sort(out)
	return out, err
}

// Load reads the data of every device and fills in spec.Window. A limit above 0
// shortens the window to that much recorded time.
func Load(spec *config.Spec, limit time.Duration) (map[string]*Stream, error) {
	raw := make([]*collector, len(spec.Devices))
	for i := range spec.Devices {
		raw[i] = newCollector(spec, &spec.Devices[i])
	}
	var err error
	if spec.Data.Layout == "files" {
		err = loadFiles(spec, raw)
	} else {
		err = loadTable(spec, raw)
	}
	if err != nil {
		return nil, err
	}
	if err := setWindow(spec, raw); err != nil {
		return nil, err
	}
	if end := spec.Window.FromUS + limit.Microseconds(); limit > 0 {
		spec.Window.ToUS = min(spec.Window.ToUS, end)
	}
	out := map[string]*Stream{}
	for i, c := range raw {
		s := c.stream(spec.Window)
		if s.Len() == 0 {
			return nil, fmt.Errorf("%s: no measurement in the chosen time range", c.dev.Name)
		}
		out[c.dev.Name], raw[i] = s, nil // the points are not needed any more
	}
	return out, nil
}

// point is one value before it is put into a reading.
type point struct {
	t     int64
	text  string
	field int32
	skip  byte // 0 used, 'm' missing, 'n' no value
	first bool // the first one of a table row, or the only one of a row in a per-sensor file
}

type collector struct {
	spec    *config.Spec
	dev     *config.DeviceSpec
	groups  [][]point    // one list per message group
	missing [][][]string // of every field of every group, with those of the project
}

func newCollector(spec *config.Spec, d *config.DeviceSpec) *collector {
	c := &collector{spec: spec, dev: d, groups: make([][]point, len(d.Messages)), missing: make([][][]string, len(d.Messages))}
	for i, g := range d.Messages {
		for _, f := range g.Fields {
			c.missing[i] = append(c.missing[i], slices.Concat(f.Missing, spec.Data.Missing))
		}
	}
	return c
}

func (c *collector) point(group, n int, t int64, text string) (point, error) {
	p, f := point{t: t, field: int32(n)}, &c.dev.Messages[group].Fields[n]
	v, state := parseNumber(text, c.missing[group][n])
	switch {
	case state == 'm':
		p.skip = 'm'
	case state == 'x':
		return p, fmt.Errorf("not a number: %q. If it is a code for a missing value, add it to data.missing", text)
	case c.dev.NoValue.Matches(f.Name, v):
		p.skip = 'n'
	default:
		p.text = Text(v, text, f.Decimals)
	}
	return p, nil
}

// parseNumber returns the value and a state: 0 number, 'm' missing, 'x' not a number.
func parseNumber(text string, missing []string) (float64, byte) {
	text = strings.TrimSpace(text)
	v, err := strconv.ParseFloat(text, 64)
	if text == "" || (err == nil && math.IsNaN(v)) {
		return 0, 'm'
	}
	for _, m := range missing {
		m = strings.TrimSpace(m)
		if text == m {
			return 0, 'm'
		}
		if x, e := strconv.ParseFloat(m, 64); e == nil && err == nil && x == v {
			return 0, 'm'
		}
	}
	if err != nil || math.IsInf(v, 0) {
		return 0, 'x'
	}
	return v, 0
}

func loadFiles(spec *config.Spec, all []*collector) error {
	for _, c := range all {
		for g, group := range c.dev.Messages {
			for n, f := range group.Fields {
				t, err := OpenTable(filepath.Join(spec.Data.Dir, f.Source), spec.Data.Comma)
				if err != nil {
					return err
				}
				err = t.Each(func(line int, r []string) error {
					if len(r) < 2 {
						return fmt.Errorf("%s line %d: expected two columns", f.Source, line)
					}
					at, err := parseTime(r[0], spec.Data.Time)
					if err != nil {
						return fmt.Errorf("%s line %d: %w", f.Source, line, err)
					}
					at += f.ShiftUS
					p, err := c.point(g, n, at, r[1])
					if err != nil {
						return fmt.Errorf("%s line %d: %w", f.Source, line, err)
					}
					p.first = true
					c.groups[g] = append(c.groups[g], p)
					return nil
				})
				t.Close()
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func loadTable(spec *config.Spec, all []*collector) error {
	t, err := OpenTable(filepath.Join(spec.Data.Dir, spec.Data.File), spec.Data.Comma)
	if err != nil {
		return err
	}
	defer t.Close()
	timeCol, sensorCol, valueCol := t.columns[spec.Data.Time.Column], -1, -1
	if spec.Data.Layout == "long" {
		sensorCol, valueCol = t.columns[spec.Data.Sensor], t.columns[spec.Data.Value]
	}
	return t.Each(func(line int, r []string) error {
		var at int64
		known := false
		for _, c := range all {
			if !c.matches(t, r) {
				continue
			}
			if !known {
				if at, err = parseTime(r[timeCol], spec.Data.Time); err != nil {
					return fmt.Errorf("line %d: %w", line, err)
				}
				known = true
			}
			for g, group := range c.dev.Messages {
				first := true
				for n, f := range group.Fields {
					text := ""
					if sensorCol >= 0 {
						if strings.TrimSpace(r[sensorCol]) != f.Source {
							continue
						}
						text = r[valueCol]
					} else {
						text = r[t.columns[f.Source]]
						if f.ShiftUS != group.Fields[0].ShiftUS {
							return fmt.Errorf("%s: fields of the same row cannot have different shifts", c.dev.Name)
						}
					}
					p, err := c.point(g, n, at+f.ShiftUS, text)
					if err != nil {
						return fmt.Errorf("line %d, %s: %w", line, f.Source, err)
					}
					p.first, first = first, false
					c.groups[g] = append(c.groups[g], p)
				}
			}
		}
		return nil
	})
}

func (c *collector) matches(t *Table, r []string) bool {
	for column, value := range c.dev.Where {
		i, ok := t.columns[column]
		if !ok || strings.TrimSpace(r[i]) != value {
			return false
		}
	}
	return true
}

// setWindow sets spec.Window, in the time base of the data, unless it is already set.
func setWindow(spec *config.Spec, all []*collector) error {
	first, last := int64(math.MaxInt64), int64(math.MinInt64)
	for _, c := range all {
		for _, points := range c.groups {
			for _, p := range points {
				if p.skip == 0 {
					first, last = min(first, p.t), max(last, p.t)
				}
			}
		}
	}
	if first > last {
		return errors.New("the data has no usable measurement")
	}
	if spec.Window != (config.Window{}) {
		return nil // set by a replay
	}
	w := config.Window{FromUS: first, ToUS: last + 1}
	for _, b := range []struct {
		text string
		out  *int64
	}{{spec.Data.From, &w.FromUS}, {spec.Data.To, &w.ToUS}} {
		if b.text == "" {
			continue
		}
		if at, err := parseTime(b.text, spec.Data.Time); err == nil {
			*b.out = at // a time stamp of the data
		} else if d, err := time.ParseDuration(b.text); err == nil {
			*b.out = first + d.Microseconds() // "90m": after the first reading
		} else {
			return fmt.Errorf("cannot read data.from / data.to: %q", b.text)
		}
	}
	if w.ToUS <= w.FromUS {
		return errors.New("data.to must be later than data.from")
	}
	spec.Window = w
	return nil
}

func (c *collector) stream(w config.Window) *Stream {
	s := &Stream{Skipped: map[string]Skip{}}
	for g, points := range c.groups {
		group := c.dev.Messages[g]
		out := groupReadings{name: group.Name}
		for _, f := range group.Fields {
			out.fields = append(out.fields, f.Name)
		}
		for i := 1; i < len(points) && c.spec.Data.Layout != "files"; i++ {
			if points[i].first && points[i].t < points[i-1].t {
				s.Late++
			}
		}
		slices.SortStableFunc(points, func(a, b point) int { return cmp.Compare(a.t, b.t) })
		// One response of a device may carry several time stamps, a few
		// milliseconds apart. Values belong to one reading while no field repeats
		// and they are within WithinUS of the first. The reading takes the time of
		// its last value.
		reading := make([]string, len(group.Fields)) // the values of the one being built, by field
		open := false
		var start, last int64
		flush := func() {
			if open && last >= w.FromUS && last < w.ToUS { // the window never splits a reading
				out.times, out.texts = append(out.times, last-w.FromUS), append(out.texts, reading...)
			}
			open = false
			clear(reading)
		}
		for _, p := range points {
			if p.first && c.spec.Data.Layout == "rows" {
				flush() // a table row is its own reading, even with the same time stamp
			}
			if p.skip != 0 {
				if p.t < w.FromUS || p.t >= w.ToUS {
					continue
				}
				name := group.Fields[p.field].Name
				k := s.Skipped[name]
				if p.skip == 'm' {
					k.Missing++
				} else {
					k.NoValue++
				}
				s.Skipped[name] = k
				continue
			}
			if open && (p.t-start > group.WithinUS || reading[p.field] != "") {
				flush()
			}
			if !open {
				open, start = true, p.t
			}
			reading[p.field], last = p.text, p.t
		}
		flush()
		s.groups = append(s.groups, out)
		c.groups[g] = nil
	}
	return s
}

// parseTime converts the text of the time column to microseconds.
func parseTime(text string, t config.TimeSpecified) (int64, error) {
	text = strings.TrimSpace(text)
	if t.Unit == "date" {
		at, err := time.ParseInLocation(t.Format, text, time.UTC)
		if err != nil {
			return 0, fmt.Errorf("cannot read the date %q (format %q)", text, t.Format)
		}
		return at.UnixMicro(), nil
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("cannot read the time %q", text)
	}
	return int64(math.Round(v * map[string]float64{"s": 1e6, "ms": 1e3, "us": 1}[t.Unit])), nil
}

// Table is an opened CSV file, plain or gzip.
type Table struct {
	header  []string
	columns map[string]int
	csv     *csv.Reader
	close   []io.Closer
}

// OpenTable opens a CSV file and reads its header.
func OpenTable(path, comma string) (*Table, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the data file: %w", err)
	}
	t := &Table{close: []io.Closer{f}}
	var r io.Reader = bufio.NewReaderSize(f, 1<<16)
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(r)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		t.close = append(t.close, z)
		r = z
	}
	t.csv = csv.NewReader(r)
	t.csv.Comma = rune(comma[0])
	t.csv.ReuseRecord = true
	head, err := t.csv.Read()
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("%s: cannot read the header line: %w", path, err)
	}
	t.columns = map[string]int{}
	numbers := 0
	for i, h := range head {
		h = strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))
		if _, twice := t.columns[h]; twice && h != "" {
			t.Close()
			return nil, fmt.Errorf("%s: there are two columns named %q; rename one of them", path, h)
		}
		if _, err := strconv.ParseFloat(h, 64); err == nil {
			numbers++
		}
		t.header = append(t.header, h)
		t.columns[h] = i
	}
	if numbers == len(head) {
		t.Close()
		return nil, fmt.Errorf("%s: the first line must hold the column names, but it holds measurements", path)
	}
	return t, nil
}

// Each calls f for every row after the header. r is only valid during the call.
func (t *Table) Each(f func(line int, r []string) error) error {
	for {
		r, err := t.csv.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		line, _ := t.csv.FieldPos(0)
		if err := f(line, r); err != nil {
			return err
		}
	}
}

// Header returns the column names in file order.
func (t *Table) Header() []string { return t.header }

// FirstLine returns the unsplit header line, used to guess the delimiter.
func FirstLine(path string) (string, error) {
	t, err := OpenTable(path, "\x01")
	if err != nil {
		return "", err
	}
	defer t.Close()
	return t.header[0], nil
}

func (t *Table) Close() {
	for _, c := range t.close {
		c.Close()
	}
}
