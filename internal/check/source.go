// SPDX-License-Identifier: AGPL-3.0-or-later

package check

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
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// reading is what one group of a device measured at one moment (§2).
type reading struct {
	group int
	row   int
	text  []string // one per field of the group, "" without a value
}

// readings are the readings of one group in order of time.
type readings struct {
	at     []int64  // since the start of the window, in the clock of the source
	start  []uint32 // of the texts of each reading in texts
	texts  packed
	fields int // of the group
}

func (s *readings) len() int { return len(s.at) }

func (s *readings) add(at int64, text []string) {
	s.at, s.start = append(s.at, at), append(s.start, uint32(len(s.texts)))
	for _, t := range text {
		s.texts.add(t)
	}
}

// text returns the texts of a reading, one per field.
func (s *readings) text(row int) []string {
	text := make([]string, s.fields)
	from := int(s.start[row])
	for i := range text {
		var t []byte
		t, from = s.texts.text(from)
		text[i] = string(t)
	}
	return text
}

// sort puts the readings in order of time. Those of the same moment stay in the
// order in which they were added.
func (s *readings) sort() {
	if slices.IsSorted(s.at) {
		return
	}
	order := make([]int, len(s.at))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(s.at[a], s.at[b]) })
	at, start := make([]int64, len(order)), make([]uint32, len(order))
	for i, old := range order {
		at[i], start[i] = s.at[old], s.start[old]
	}
	s.at, s.start = at, start
}

// skip counts the values of one field that are not measurements.
type skip struct {
	Missing int `json:"missing"`
	NoValue int `json:"no_value"`
}

// cells are single values of one group, written as in §1.
type cells struct {
	list  []cell
	texts packed
}

type cell struct {
	at    int64
	field int32
	text  uint32 // position in texts
}

func (c *cells) add(at int64, field int, text string) {
	c.list = append(c.list, cell{at, int32(field), uint32(c.texts.add(text))})
}

// readSource rebuilds the readings of every device from the source data (§2).
func (r *run) readSource() error {
	for _, d := range r.Devices {
		d.readings = make([]readings, len(d.Messages))
		for g := range d.readings {
			d.readings[g].fields = len(d.Messages[g].Fields)
		}
		d.skips = map[string]skip{}
	}
	r.infiniteErr = nil
	var err error
	switch r.Data.Layout {
	case "rows":
		err = r.readRows()
	case "long":
		err = r.readLong()
	case "files":
		err = r.readFiles()
	default:
		err = fmt.Errorf("unknown layout %q", r.Data.Layout)
	}
	for _, d := range r.Devices {
		for g := range d.readings {
			d.readings[g].sort()
		}
	}
	return cmp.Or(err, r.infiniteErr)
}

// readRows reads a table with one column per field. Every line is a reading of
// its own, even if two lines have the same time.
func (r *run) readRows() error {
	return r.eachLine(r.Data.File, true, func(at int64, get func(string) string) {
		for _, d := range r.Devices {
			if !d.owns(get) {
				continue
			}
			for g, group := range d.Messages {
				text := make([]string, len(group.Fields))
				last := int64(math.MinInt64)
				for i := range group.Fields {
					f := &group.Fields[i]
					if text[i] = r.value(d, f, at+f.Shift, get(f.Source)); text[i] != "" {
						last = max(last, at+f.Shift)
					}
				}
				d.add(r, g, last, text)
			}
		}
	})
}

// readLong reads a table with one line per value.
func (r *run) readLong() error {
	values := map[*device][]cells{}
	for _, d := range r.Devices {
		values[d] = make([]cells, len(d.Messages))
	}
	err := r.eachLine(r.Data.File, true, func(at int64, get func(string) string) {
		source := strings.TrimSpace(get(r.Data.Sensor))
		for _, d := range r.Devices {
			if !d.owns(get) {
				continue
			}
			for g, group := range d.Messages {
				for i := range group.Fields {
					f := &group.Fields[i]
					if f.Source != source {
						continue
					}
					if text := r.value(d, f, at+f.Shift, get(r.Data.Value)); text != "" {
						values[d][g].add(at+f.Shift, i, text)
					}
				}
			}
		}
	})
	for _, d := range r.Devices {
		for g := range d.Messages {
			d.merge(r, g, &values[d][g])
			values[d][g] = cells{}
		}
	}
	return err
}

// readFiles reads one file per field: first column time, second column value.
func (r *run) readFiles() error {
	for _, d := range r.Devices {
		for g, group := range d.Messages {
			var values cells
			for i := range group.Fields {
				f := &group.Fields[i]
				err := r.eachLine(f.Source, false, func(at int64, get func(string) string) {
					if text := r.value(d, f, at+f.Shift, get("2")); text != "" {
						values.add(at+f.Shift, i, text)
					}
				})
				if err != nil {
					return err
				}
			}
			d.merge(r, g, &values)
		}
	}
	return nil
}

// owns reports whether a line of the table belongs to the device.
func (d *device) owns(get func(string) string) bool {
	for column, want := range d.Where {
		if have := strings.TrimSpace(get(column)); have != string(want) && !sameNumber(have, string(want)) {
			return false
		}
	}
	return true
}

// value returns the text the device sends for one raw cell. If the cell holds
// no measurement, it returns "" and counts the cell as skipped (§2.2, §2.3). at
// is the corrected time, with the field's shift added.
func (r *run) value(d *device, f *field, at int64, raw string) string {
	raw = strings.TrimSpace(raw)
	count := d.skips[f.Name]
	rule := d.NoValue
	switch {
	case raw == "" || strings.EqualFold(raw, "nan") || among(raw, r.Data.Missing) || among(raw, f.Missing):
		count.Missing++
	case (rule.Field == "" || rule.Field == f.Name) &&
		(rule.How == "zero" && sameNumber(raw, "0") || rule.How == "code" && among(raw, rule.Codes)):
		count.NoValue++
	default:
		if v, _ := strconv.ParseFloat(raw, 64); math.IsInf(v, 0) {
			r.infiniteErr = fmt.Errorf("%s: an infinite number is not a measurement", f.Source)
		}
		return f.format(raw)
	}
	if r.inWindow(at) {
		d.skips[f.Name] = count
	}
	return ""
}

// merge groups the values of one group into readings (§2.4). The stable sort
// keeps values of the same moment in the order in which they were read.
func (d *device) merge(r *run, g int, values *cells) {
	list := values.list
	slices.SortStableFunc(list, func(a, b cell) int { return cmp.Compare(a.at, b.at) })
	for i := 0; i < len(list); {
		first, last := list[i].at, list[i].at
		text := make([]string, len(d.Messages[g].Fields))
		for ; i < len(list) && list[i].at-first <= d.Messages[g].Within && text[list[i].field] == ""; i++ {
			t, _ := values.texts.text(int(list[i].text))
			text[list[i].field] = string(t)
			last = list[i].at
		}
		d.add(r, g, last, text)
	}
}

// add keeps a reading, unless it is empty or outside the window (§2.5).
func (d *device) add(r *run, g int, at int64, text []string) {
	n := len(present(text))
	if n > 0 && !r.inWindow(at) {
		d.outside += n
	} else if n > 0 {
		d.readings[g].add(at-r.Window.From, text)
	}
}

// inWindow applies from ≤ at < to. If to is not after from, the window is open.
func (r *run) inWindow(at int64) bool {
	return at >= r.Window.From && (at < r.Window.To || r.Window.To <= r.Window.From)
}

// present returns the indexes of the fields that have a value.
func present(text []string) []int {
	var indexes []int
	for i, t := range text {
		if t != "" {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

// format writes a value as in §1: rounded to the decimals of the device if this
// removes nothing but rounding residue, otherwise with the text of the source.
func (f *field) format(raw string) string {
	v, err := strconv.ParseFloat(raw, 64)
	if err == nil {
		if s := decimal(v, f.Decimals); f.Decimals != nil && isResidue(v, s, *f.Decimals) {
			raw = s
		} else if !isNumber(raw) { // such as ".5" or "+5.2"
			raw = decimal(v, nil)
		}
	}
	return raw
}

// decimal writes a number without trailing zeros: rounded to the given digits,
// or exactly if digits is nil.
func decimal(v float64, digits *int) string {
	n := -1
	if digits != nil {
		n = *digits
	}
	s := strconv.FormatFloat(v, 'f', n, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "-0" {
		return "0"
	}
	return s
}

// isResidue reports whether v differs from s by rounding residue only. These
// are the cases (a) to (c) of §1: a calculation in 64 bits, storage in 32 bits,
// which turns 36.3 into 36.29999924, and a calculation in 32 bits.
func isResidue(v float64, s string, digits int) bool {
	short, _ := strconv.ParseFloat(s, 64)
	if math.Abs(short-v) <= math.Abs(v)*1e-12 {
		return true
	}
	// v was printed with a limited number of digits, so it is known to half a
	// unit in the last place.
	_, decimals, _ := strings.Cut(decimal(v, nil), ".")
	equals := func(x float32) bool { return math.Abs(float64(x)-v) <= 0.5*math.Pow10(-len(decimals)) }
	x, _ := strconv.ParseFloat(s, 32)
	single := float32(x)
	if equals(single) {
		return true
	}
	own, up, down := float32(v), math.Nextafter32(single, math.MaxFloat32), math.Nextafter32(single, -math.MaxFloat32)
	return equals(own) && (own == up || own == down) && math.Abs(v-short) <= 0.01*math.Pow10(-digits)
}

// among reports whether a cell is one of the codes, as text or as a number.
func among(raw string, codes []text) bool {
	return slices.ContainsFunc(codes, func(code text) bool {
		want := strings.TrimSpace(string(code))
		return raw == want || sameNumber(raw, want)
	})
}

func sameNumber(a, b string) bool {
	x, errX := strconv.ParseFloat(a, 64)
	y, errY := strconv.ParseFloat(b, 64)
	return errX == nil && errY == nil && x == y
}

// eachLine reads a CSV file, plain or gzipped, and calls each with the time of
// every line and a function that returns its cells: by column name if the file
// has a header, otherwise by position ("1", "2").
func (r *run) eachLine(name string, header bool, each func(at int64, get func(string) string)) error {
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(r.Data.Dir, name)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var in io.Reader = bufio.NewReaderSize(f, 1<<20)
	if strings.HasSuffix(name, ".gz") {
		if in, err = gzip.NewReader(in); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	table := csv.NewReader(in)
	table.FieldsPerRecord = -1
	table.LazyQuotes = true
	table.ReuseRecord = true
	if r.Data.Delimiter != "" {
		table.Comma, _ = utf8.DecodeRuneInString(r.Data.Delimiter)
	}

	var line []string
	columns := map[string]int{"1": 0, "2": 1}
	get := func(column string) string {
		if i, ok := columns[column]; ok && i < len(line) {
			return line[i]
		}
		return ""
	}
	timeColumn := "1"
	for n := 1; ; n++ {
		line, err = table.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if n == 1 && header {
			columns = map[string]int{}
			for i, title := range line {
				columns[strings.TrimSpace(strings.TrimPrefix(title, "\ufeff"))] = i
			}
			timeColumn = r.Data.Time.Column
			if err := r.haveColumns(columns); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		at, err := micros(get(timeColumn), r.Data.Time.Unit, r.Data.Time.Format)
		if err != nil {
			if n == 1 {
				continue // with layout files, a title line is optional
			}
			return fmt.Errorf("%s line %d: %w", name, n, err)
		}
		each(at, get)
	}
}

// haveColumns returns an error if a column of run.json is not in the table. Its
// values would otherwise count as missing.
func (r *run) haveColumns(columns map[string]int) error {
	need := []string{r.Data.Time.Column}
	if r.Data.Layout == "long" {
		need = append(need, r.Data.Sensor, r.Data.Value)
	}
	for _, d := range r.Devices {
		for column := range d.Where {
			need = append(need, column)
		}
		if r.Data.Layout == "rows" {
			for _, group := range d.Messages {
				for _, f := range group.Fields {
					need = append(need, f.Source)
				}
			}
		}
	}
	for _, column := range need {
		if _, ok := columns[column]; !ok {
			return fmt.Errorf("no column %q", column)
		}
	}
	return nil
}

var errNoTime = errors.New("cannot read the time")

// perUnit maps a numeric data.time.unit to microseconds. The default is seconds.
var perUnit = map[string]float64{"": 1e6, "s": 1e6, "ms": 1e3, "us": 1}

// micros reads a time stamp in the given unit. With unit date, the cell is a
// text in the given format, in UTC if it names no zone.
func micros(cell, unit, format string) (int64, error) {
	cell = strings.TrimSpace(cell)
	if unit == "date" {
		t, err := time.Parse(format, cell)
		if err != nil {
			return 0, fmt.Errorf("%w with format %q", errNoTime, format)
		}
		return t.UnixMicro(), nil
	}
	scale, ok := perUnit[unit]
	v, err := strconv.ParseFloat(cell, 64)
	if !ok || err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, errNoTime
	}
	return int64(math.Round(v * scale)), nil
}

// sourceRow is a line of source.jsonl.
type sourceRow struct {
	Row    int       `json:"row"`
	At     int64     `json:"t_us"`
	Group  string    `json:"group"`
	Values [][2]text `json:"v"`
}

// comparison compares the lines of one group in source.jsonl with its readings.
type comparison struct {
	Check
	d                               *device
	group                           *group
	want                            *readings
	next                            int  // reading
	shifted                         bool // a reading was missing or extra, so the numbers need not agree
	values, missing, extra, changed int
}

func (c *comparison) where(row int) string {
	return fmt.Sprintf("%s %s row %d", c.d.Name, c.group.Name, row)
}

// skipTo reports the readings before a moment that are missing in the file.
func (c *comparison) skipTo(at int64) {
	for ; c.next < c.want.len() && c.want.at[c.next] < at; c.next++ {
		n := len(present(c.want.text(c.next)))
		c.values, c.missing, c.shifted = c.values+n, c.missing+n, true
		c.failf("%s: reading not given to the device", c.where(c.next))
	}
}

func (c *comparison) line(got *sourceRow) {
	c.skipTo(got.At - 1) // the 1 allows for rounding to microseconds
	if c.next == c.want.len() || c.want.at[c.next] > got.At+1 {
		c.extra += len(got.Values)
		c.shifted = true
		c.failf("%s: no such reading in the source", c.where(got.Row))
		return
	}
	if !c.shifted && c.next != got.Row {
		c.failf("%s: should be number %d", c.where(got.Row), c.next)
	}
	have := map[string]string{}
	for _, v := range got.Values {
		have[string(v[0])] = string(v[1])
	}
	want := c.want.text(c.next)
	c.next++
	for _, f := range present(want) {
		name := c.group.Fields[f].Name
		value, ok := have[name]
		delete(have, name)
		c.values++
		if !ok {
			c.missing++
			c.failf("%s: %s missing", c.where(got.Row), name)
		} else if value != want[f] {
			c.changed++
			c.failf("%s: %s differs", c.where(got.Row), name)
		}
	}
	for name := range have {
		c.extra++
		c.failf("%s: %s is not in the source", c.where(got.Row), name)
	}
}

// checkSource is check 1: do the readings given to the devices hold every value
// of the source, and nothing else?
func (r *run) checkSource(c *Check) {
	if c.blocked(r.sourceErr) {
		return
	}
	var values, missing, extra, changed, skips, outside int
	for _, d := range r.Devices {
		outside += d.outside
		folder := filepath.Join(r.dir, "devices", d.Name)
		groups := map[string]*comparison{}
		unknown := map[string]int{}
		for g := range d.Messages {
			groups[d.Messages[g].Name] = &comparison{d: d, group: &d.Messages[g], want: &d.readings[g]}
		}
		err := eachJSON(filepath.Join(folder, "source.jsonl"), func(row *sourceRow) {
			if g := groups[row.Group]; g != nil {
				g.line(row)
			} else {
				unknown[row.Group]++
			}
		})
		if err != nil {
			c.skipf("%s: %v", d.Name, err)
			continue
		}
		for _, group := range d.Messages {
			g := groups[group.Name]
			g.skipTo(math.MaxInt64)
			values, missing, extra, changed = values+g.values, missing+g.missing, extra+g.extra, changed+g.changed
			c.include(&g.Check)
		}
		for name, rows := range unknown {
			extra += rows
			c.failf("%s: there is no message group %s", d.Name, name)
		}

		reported := map[string]skip{}
		data, err := os.ReadFile(filepath.Join(folder, "skipped.json"))
		if err == nil {
			err = json.Unmarshal(data, &reported)
		}
		if err != nil {
			c.skipf("cannot read skipped.json of %s", d.Name)
			continue
		}
		for name, count := range d.skips {
			skips += count.Missing + count.NoValue
			reported[name] = reported[name] // a field that is not in the file counts as zero
		}
		for name, n := range reported {
			if n != d.skips[name] {
				c.failf("%s %s: different number of skipped values", d.Name, name)
			}
		}
	}
	c.Numbers = map[string]any{
		"values":         values,
		"missing":        missing,
		"extra":          extra,
		"changed":        changed,
		"skipped":        skips,
		"outside_window": outside,
	}
	c.summaryf("values %s: missing %s, extra %s, different %s · not counted as measurements %s · outside the window %s",
		num(values), num(missing), num(extra), num(changed), num(skips), num(outside))
}
