// SPDX-License-Identifier: AGPL-3.0-or-later

// Package learn drafts a project from a dataset: the data section and one
// template per device found, with values measured from the data. What the data
// cannot show, such as units, is left out or marked "?" for the user.
package learn

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// series is one field with its readings, in the order of the data.
type series struct {
	name, ref string
	t         []int64 // µs
	v         []float64
	others    []float64 // values of this field from the other devices of this kind
	decimals  int
	missing   map[string]int // non-numeric text found instead of a value -> count
	codes     []string       // missing-value codes specific to this field
}

type deviceData struct {
	name   string
	fields []*series
	each   string // column whose values are separate devices of this kind
}

// dataset is what was found in the data.
type dataset struct {
	layout, file, comma  string
	timeColumn           string
	timeUnit, timeFormat string
	sensor, value        string // column names, long layout only
	missing              []string
	devices              []*deviceData
	notes                []string
}

// Init reads data (a CSV file or a folder with one file per sensor) and writes a project into dir.
func Init(data, dir string, say func(string, ...any)) error {
	st, err := os.Stat(data)
	if err != nil {
		return fmt.Errorf("data not found: %s", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "project.yaml")); err == nil {
		return fmt.Errorf("there is already a project in %s", dir)
	}
	var f *dataset
	if st.IsDir() {
		f, err = readFolder(data)
	} else {
		f, err = readTable(data)
	}
	if err != nil {
		return err
	}
	if len(f.devices) == 0 {
		return fmt.Errorf("no numeric column found")
	}
	where, err := filepath.Abs(data)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		where = filepath.Dir(where)
	}
	// A relative path still works if project and data are moved together.
	if here, err := filepath.Abs(dir); err == nil {
		if rel, err := filepath.Rel(here, where); err == nil && strings.Count(rel, "..") <= 3 {
			where = rel
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "library", "devices"), 0o755); err != nil {
		return err
	}
	for _, u := range f.devices {
		text := template(u, f)
		if err := os.WriteFile(filepath.Join(dir, "library", "devices", u.name+".yaml"), []byte(text), 0o644); err != nil {
			return err
		}
		fields := "fields"
		if len(u.fields) == 1 {
			fields = "field"
		}
		say("✓ %s: %d %s, one reading every %s", u.name, len(u.fields), fields, period(u))
	}
	if err := os.WriteFile(filepath.Join(dir, "project.yaml"), []byte(project(f, where, filepath.Base(dir))), 0o644); err != nil {
		return err
	}
	for _, n := range f.notes {
		say("? %s", n)
	}
	say("✓ draft written: %s\n  Now correct the names and units, choose a gateway (via:), then: mqttweaver plan %s", dir, dir)
	return nil
}

// readFolder reads one file per sensor, named "device__field.csv" or "field.csv".
func readFolder(dir string) (*dataset, error) {
	f := &dataset{layout: "files", comma: ",", timeUnit: "s"}
	files, err := filepath.Glob(filepath.Join(dir, "*.csv*"))
	if err != nil {
		return nil, err
	}
	byName := map[string]*deviceData{}
	for _, path := range files {
		base := filepath.Base(path)
		name := strings.TrimSuffix(strings.TrimSuffix(base, ".gz"), ".csv")
		device, field, two := strings.Cut(name, "__")
		if !two {
			device, field = "device", name
		}
		t, err := source.OpenTable(path, ",")
		if err != nil {
			return nil, err
		}
		s := &series{name: slug(field), ref: base, missing: map[string]int{}}
		err = t.Each(func(line int, r []string) error {
			if len(r) < 2 {
				return fmt.Errorf("%s: expected two columns", base)
			}
			at, err := strconv.ParseFloat(strings.TrimSpace(r[0]), 64)
			if err != nil {
				return fmt.Errorf("%s line %d: cannot read the time", base, line)
			}
			s.add(int64(math.Round(at*1e6)), r[1])
			return nil
		})
		t.Close()
		if err != nil {
			return nil, err
		}
		if len(s.v) < 2 {
			continue
		}
		k := slug(device)
		if byName[k] == nil {
			byName[k] = &deviceData{name: k}
			f.devices = append(f.devices, byName[k])
		}
		byName[k].fields = append(byName[k].fields, s)
	}
	for _, u := range f.devices {
		f.notes = append(f.notes, clockOffsets(u)...)
	}
	f.findMissingCodes()
	return f, nil
}

func (s *series) add(t int64, text string) {
	if v, ok := s.parse(text); ok {
		s.t, s.v = append(s.t, t), append(s.v, v)
	}
}

func (s *series) parse(text string) (float64, bool) {
	text = strings.TrimSpace(text)
	v, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(v) {
		if text != "" && !strings.EqualFold(text, "nan") {
			s.missing[text]++
		}
		return 0, false
	}
	return v, true
}

// allValues returns the field's values from all devices of this kind.
func (s *series) allValues() []float64 { return append(append([]float64(nil), s.v...), s.others...) }

// Column names that suggest a time or a device ID. Without such a name the
// values decide.
var timeNames = regexp.MustCompile(`(?i)^(time|timestamp|date|datetime|date_?time|ts|unix.*|epoch)$`)
var idNames = regexp.MustCompile(`(?i)(^|_|[a-z])(id|no|device|sensor|node|mote|station|room)$`)

// Date layouts to try, most precise first.
var layouts = []string{
	time.RFC3339Nano, "2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006/01/02 15:04:05",
	"02.01.2006 15:04:05", "02.01.2006 15:04",
	"02/01/2006 15:04:05", "01/02/2006 15:04:05", "02/01/2006 15:04", "01/02/2006 15:04",
	"2006-01-02",
}

// readTable reads a single CSV file.
func readTable(path string) (*dataset, error) {
	f := &dataset{layout: "rows", file: filepath.Base(path)}
	head, err := source.FirstLine(path)
	if err != nil {
		return nil, err
	}
	f.comma = ","
	for _, c := range []string{";", "\t", "|"} {
		if strings.Count(head, c) > strings.Count(head, f.comma) {
			f.comma = c
		}
	}
	t, err := source.OpenTable(path, f.comma)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	columns := t.Header()
	cells := make([][]string, len(columns))
	if err := t.Each(func(_ int, r []string) error {
		for i := range columns {
			cells[i] = append(cells[i], strings.TrimSpace(r[i]))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(cells[0]) < 3 {
		return nil, fmt.Errorf("%s: too few rows", path)
	}
	at := -1
	var when []int64
	for pass := 0; pass < 2 && at < 0; pass++ { // first by column name, then by content
		for i, c := range columns {
			if pass == 0 && !timeNames.MatchString(c) {
				continue
			}
			if w, unit, form, ok := parseTimes(cells[i], pass == 1); ok {
				at, when, f.timeColumn, f.timeUnit, f.timeFormat = i, w, c, unit, form
				break
			}
		}
	}
	if at < 0 {
		return nil, fmt.Errorf("no time column found. Columns: %s", strings.Join(columns, ", "))
	}
	var numeric, texts, ids []int
	for i := range columns {
		if i == at {
			continue
		}
		n, distinct := columnStats(cells[i])
		few := distinct > 1 && distinct <= 500 && distinct*3 <= len(cells[i])
		switch {
		case n < 0.5 && few:
			texts = append(texts, i)
		case n >= 0.5 && idNames.MatchString(columns[i]) && few && allIntegers(cells[i]):
			ids = append(ids, i)
		case n >= 0.5:
			numeric = append(numeric, i)
		}
	}
	// One text and one number column is the long layout (sensor, value), unless
	// the text column names devices, as "station" or "room" do.
	place := func(c string) bool { return idNames.MatchString(c) && !strings.Contains(strings.ToLower(c), "sensor") }
	if len(texts) == 1 && len(numeric) == 1 && !idNames.MatchString(columns[numeric[0]]) && !place(columns[texts[0]]) {
		return f, f.readLong(columns, cells, when, texts[0], numeric[0])
	}
	split := -1
	if len(ids) == 1 {
		split = ids[0]
	} else if len(ids) == 0 && len(texts) == 1 {
		split = texts[0]
	}
	if split >= 0 { // several devices of one kind: timing comes from the first, value ranges from all
		f.notes = append(f.notes, fmt.Sprintf("every distinct value in column %q was taken for a device", columns[split]))
		first := cells[split][0]
		u := &deviceData{name: "device", each: columns[split]}
		for _, i := range numeric {
			s := &series{name: slug(columns[i]), ref: columns[i], missing: map[string]int{}}
			for k, c := range cells[i] {
				if cells[split][k] == first {
					s.add(when[k], c)
				} else if v, ok := s.parse(c); ok {
					s.others = append(s.others, v)
				}
			}
			if len(s.v) > 1 {
				u.fields = append(u.fields, s)
			}
		}
		f.devices = []*deviceData{u}
		f.findMissingCodes()
		return f, nil
	}
	byName := map[string]*deviceData{}
	count := map[string]int{}
	for _, i := range numeric {
		p, _, _ := strings.Cut(slug(columns[i]), "_")
		count[p]++
	}
	for _, i := range numeric { // columns sharing a first word (cpu_core_0, cpu_core_1) form one device
		name := slug(columns[i])
		p, rest, cut := strings.Cut(name, "_")
		if !cut || count[p] == len(numeric) || count[p] < 2 && len(count) == len(numeric) {
			p, rest = "device", name
		}
		s := &series{name: rest, ref: columns[i], missing: map[string]int{}}
		for k, c := range cells[i] {
			s.add(when[k], c)
		}
		if len(s.v) < 2 {
			continue
		}
		if byName[p] == nil {
			byName[p] = &deviceData{name: p}
			f.devices = append(f.devices, byName[p])
		}
		byName[p].fields = append(byName[p].fields, s)
	}
	f.findMissingCodes()
	return f, nil
}

// readLong handles rows that each hold a sensor name and a value.
func (f *dataset) readLong(columns []string, cells [][]string, when []int64, sensor, value int) error {
	f.layout, f.sensor, f.value = "long", columns[sensor], columns[value]
	u := &deviceData{name: "device"}
	by := map[string]*series{}
	for k, name := range cells[sensor] {
		if by[name] == nil {
			by[name] = &series{name: slug(name), ref: name, missing: map[string]int{}}
			u.fields = append(u.fields, by[name])
		}
		by[name].add(when[k], cells[value][k])
	}
	f.devices = []*deviceData{u}
	f.findMissingCodes()
	return nil
}

// parseTimes tries to read a column as timestamps in microseconds. With strict
// they must also never decrease and must span some time.
func parseTimes(cells []string, strict bool) (out []int64, unit, form string, ok bool) {
	try := func(parse func(string) (int64, bool)) bool {
		out = out[:0]
		back := 0
		for _, c := range cells {
			t, ok := parse(c)
			if !ok {
				return false
			}
			if len(out) > 0 && t < out[len(out)-1] {
				back++
			}
			out = append(out, t)
		}
		return !strict || back == 0 && out[len(out)-1] > out[0]
	}
	if v, err := strconv.ParseFloat(cells[0], 64); err == nil {
		unit, scale := "s", 1e6
		if v > 1e14 {
			unit, scale = "us", 1
		} else if v > 1e11 {
			unit, scale = "ms", 1e3
		}
		return out, unit, "", try(func(s string) (int64, bool) {
			v, err := strconv.ParseFloat(s, 64)
			return int64(math.Round(v * scale)), err == nil
		})
	}
	for _, l := range layouts {
		if _, err := time.Parse(l, cells[0]); err != nil {
			continue
		}
		if try(func(s string) (int64, bool) {
			t, err := time.Parse(l, s)
			return t.UnixMicro(), err == nil
		}) {
			return out, "date", l, true
		}
	}
	return nil, "", "", false
}

// columnStats returns the share of numbers among the filled cells and the number
// of distinct values, counted up to 502.
func columnStats(cells []string) (numbers float64, distinct int) {
	seen := map[string]bool{}
	n, full := 0, 0
	for _, c := range cells {
		if c == "" {
			continue
		}
		full++
		if _, err := strconv.ParseFloat(c, 64); err == nil {
			n++
		}
		if len(seen) <= 501 {
			seen[c] = true
		}
	}
	if full == 0 {
		return 0, 0
	}
	return float64(n) / float64(full), len(seen)
}

// allIntegers reports whether every filled cell is an integer, as device IDs are.
func allIntegers(cells []string) bool {
	for _, c := range cells {
		if _, err := strconv.ParseInt(c, 10, 64); c != "" && err != nil {
			return false
		}
	}
	return true
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// unaccent replaces accented Latin letters with ASCII.
var unaccent = strings.NewReplacer(
	"à", "a", "á", "a", "â", "a", "ã", "a", "ä", "a", "å", "a", "æ", "ae",
	"ç", "c", "è", "e", "é", "e", "ê", "e", "ë", "e", "ğ", "g",
	"ı", "i", "İ", "i", "ì", "i", "í", "i", "î", "i", "ï", "i", "ñ", "n",
	"ò", "o", "ó", "o", "ô", "o", "õ", "o", "ö", "o", "ø", "o", "ş", "s", "ß", "ss",
	"ù", "u", "ú", "u", "û", "u", "ü", "u",
)

// slug turns a column or file name into a name of the characters a-z, 0-9 and _.
func slug(s string) string {
	return strings.Trim(nonSlug.ReplaceAllString(unaccent.Replace(strings.ToLower(s)), "_"), "_")
}

// Numbers commonly written when there is no value.
var commonCodes = map[float64]bool{
	-1: true, -99: true, -100: true, -200: true, -999: true, -9999: true, -99999: true, -32768: true, -3276.8: true,
	999: true, 9999: true, 99999: true, 32767: true, 65535: true, 2147483647: true, -2147483648: true,
}

// findMissingCodes removes values that stand for "no value": a common code,
// repeated and far from all other readings. The list of codes is short so that
// real extreme readings are kept.
func (f *dataset) findMissingCodes() {
	words := map[string]bool{}
	where := map[float64][]*series{} // code -> fields where it is a missing-value code
	seen := map[float64]int{}        // code -> number of fields containing it
	for _, u := range f.devices {
		for _, s := range u.fields {
			for text := range s.missing {
				words[text] = true
			}
			count := map[float64]int{}
			all := s.allValues()
			for _, v := range all {
				if commonCodes[v] {
					count[v]++
				}
			}
			for code, n := range count {
				seen[code]++
				var rest []float64
				for _, v := range all {
					if v != code {
						rest = append(rest, v)
					}
				}
				sort.Float64s(rest)
				low, high := quantile(rest, 0.01), quantile(rest, 0.99)
				room := 3 * max(high-low, 1e-9)
				if n >= 3 && len(rest) > 0 && (code < low-room || code > high+room) {
					where[code] = append(where[code], s)
					f.notes = append(f.notes, fmt.Sprintf("%s: the value %s appears %d times, far from all others; taken for a missing-value code",
						s.ref, formatNumber(code), n))
				}
			}
		}
	}
	for text := range words {
		f.missing = append(f.missing, text)
	}
	for code, fields := range where {
		if len(fields) == seen[code] { // a code wherever it occurs: list it once for the dataset
			f.missing = append(f.missing, formatNumber(code))
		}
		for _, s := range fields {
			if len(fields) < seen[code] { // a real reading in other fields
				s.codes = append(s.codes, formatNumber(code))
			}
			var t []int64
			var v []float64
			for i, x := range s.v {
				if x != code {
					t, v = append(t, s.t[i]), append(v, x)
				}
			}
			s.t, s.v = t, v
			s.others = slices.DeleteFunc(s.others, func(x float64) bool { return x == code })
		}
	}
	sort.Strings(f.missing)
	sort.Strings(f.notes)
	for _, u := range f.devices {
		for _, s := range u.fields {
			sort.Strings(s.codes)
			s.decimals = decimals(s.allValues())
		}
	}
}

func formatNumber(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// decimals returns the fewest decimal places (at most 6) that keep every value exact.
func decimals(v []float64) int {
	for d := 0; d < 6; d++ {
		ok := true
		for _, x := range v {
			if !source.Fits(x, d) {
				ok = false
				break
			}
		}
		if ok {
			return d
		}
	}
	return 6
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(q*float64(len(sorted)-1)+0.5)]
}
