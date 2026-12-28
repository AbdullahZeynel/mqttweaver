// SPDX-License-Identifier: AGPL-3.0-or-later

package source

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

func writeFile(t *testing.T, dir, name, text string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if filepath.Ext(name) == ".gz" {
		z := gzip.NewWriter(f)
		z.Write([]byte(text))
		z.Close()
		return
	}
	f.WriteString(text)
}

func intPtr(n int) *int { return &n }

func dev(fields ...config.FieldSpec) config.DeviceSpec {
	return config.DeviceSpec{Name: "d1", Messages: []config.GroupSpec{{Name: "all", Fields: fields}}}
}

func load(t *testing.T, s config.Spec) *Stream {
	t.Helper()
	out, err := Load(&s, 0)
	if err != nil {
		t.Fatal(err)
	}
	return out["d1"]
}

func jsonLines(s *Stream) string {
	out := ""
	for r := range s.Readings {
		b, _ := json.Marshal(r)
		out += string(b) + "\n"
	}
	return out
}

func TestText(t *testing.T) {
	for _, c := range []struct {
		v    float64
		raw  string
		d    *int
		want string
	}{
		{36.29999924, "36.29999924", intPtr(1), "36.3"}, // float32 error
		{1.7619999647, "1.7619999647", intPtr(3), "1.762"},
		{36, "36.0", intPtr(1), "36"},
		{36.27, "36.27", intPtr(1), "36.27"},                        // does not fit: keep the recorded text
		{36.10000228881836, "36.10000228881836", intPtr(1), "36.1"}, // one float32 step off
		{5000000.5, "5000000.5", intPtr(0), "5000000.5"},            // also a float32, but a real half
		{36.27, " 36.27 ", nil, "36.27"},
		{-0.0, "-0.0", intPtr(1), "0"},
		{1234567, "1234567", intPtr(0), "1234567"},
	} {
		if got := Text(c.v, c.raw, c.d); got != c.want {
			t.Errorf("Text(%v, %q) = %q, want %q", c.v, c.raw, got, c.want)
		}
	}
}

func TestRows(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.csv", "clock,temp,hum\n10,5.2,60\n12,-200,61\n12,5.4,-200.0\n11,,\n14,5.5,62\n")
	s := load(t, config.Spec{
		Data: config.DataSpec{Dir: dir, Layout: "rows", File: "d.csv", Comma: ",", Missing: []string{"-200"},
			Time: config.TimeSpecified{Column: "clock", Unit: "s"}},
		Devices: []config.DeviceSpec{dev(config.FieldSpec{Name: "temp", Source: "temp"}, config.FieldSpec{Name: "hum", Source: "hum"})},
	})
	want := `{"row":0,"t_us":0,"group":"all","v":[["temp","5.2"],["hum","60"]]}
{"row":1,"t_us":2000000,"group":"all","v":[["hum","61"]]}
{"row":2,"t_us":2000000,"group":"all","v":[["temp","5.4"]]}
{"row":3,"t_us":4000000,"group":"all","v":[["temp","5.5"],["hum","62"]]}
`
	if got := jsonLines(s); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if s.Skipped["temp"].Missing != 2 || s.Skipped["hum"].Missing != 2 || s.Late != 1 {
		t.Errorf("skipped %+v late %d", s.Skipped, s.Late)
	}
}

func TestLongAndWhere(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.csv", "t;dev;sensor;value\n0;a;temp;1\n0;b;temp;9\n0;a;hum;2\n1000;a;temp;3\n")
	d := dev(config.FieldSpec{Name: "temp", Source: "temp"}, config.FieldSpec{Name: "hum", Source: "hum"})
	d.Where = map[string]string{"dev": "a"}
	s := load(t, config.Spec{
		Data: config.DataSpec{Dir: dir, Layout: "long", File: "d.csv", Comma: ";", Sensor: "sensor", Value: "value",
			Time: config.TimeSpecified{Column: "t", Unit: "ms"}},
		Devices: []config.DeviceSpec{d},
	})
	want := `{"row":0,"t_us":0,"group":"all","v":[["temp","1"],["hum","2"]]}
{"row":1,"t_us":1000000,"group":"all","v":[["temp","3"]]}
`
	if got := jsonLines(s); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
}

func TestFilesMergeWindowNoValue(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "bis.csv.gz", "Time,x\n1.000,40\n2.000,0\n3.000,41\n4.000,42\n4.003,43\n9,50\n")
	writeFile(t, dir, "sqi.csv.gz", "Time,x\n1.004,90\n2.001,10\n3.006,91\n4.001,92\n9,95\n") // 6 ms later: another reading
	d := dev(config.FieldSpec{Name: "bis", Source: "bis.csv.gz"}, config.FieldSpec{Name: "sqi", Source: "sqi.csv.gz"})
	d.NoValue = config.NoValue{How: "zero", Field: "bis"}
	d.Messages[0].WithinUS = 5000
	s := load(t, config.Spec{
		Data:    config.DataSpec{Dir: dir, Layout: "files", Comma: ",", To: "5", Time: config.TimeSpecified{Unit: "s"}},
		Devices: []config.DeviceSpec{d},
	})
	// The reading started at 1.000 is complete at 1.004. A repeated field (4.003) starts a new one.
	want := `{"row":0,"t_us":4000,"group":"all","v":[["bis","40"],["sqi","90"]]}
{"row":1,"t_us":1001000,"group":"all","v":[["sqi","10"]]}
{"row":2,"t_us":2000000,"group":"all","v":[["bis","41"]]}
{"row":3,"t_us":2006000,"group":"all","v":[["sqi","91"]]}
{"row":4,"t_us":3001000,"group":"all","v":[["bis","42"],["sqi","92"]]}
{"row":5,"t_us":3003000,"group":"all","v":[["bis","43"]]}
`
	if got := jsonLines(s); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if s.Skipped["bis"].NoValue != 1 {
		t.Errorf("skipped %+v", s.Skipped)
	}
}

func TestNonNumericValueIsError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.csv", "t,temp\n0,1\n1,offline\n")
	_, err := Load(&config.Spec{
		Data:    config.DataSpec{Dir: dir, Layout: "rows", File: "d.csv", Comma: ",", Time: config.TimeSpecified{Column: "t", Unit: "s"}},
		Devices: []config.DeviceSpec{dev(config.FieldSpec{Name: "temp", Source: "temp"})},
	}, 0)
	if err == nil {
		t.Fatal("a value that is not a number must be an error")
	}
}

func loadDir(dir string, d config.DataSpec, limitUS int64, devs ...config.DeviceSpec) (map[string]*Stream, error) {
	d.Dir = dir
	if d.Comma == "" {
		d.Comma = ","
	}
	if d.Time.Unit == "" {
		d.Time.Unit = "s"
	}
	return Load(&config.Spec{Data: d, Devices: devs}, 0)
}

// Only the error left by float32 storage may be removed. 1234567.89 is not such
// a value: the nearest float32 to 1234567.9 is 1234567.875.
func TestTextKeepsLargeValues(t *testing.T) {
	for _, c := range []struct {
		raw string
		d   int
	}{{"1234567.89", 1}, {"123456.78", 1}, {"5000000.4", 0}, {"45000.126", 2}, {"101325.256", 2}} {
		v, _ := strconv.ParseFloat(c.raw, 64)
		if got := Text(v, c.raw, intPtr(c.d)); got != c.raw {
			t.Errorf("recorded %s, sent %s (decimals: %d)", c.raw, got, c.d)
		}
	}
	// float32 errors are still removed
	for raw, want := range map[string]string{"36.29999924": "36.3", "1234567.875": "1234567.9", "101325.2578": "101325.26"} {
		v, _ := strconv.ParseFloat(raw, 64)
		d := len(want) - strings.IndexByte(want, '.') - 1
		if got := Text(v, raw, intPtr(d)); got != want {
			t.Errorf("recorded %s, sent %s, want %s", raw, got, want)
		}
	}
}

// Every number that is sent must be valid JSON.
func TestSentNumbersAreValidJSON(t *testing.T) {
	dir := t.TempDir()
	for _, raw := range []string{".5", "-.5", "5.", "+5.2", "05.2", "Inf", "-inf", "Infinity", "0x1p-2", "1e-5", "1E+05"} {
		writeFile(t, dir, "d.csv", "t,temp\n0,"+raw+"\n1,1\n")
		data := config.DataSpec{Layout: "rows", File: "d.csv", Time: config.TimeSpecified{Column: "t"}}
		s, err := loadDir(dir, data, 0, dev(config.FieldSpec{Name: "temp", Source: "temp"}))
		if err != nil {
			continue // rejecting the input is also correct
		}
		if text := slices.Collect(s["d1"].Readings)[0].V[0].Text; !json.Valid([]byte(`{"temp":` + text + `}`)) {
			t.Errorf(`recording %q is sent as {"temp":%s}, which is not valid JSON`, raw, text)
		}
	}
}

// The window applies to the time of a reading, its last value (docs/formats.md
// §2.5), so it never splits a reading.
func TestWindowKeepsReadingsWhole(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.csv", "Time,x\n0,1\n10.000,40\n20.000,41\n")
	writeFile(t, dir, "b.csv", "Time,x\n0.004,2\n10.004,90\n20.004,91\n")
	d := dev(config.FieldSpec{Name: "a", Source: "a.csv"}, config.FieldSpec{Name: "b", Source: "b.csv"})
	d.Messages[0].WithinUS = 15000
	for _, w := range [][2]string{{"0", "20.002"}, {"10.002", "30"}} {
		out, err := loadDir(dir, config.DataSpec{Layout: "files", From: w[0], To: w[1]}, 0, d)
		if err != nil {
			t.Fatal(err)
		}
		for r := range out["d1"].Readings {
			if len(r.V) != 2 {
				b, _ := json.Marshal(r)
				t.Errorf("window %s–%s s: incomplete reading: %s", w[0], w[1], b)
			}
		}
	}
}

// A layout: files input without a header line must not lose its first value.
func TestFilesWithoutHeaderLoseNothing(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.csv", "0,40\n1,41\n2,42\n")
	out, err := loadDir(dir, config.DataSpec{Layout: "files"}, 0, dev(config.FieldSpec{Name: "a", Source: "a.csv"}))
	if err != nil {
		return // rejecting the input is also correct
	}
	if n := out["d1"].Len(); n != 3 {
		t.Errorf("3 values in the file, %d readings, nothing in skipped (%v), no warning", n, out["d1"].Skipped)
	}
}

// A column name that occurs twice is ambiguous.
func TestDuplicateColumnName(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.csv", "t,temp,temp\n0,20,99\n1,21,98\n")
	s, err := Open(config.Data{Dir: dir, Layout: "rows", File: "d.csv", Comma: ",", Time: config.TimeSpec{Column: "t", Unit: "s"}})
	if err == nil && s.Has("temp") {
		t.Error("the duplicate column temp was accepted")
	}
}

// layout: long with repeated time stamps: file order decides (docs/formats.md §2.4).
func TestLongRepeatedTimestamps(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "d.csv", "t,s,v\n0,temp,1\n0,hum,2\n0,temp,3\n0,hum,4\n1,temp,5\n")
	d := dev(config.FieldSpec{Name: "temp", Source: "temp"}, config.FieldSpec{Name: "hum", Source: "hum"})
	data := config.DataSpec{Layout: "long", File: "d.csv", Sensor: "s", Value: "v", Time: config.TimeSpecified{Column: "t"}}
	out, err := loadDir(dir, data, 0, d)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for r := range out["d1"].Readings {
		s := ""
		for _, v := range r.V {
			s += v.Field + v.Text + " "
		}
		got = append(got, strings.TrimSpace(s))
	}
	if want := "temp1 hum2|temp3 hum4|temp5"; strings.Join(got, "|") != want {
		t.Errorf("got:  %s\nwant: %s", strings.Join(got, "|"), want)
	}
}

// Values and times of a large gzipped table come back unchanged and in order.
func TestGzipTableRoundTrip(t *testing.T) {
	dir := t.TempDir()
	text := "t,temp,hum\n"
	type row struct{ t, a, b string }
	var rows []row
	for i := range 3000 {
		r := row{fmt.Sprintf("%.3f", 1798368725.139+float64(i/2)*0.05), fmt.Sprintf("%.2f", 20+float64(i%37)/100), fmt.Sprint(i)}
		rows = append(rows, r)
		text += r.t + "," + r.a + "," + r.b + "\n"
	}
	writeFile(t, dir, "d.csv.gz", text)
	d := dev(config.FieldSpec{Name: "temp", Source: "temp", Decimals: intPtr(2)}, config.FieldSpec{Name: "hum", Source: "hum"})
	out, err := loadDir(dir, config.DataSpec{Layout: "rows", File: "d.csv.gz", Time: config.TimeSpecified{Column: "t"}}, 0, d)
	if err != nil {
		t.Fatal(err)
	}
	s := out["d1"]
	if s.Len() != len(rows) {
		t.Fatalf("%d of %d rows", s.Len(), len(rows))
	}
	for i, r := range slices.Collect(s.Readings) {
		want, _ := strconv.ParseFloat(rows[i].a, 64)
		got, _ := strconv.ParseFloat(r.V[0].Text, 64)
		at := int64(i/2) * 50000
		if got != want || r.V[1].Text != rows[i].b || r.T != at {
			t.Fatalf("row %d: %+v at %d, want %+v at %d", i, r.V, r.T, rows[i], at)
		}
	}
}
