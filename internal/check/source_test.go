// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func digits(n int) *int { return &n }

func TestFormatValue(t *testing.T) {
	for _, c := range []struct {
		raw      string
		decimals *int
		want     string
	}{
		{"36.29999924", digits(1), "36.3"}, // 36.3 in 32 bits
		{"0.30000001192092896", digits(1), "0.3"},
		{"1234567.875", digits(1), "1234567.9"},
		{"0.30000000000000004", digits(1), "0.3"}, // 0.1 + 0.2 in 64 bits
		{"36.10000228881836", digits(1), "36.1"},  // 36.1 in 32 bits, and one step on
		{"36.09999466", digits(1), "36.1"},        // one step the other way
		{"36.10000610", digits(1), "36.10000610"}, // two steps
		{"36.100004", digits(1), "36.100004"},     // close to a neighbour, but not a 32-bit number
		{"1234567.89", digits(1), "1234567.89"},   // close, but a different number
		{"5000000.5", digits(0), "5000000.5"},     // a neighbour in 32 bits, but half a unit away
		{"36.3001", digits(1), "36.3001"},
		{".5", digits(1), "0.5"},
		{".55", digits(1), "0.55"},
		{"+5.2", nil, "5.2"},
		{"007", nil, "7"},
		{"1e-7", nil, "1e-7"},
		{"36.0", digits(1), "36"},
		{"36.50", digits(2), "36.5"},
		{"412", digits(0), "412"},
		{"1e3", digits(0), "1000"},
		{"21.85", digits(1), "21.85"}, // more decimals than the device has
		{"99.6", digits(0), "99.6"},
		{"-0.04", digits(1), "-0.04"},
		{"-0.0", digits(1), "0"},
		{"36.0", nil, "36.0"},
		{"open", digits(1), "open"},
	} {
		if got := (&field{Decimals: c.decimals}).format(c.raw); got != c.want {
			t.Errorf("%s is formatted as %s, want %s", c.raw, got, c.want)
		}
	}
}

// readFixture runs readSource on the given files and returns the readings of
// the first device, each as "group#row@time field=text ...".
func readFixture(t *testing.T, r *run, files map[string]string) []string {
	t.Helper()
	r.Data.Dir = t.TempDir()
	for name, text := range files {
		data := []byte(text)
		if strings.HasSuffix(name, ".gz") {
			var packed bytes.Buffer
			z := gzip.NewWriter(&packed)
			z.Write(data)
			z.Close()
			data = packed.Bytes()
		}
		if err := os.WriteFile(filepath.Join(r.Data.Dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.readSource(); err != nil {
		t.Fatal(err)
	}
	var out []string
	d := r.Devices[0]
	for g, readings := range d.readings {
		for row, at := range readings.at {
			words := fmt.Sprintf("%s#%d@%d", d.Messages[g].Name, row, at)
			text := readings.text(row)
			for _, f := range present(text) {
				words += " " + d.Messages[g].Fields[f].Name + "=" + text[f]
			}
			out = append(out, words)
		}
	}
	return out
}

func compareLines(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func fieldsOf(names ...string) []field {
	var out []field
	for _, n := range names {
		out = append(out, field{Name: n, Key: n, Source: n})
	}
	return out
}

// The fields of one answer have time stamps a few milliseconds apart.
func TestFilesLayout(t *testing.T) {
	r := &run{}
	r.Data.Layout = "files"
	fields := fieldsOf("a.csv", "b.csv.gz", "c.csv")
	for i, name := range []string{"a", "b", "c"} {
		fields[i].Name = name
	}
	fields[2].Shift = -second // the clock of c is one second ahead
	r.Devices = []*device{{Messages: []group{{Name: "g", Within: 5000, Fields: fields}}}}
	r.Window.From = 1000000
	got := readFixture(t, r, map[string]string{
		"a.csv":    "Time,a\n1.000,10\n2.000,11\n3.000,12\n5.000,13\n5.002,14\n",
		"b.csv.gz": "1.003,20\n2.005,21\n3.0051,22\n5.003,23\n", // no title line
		"c.csv":    "Time,c\n2.003,30\n4.0051,31\n",             // with the shift, the same moments as b
	})
	compareLines(t, got, []string{
		"g#0@3000 a=10 b=20 c=30", // the moment of the last value
		"g#1@1005000 a=11 b=21",   // 5 ms apart
		"g#2@2000000 a=12",        // 5.1 ms apart
		"g#3@2005100 b=22 c=31",
		"g#4@4000000 a=13", // a second value of a starts a new reading
		"g#5@4003000 a=14 b=23",
	})
}

func TestLongLayout(t *testing.T) {
	r := &run{}
	r.Data.Layout, r.Data.File, r.Data.Delimiter = "long", "long.csv", ";"
	r.Data.Sensor, r.Data.Value, r.Data.Time.Column, r.Data.Time.Unit = "sensor", "value", "t", "ms"
	fields := fieldsOf("temp", "hum")
	fields[1].Shift = -second / 2 // the clock of the humidity is half a second ahead
	r.Devices = []*device{{Where: map[string]text{"device": "7"}, Messages: []group{{Name: "g", Fields: fields}}}}
	got := readFixture(t, r, map[string]string{"long.csv": "t;device;sensor;value\n" +
		"500;7;hum;40\n0;7;temp;20\n0;8;temp;99\n" + // two fields of one moment and a value of another device
		"1000;7;temp;21\n1500;7;hum;41\n1000;7;temp;22\n" + // the same field twice
		"2000;7;light;5\n2501;7;hum;42\n"})
	compareLines(t, got, []string{
		"g#0@0 temp=20 hum=40",
		"g#1@1000000 temp=21 hum=41", // in the order of the file
		"g#2@1000000 temp=22",
		"g#3@2001000 hum=42",
	})
}

func TestRowsLayout(t *testing.T) {
	r := &run{}
	r.Data.Layout, r.Data.File, r.Data.Time.Column = "rows", "rows.csv", "t"
	r.Data.Missing = []text{"-200", "none"}
	d := &device{Messages: []group{
		{Name: "g", Fields: fieldsOf("temp", "hum")},
		{Name: "h", Fields: fieldsOf("bis", "sqi")},
	}}
	d.NoValue.How, d.NoValue.Field = "zero", "bis"
	d.Messages[1].Fields[1].Shift = -500000 // the clock of sqi is half a second ahead
	r.Devices = []*device{d}
	r.Window.From, r.Window.To = 1000000, 5000000
	got := readFixture(t, r, map[string]string{"rows.csv": "\ufefft,temp,hum,bis,sqi\n" +
		"0,1,,1,1\n" + // before the window, so the missing value is not counted
		"3,22,42,0.00,90\n" + // out of order; 0 means "no value" for bis
		"1,20,-200,40,88\n" +
		"1.2,20.5,40.5,1,none\n" + // with the shift, sqi is before the window
		"2,-200.0,NaN,41, none \n" + // no value for g
		"3,23,43,42,0\n" + // the same time again; 0 is a value for sqi
		"4, 24 ,,43,\n" +
		"5,1,1,1,1\n"}) // at the end of the window, so outside
	compareLines(t, got, []string{
		"g#0@0 temp=20",
		"g#1@200000 temp=20.5 hum=40.5",
		"g#2@2000000 temp=22 hum=42",
		"g#3@2000000 temp=23 hum=43",
		"g#4@3000000 temp=24",
		"h#0@0 bis=40 sqi=88", // sqi is before the window, but the last value counts
		"h#1@200000 bis=1",
		"h#2@1000000 bis=41",
		"h#3@1500000 sqi=90",
		"h#4@2000000 bis=42 sqi=0",
		"h#5@3000000 bis=43",
	})
	for name, want := range map[string]skip{"temp": {Missing: 1}, "hum": {Missing: 3}, "bis": {NoValue: 1}, "sqi": {Missing: 2}} {
		if got := d.skips[name]; got != want {
			t.Errorf("%s: skipped %+v, want %+v", name, got, want)
		}
	}
}

func TestNoValueCodes(t *testing.T) {
	r := &run{}
	r.Data.Layout, r.Data.File, r.Data.Time.Column = "rows", "codes.csv", "t"
	d := &device{Messages: []group{{Name: "g", Fields: fieldsOf("a", "b")}}}
	d.NoValue.How, d.NoValue.Codes = "code", []text{"127", "-999"}
	d.Where = map[string]text{"room": "3"}
	d.Messages[0].Fields[1].Missing = []text{"-1"} // a code for b only
	r.Devices = []*device{d}
	got := readFixture(t, r, map[string]string{"codes.csv": "t,room,a,b\n0,3,127.0,5\n1,4,8,8\n1.5,3.0,6,-999\n2,3,-1,-1.0\n"})
	compareLines(t, got, []string{"g#0@0 b=5", "g#1@1500000 a=6", "g#2@2000000 a=-1"})
	if a, b := d.skips["a"], d.skips["b"]; a != (skip{NoValue: 1}) || b != (skip{Missing: 1, NoValue: 1}) {
		t.Errorf("skipped %+v and %+v", a, b)
	}
}

func TestInfiniteValue(t *testing.T) {
	for _, value := range []string{"inf", "-Infinity", "1e999"} {
		r := &run{Devices: []*device{{Messages: []group{{Name: "g", Fields: fieldsOf("a")}}}}}
		r.Data.Dir, r.Data.Layout, r.Data.File, r.Data.Time.Column = t.TempDir(), "rows", "x.csv", "t"
		writeFile(t, r.Data.Dir, "x.csv", "t,a\n1,"+value+"\n")
		if err := r.readSource(); err == nil {
			t.Errorf("%s is accepted as a measurement", value)
		}
		r.Data.Missing = []text{text(value)}
		if err := r.readSource(); err != nil {
			t.Errorf("%s is listed as a missing value, but: %v", value, err)
		}
	}
}

const dayFirst = "02.01.2006 15:04:05"

// Unit date works in every layout.
func TestDateColumn(t *testing.T) {
	const first, second = "05.03.2026 08:00:00", "05.03.2026 08:00:01.250"
	start := time.Date(2026, 3, 5, 8, 0, 0, 0, time.UTC).UnixMicro()
	for layout, files := range map[string]map[string]string{
		"rows":  {"x.csv": "t,a\n" + first + ",1\n" + second + ",2\n"},
		"long":  {"x.csv": "t,sensor,value\n" + first + ",a,1\n" + second + ",a,2\n"},
		"files": {"a.csv": "Time,a\n" + first + ",1\n" + second + ",2\n"},
	} {
		fields := fieldsOf("a")
		r := &run{Devices: []*device{{Messages: []group{{Name: "g", Fields: fields}}}}}
		r.Data.Layout, r.Data.File, r.Data.Sensor, r.Data.Value = layout, "x.csv", "sensor", "value"
		r.Data.Time.Column, r.Data.Time.Unit, r.Data.Time.Format = "t", "date", dayFirst
		r.Window.From = start
		if layout == "files" {
			fields[0].Source = "a.csv"
		}
		compareLines(t, readFixture(t, r, files), []string{"g#0@0 a=1", "g#1@1250000 a=2"})
	}
}
