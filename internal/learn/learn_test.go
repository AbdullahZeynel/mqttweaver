// SPDX-License-Identifier: AGPL-3.0-or-later

package learn

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runInit runs Init on one data file. A name with a slash means a folder: text
// then holds files separated by "#", each starting with its name on a line.
func runInit(t *testing.T, name, text string) (project string, templates map[string]string, output string) {
	t.Helper()
	in, out := t.TempDir(), filepath.Join(t.TempDir(), "p")
	path := in
	if strings.Contains(name, "/") {
		for _, part := range strings.Split(text, "#") {
			file, body, _ := strings.Cut(part, "\n")
			os.WriteFile(filepath.Join(in, file), []byte(body), 0o644)
		}
	} else {
		path = filepath.Join(in, name)
		os.WriteFile(path, []byte(text), 0o644)
	}
	if err := Init(path, out, func(f string, a ...any) { output += fmt.Sprintf(f+"\n", a...) }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "project.yaml"))
	templates = map[string]string{}
	files, _ := filepath.Glob(filepath.Join(out, "library", "devices", "*.yaml"))
	for _, f := range files {
		x, _ := os.ReadFile(f)
		templates[strings.TrimSuffix(filepath.Base(f), ".yaml")] = string(x)
	}
	return string(b), templates, output
}

func wantContains(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("missing %q in\n%s", w, text)
		}
	}
}

func TestWideTableWithDevicesAndCodes(t *testing.T) {
	rows := "date;station;temperature;hum\n"
	for i := range 60 {
		for _, d := range []string{"north", "south"} {
			v := fmt.Sprintf("%d.%d", 20+i%4, i%10)
			if i%20 == 7 {
				v = "-200"
			}
			rows += fmt.Sprintf("01.03.2026 10:%02d;%s;%s;%d\n", i, d, v, 50+i%7)
		}
	}
	p, k, output := runInit(t, "a.csv", rows)
	wantContains(t, p, `delimiter: ";"`, `format: "02.01.2006 15:04"`, `missing: ["-200"]`, `each: "station"`)
	wantContains(t, k["device"], "period: 60s", "temperature: { unit: \"?\", decimals: 1", "hum:         { unit: \"?\", decimals: 0")
	wantContains(t, output, "the value -200 appears 6 times")
}

func TestLongTable(t *testing.T) {
	rows := "ts,sensor,value\n"
	for i := range 40 {
		rows += fmt.Sprintf("%d,temp,%d.5\n%d,hum,%d\n", 1700000000000+i*5000, 20+i%5, 1700000000000+i*5000, 40+i%9)
	}
	p, k, _ := runInit(t, "b.csv", rows)
	wantContains(t, p, "layout: long", "unit: ms", `sensor: "sensor"`, `temp: "temp"`)
	wantContains(t, k["device"], "period: 5.00s")
}

// A folder with several messages, a field with a clock offset, and a repeated
// extreme value that is not a missing-value code.
func TestFolder(t *testing.T) {
	hr, bp, set, bt := "x__hr.csv\nTime,v\n", "x__bp.csv\nTime,v\n", "x__set.csv\nTime,v\n", "x__bt.csv\nTime,v\n"
	for i := range 100 {
		s := float64(i) * 2
		hr += fmt.Sprintf("%.3f,%d\n", s, 60+i%5)
		bp += fmt.Sprintf("%.3f,%d\n", s+float64(i%2)/100, 90+i%7)
		bt += fmt.Sprintf("%.3f,%.1f\n", s+0.4, 36+float64(i%4)/10)
		if i%4 == 0 {
			set += fmt.Sprintf("%.3f,4\n", s+0.9)
		}
	}
	bp += "200.000,250\n202.000,250\n204.000,250\n"
	p, k, output := runInit(t, "f/", hr+"#"+bp+"#"+set+"#"+bt)
	wantContains(t, p, "layout: files", `hr: "x__hr.csv"`)
	if strings.Contains(p, "missing:") {
		t.Error("250 is a reading, not a code")
	}
	wantContains(t, k["x"], "period: 2.00s", "message-1:", "message-3:", "within: 20ms")
	wantContains(t, output, "x__bt.csv: time stamps lag by a constant 0.40 s", "shift: { bt: -0.40s }")
}

// Stations of one kind can have different value ranges. The draft must cover
// all of them, including a missing-value code that the first station never has.
func TestRangesOfAllDevices(t *testing.T) {
	rows := "time,station,level\n"
	for i := range 100 {
		third := fmt.Sprintf("%d.25", 40+i%5)
		if i%25 == 3 {
			third = "-999"
		}
		rows += fmt.Sprintf("%d,a,%d.5\n%d,b,%d.5\n%d,c,%s\n", i, 10+i%5, i, 20+i%5, i, third)
	}
	p, k, _ := runInit(t, "a.csv", rows)
	wantContains(t, p, `missing: ["-999"]`, `each: "station"`)
	wantContains(t, k["device"], "decimals: 2", "usual: [10.5, 44.25]")
	if !strings.Contains(p, `dir: "`) || strings.Contains(p, `dir: "/`) {
		t.Errorf("the path to the data should be relative:\n%s", p)
	}
}
