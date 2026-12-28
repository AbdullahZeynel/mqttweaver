// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/learn"
)

func writeProject(t *testing.T, csv, project, kind string) string {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "library", "devices"), 0o755)
	for name, text := range map[string]string{"d.csv": csv, "project.yaml": project, "library/devices/store.yaml": kind} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const storeProject = "name: store\ndata: { file: d.csv, time: { column: t } }\ndevices:\n  - { name: d1, kind: store, topic: d/1, from: { temp: temp } }\n"

// The run ends with the data; every reading must be sent at any speed.
func TestEveryReadingSentAtAnySpeed(t *testing.T) {
	csv := "t,temp\n"
	const rows = 100
	for i := range rows {
		csv += fmt.Sprintf("%d,%d\n", 1798368725+i, 20+i%5)
	}
	dir := writeProject(t, csv, storeProject, "device: Store\nsensors: { temp: { decimals: 0 } }\n")
	for _, speed := range []float64{1, 2, 3, 7, 10, 60, 100} {
		o := Options{Project: dir, Home: "../..", Speed: speed, Out: &bytes.Buffer{}}
		_, spec, streams, err := Prepare(o)
		if err != nil {
			t.Fatal(err)
		}
		v, err := simulate(&spec.Devices[0], streams["d1"], spec.Speed, o.length(spec))
		if err != nil {
			t.Fatal(err)
		}
		if v.sent != rows {
			t.Errorf("speed %g: %d readings, but only %d messages", speed, rows, v.sent)
		}
	}
}

// init must pick decimals with the same tolerance that later rounds the values.
func TestInitKeepsLargeValues(t *testing.T) {
	csv := "time,energy_wh\n"
	want := []string{}
	for i := range 50 {
		v := fmt.Sprintf("%.2f", 1234567.89+float64(i)*3.17)
		want = append(want, v)
		csv += fmt.Sprintf("%d,%s\n", 1798368725+i*10, v)
	}
	in := t.TempDir()
	os.WriteFile(filepath.Join(in, "meter.csv"), []byte(csv), 0o644)
	out := filepath.Join(t.TempDir(), "meter")
	if err := learn.Init(filepath.Join(in, "meter.csv"), out, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	_, spec, streams, err := Prepare(Options{Project: out, Home: "../..", Out: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	bad := 0
	first := ""
	for i, r := range slices.Collect(streams[spec.Devices[0].Name].Readings) {
		if got := r.V[0].Text; got != strings.TrimSuffix(strings.TrimRight(want[i], "0"), ".") {
			if bad == 0 {
				first = want[i] + " → " + got
			}
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("init + up: %d of %d measurements changed (%s); decimals found: %d", bad, len(want), first, *spec.Devices[0].Messages[0].Fields[0].Decimals)
	}
}

// A "no value" code found in one column must not apply to another, where the
// same number is a real measurement.
func TestInitNoValueCodeStaysInItsColumn(t *testing.T) {
	csv := "time,hum,outside\n"
	real := 0
	for i := range 60 {
		hum := fmt.Sprint(50 + i%5)
		if i%15 == 7 {
			hum = "-1"
		}
		outside := -3 + i%6
		if outside == -1 {
			real++
		}
		csv += fmt.Sprintf("%d,%s,%d\n", 1798368725+i*10, hum, outside)
	}
	in := t.TempDir()
	os.WriteFile(filepath.Join(in, "w.csv"), []byte(csv), 0o644)
	out := filepath.Join(t.TempDir(), "w")
	output := ""
	if err := learn.Init(filepath.Join(in, "w.csv"), out, func(f string, a ...any) { output += fmt.Sprintf(f+"\n", a...) }); err != nil {
		t.Fatal(err)
	}
	_, spec, streams, err := Prepare(Options{Project: out, Home: "../..", Out: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range spec.Devices {
		if n := streams[d.Name].Skipped["outside"].Missing; n > 0 {
			t.Errorf("%d real readings of −1 °C were dropped as \"no value\"; output of init:\n%s", n, output)
		}
	}
}

// Two fields with one name would repeat a JSON key, and most readers keep only
// the last value.
func TestDuplicateJSONKeyRejected(t *testing.T) {
	project := strings.Replace(storeProject, "from: { temp: temp }", "from: { temp: temp, hum: hum }, names: { temp: v, hum: v }", 1)
	dir := writeProject(t, "t,temp,hum\n0,1,5\n1,2,6\n", project, "device: Store\nsensors: { temp: { decimals: 0 }, hum: { decimals: 0 } }\n")
	_, spec, streams, err := Prepare(Options{Project: dir, Home: "../..", Out: &bytes.Buffer{}})
	if err != nil {
		return // rejecting the project is also correct
	}
	v, _ := simulate(&spec.Devices[0], streams["d1"], 1, 10e9)
	t.Errorf("duplicate key accepted: %s", v.first[0])
}
