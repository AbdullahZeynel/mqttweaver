// SPDX-License-Identifier: AGPL-3.0-or-later

package learn

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// mergeWindowUS is the largest distance in µs between time stamps of one message.
const mergeWindowUS = 120_000

// group is a set of fields that arrive together: one message of the device.
type group struct {
	fields []*series
	lead   *series
	starts []int64 // start time of each message, µs
	spread float64 // 99.9th percentile of the duration of one message, µs
}

// groups splits the fields of a device into messages by shared time stamps.
func groups(u *deviceData) []*group {
	// Fields with the most distinct time stamps come first. Repeated time stamps
	// are counted once, so duplicated rows do not raise a field's rank.
	order := append([]*series(nil), u.fields...)
	moments := map[*series]int{}
	for _, s := range order {
		for i, t := range s.t {
			if i == 0 || t > s.t[i-1]+mergeWindowUS {
				moments[s]++
			}
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if moments[a] != moments[b] {
			return moments[a] > moments[b]
		}
		return len(a.t) < len(b.t)
	})
	member := map[*series]*group{}
	var out []*group
	for _, s := range order {
		for _, g := range out {
			if overlap(g.fields[0].t, s.t) >= 0.5 { // fields[0] is the leading field until reordering below
				member[s] = g
				break
			}
		}
		if member[s] == nil {
			member[s] = &group{fields: []*series{s}}
			out = append(out, member[s])
		}
		if g := member[s]; g.fields[0] != s {
			g.fields = append(g.fields, s)
		}
	}
	for _, g := range out { // restore the order of the data within a message
		g.lead = g.fields[0]
		in := map[*series]bool{}
		for _, s := range g.fields {
			in[s] = true
		}
		g.fields = g.fields[:0]
		for _, s := range u.fields {
			if in[s] {
				g.fields = append(g.fields, s)
			}
		}
		g.findStarts()
	}
	return out
}

// overlap is the share of time stamps in b within mergeWindowUS of one in a.
func overlap(a, b []int64) float64 {
	n, j := 0, 0
	for _, t := range b {
		for j < len(a) && a[j] < t-mergeWindowUS {
			j++
		}
		if j < len(a) && a[j] <= t+mergeWindowUS {
			n++
		}
	}
	return float64(n) / float64(max(1, len(b)))
}

// findStarts fills in starts and spread.
func (g *group) findStarts() {
	type stamp struct {
		t    int64
		lead bool
	}
	var all []stamp
	for _, s := range g.fields {
		for _, t := range s.t {
			all = append(all, stamp{t, s == g.lead})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].t < all[j].t })
	led := false // the current message already has a value of the leading field
	var spreads []float64
	for _, x := range all {
		if n := len(g.starts); n == 0 || x.t-g.starts[n-1] > mergeWindowUS || x.lead && led {
			g.starts, spreads, led = append(g.starts, x.t), append(spreads, 0), false
		} else {
			spreads[n-1] = float64(x.t - g.starts[n-1])
		}
		led = led || x.lead
	}
	sort.Float64s(spreads)
	g.spread = quantile(spreads, 0.999)
}

func gaps(t []int64) (p5, p50, p95 float64, sorted []float64) {
	for i := 1; i < len(t); i++ {
		sorted = append(sorted, float64(t[i]-t[i-1])/1e6)
	}
	sort.Float64s(sorted)
	return quantile(sorted, .05), quantile(sorted, .5), quantile(sorted, .95), sorted
}

func seconds(s float64) string {
	switch {
	case s >= 3600:
		return strconv.FormatFloat(s/3600, 'f', 1, 64) + "h"
	case s >= 120:
		return strconv.FormatFloat(s/60, 'f', 0, 64) + "m"
	case s >= 10:
		return strconv.FormatFloat(s, 'f', 0, 64) + "s"
	}
	return strconv.FormatFloat(s, 'f', 2, 64) + "s"
}

// period is the median interval of the device's first message.
func period(u *deviceData) string {
	_, p50, _, _ := gaps(groups(u)[0].starts)
	return seconds(p50)
}

// changeInterval is the mean time between changes of a field's value, or "never"
// if it changes fewer than five times.
func changeInterval(s *series) string {
	n := 0
	for i := 1; i < len(s.v); i++ {
		if s.v[i] != s.v[i-1] {
			n++
		}
	}
	if n < 5 {
		return "never"
	}
	return seconds(float64(s.t[len(s.t)-1]-s.t[0]) / 1e6 / float64(n))
}

// clockOffsets reports fields whose time stamps lag the field with the most
// readings by a constant amount, as when sensors were recorded with different
// time origins.
func clockOffsets(u *deviceData) (notes []string) {
	main := u.fields[0]
	for _, s := range u.fields {
		if len(s.t) > len(main.t) {
			main = s
		}
	}
	_, p, _, _ := gaps(main.t)
	for _, s := range u.fields {
		if s == main || len(s.t) < 50 {
			continue
		}
		var d []float64
		j := 0
		for _, t := range s.t {
			for j+1 < len(main.t) && main.t[j+1] <= t+500 {
				j++
			}
			if x := float64(t-main.t[j]) / 1e6; x >= -0.001 && x < p {
				d = append(d, x)
			}
		}
		sort.Float64s(d)
		if len(d) < len(s.t)/2 {
			continue
		}
		if m := quantile(d, .5); m > 0.12 && quantile(d, .95)-quantile(d, .05) < 0.05 {
			notes = append(notes, fmt.Sprintf("%s: time stamps lag by a constant %.2f s. If the field belongs to the same reading, correct it in the project: shift: { %s: -%.2fs }",
				s.ref, m, s.name, m))
		}
	}
	return notes
}

// template is the device template of u as YAML.
func template(u *deviceData, f *dataset) string {
	var b strings.Builder
	all := groups(u)
	t := all[0].starts
	p5, p50, p95, sorted := gaps(t)
	long, longest := 0, 0.0
	for _, g := range sorted {
		if g > 5*p50 {
			long++
		}
		longest = max(longest, g)
	}
	hours := float64(t[len(t)-1]-t[0]) / 3.6e9
	fmt.Fprintf(&b, "# Draft: found in the data by `mqttweaver init`. Correct the names and units (?); if you have the device's manual, add speaks and no_value (docs/settings.md).\n")
	fmt.Fprintf(&b, "device: %s\n", u.name)
	fmt.Fprintf(&b, "rhythm: { period: %s, p5: %s, p95: %s, source: data }\n", seconds(p50), seconds(p5), seconds(p95))
	fmt.Fprintf(&b, "gaps:   { per_hour: %.1f, longest: %s, source: data }\n", float64(long)/max(hours, 0.01), seconds(longest))
	if f.layout == "rows" {
		b.WriteString("sensors:\n")
		writeFields(&b, "  ", u.fields)
		return b.String()
	}
	b.WriteString("messages:\n")
	for i, g := range all {
		name := "all"
		if len(all) > 1 {
			name = fmt.Sprintf("message-%d", i+1)
		}
		fmt.Fprintf(&b, "  %s:\n", name)
		if g.spread > 0 {
			fmt.Fprintf(&b, "    within: %s\n", time.Duration(math.Ceil(g.spread/10_000)*10+10)*time.Millisecond)
		}
		b.WriteString("    source: data\n    fields:\n")
		writeFields(&b, "      ", g.fields)
	}
	return b.String()
}

func writeFields(b *strings.Builder, pad string, fields []*series) {
	width := 0
	for _, s := range fields {
		width = max(width, len(s.name))
	}
	for _, s := range fields {
		v := s.allValues()
		sort.Float64s(v)
		n := func(x float64) string { return strconv.FormatFloat(x, 'g', 6, 64) }
		codes := ""
		if len(s.codes) > 0 {
			codes = ", missing: [" + strings.Join(s.codes, ", ") + "]"
		}
		fmt.Fprintf(b, "%s%-*s { unit: \"?\", decimals: %d, changes: %s, usual: [%s, %s]%s }\n",
			pad, width+1, s.name+":", s.decimals, changeInterval(s), n(quantile(v, .05)), n(quantile(v, .95)), codes)
	}
}

// project is the project.yaml of the dataset found in dir.
func project(f *dataset, dir, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Draft written by `mqttweaver init`.\nname: %s\ndata:\n  dir: %q\n  layout: %s\n", slug(name), dir, f.layout)
	if f.layout != "files" {
		fmt.Fprintf(&b, "  file: %q\n", f.file)
	}
	if f.comma != "," {
		fmt.Fprintf(&b, "  delimiter: %q\n", f.comma)
	}
	var t []string
	if f.timeColumn != "" {
		t = append(t, fmt.Sprintf("column: %q", f.timeColumn))
	}
	t = append(t, "unit: "+f.timeUnit)
	if f.timeFormat != "" {
		t = append(t, fmt.Sprintf("format: %q", f.timeFormat))
	}
	fmt.Fprintf(&b, "  time: { %s }\n", strings.Join(t, ", "))
	if f.layout == "long" {
		fmt.Fprintf(&b, "  sensor: %q\n  value: %q\n", f.sensor, f.value)
	}
	if len(f.missing) > 0 {
		var q []string
		for _, m := range f.missing {
			q = append(q, strconv.Quote(m))
		}
		fmt.Fprintf(&b, "  missing: [%s]   # not sent, but counted\n", strings.Join(q, ", "))
	}
	b.WriteString("devices:\n")
	prefix := slug(name) // first topic level
	for _, u := range f.devices {
		id := u.name
		if u.each != "" {
			fmt.Fprintf(&b, "  - each: %q\n    name: \"%s-{%s}\"\n    kind: %s\n    topic: \"%s/{%s}\"\n", u.each, id, u.each, id, prefix, u.each)
		} else {
			fmt.Fprintf(&b, "  - name: %s\n    kind: %s\n    topic: %s/%s\n", strings.ReplaceAll(id, "_", "-"), id, prefix, id)
		}
		b.WriteString("    # via: esp32-pubsubclient      the gateway, if the device does not speak MQTT itself\n    from:\n")
		for _, s := range u.fields {
			fmt.Fprintf(&b, "      %s: %q\n", s.name, s.ref)
		}
	}
	fmt.Fprintf(&b, "listeners:\n  - { name: panel, topics: [\"%s/#\"] }\n", prefix)
	return b.String()
}
