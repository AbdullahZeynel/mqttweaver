// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Random search for wrong labels. A device replays the same recording with and
// without commands. The difference between the two runs shows what the log has to
// say about each message.

import (
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// randomCase is a device with a recording and commands.
type randomCase struct {
	d       *config.DeviceSpec
	mode    string // send rule
	rs      []source.Reading
	actions []action
	text    []string
	kinds   []string
}

// newRandomCase draws a case. classes gives the class of each event; if it is nil,
// every command has its default class.
func newRandomCase(r *rand.Rand, commands int, classes map[int]string) randomCase {
	classFor := func(event int, usual string) string {
		if classes != nil {
			return classes[event]
		}
		return usual
	}
	modes := []struct {
		name string
		send config.SendSpec
	}{
		{"every-reading", config.SendSpec{When: "every-reading"}},
		{"every-reading split", config.SendSpec{When: "every-reading", Split: "field", As: "number"}},
		{"on-change", config.SendSpec{When: "on-change"}},
		{"on-change split", config.SendSpec{When: "on-change", Split: "field", As: "number"}},
		{"every", config.SendSpec{EveryUS: 2e6}},
		{"every split", config.SendSpec{EveryUS: 2e6, Split: "field", As: "number"}},
		{"every merge", config.SendSpec{EveryUS: 2e6, Merge: true}},
	}
	m := modes[r.IntN(len(modes))]
	c := randomCase{mode: m.name, d: testDevice(m.send)}
	if m.send.EveryUS > 0 {
		c.d.TickPhaseUS = int64(r.IntN(8)) * 250_000
	}
	rowA, rowB := 0, 0
	for i := range 3 + r.IntN(6) {
		sec := float64(i)
		if r.IntN(8) > 0 {
			values := []string{"temp", fmt.Sprint(20 + r.IntN(3))}
			if r.IntN(4) > 0 {
				values = append(values, "hum", fmt.Sprint(50+r.IntN(2)))
			}
			c.rs = append(c.rs, reading(rowA, sec, "a", values...))
			rowA++
		}
		if r.IntN(3) == 0 {
			c.rs = append(c.rs, reading(rowB, sec+0.5, "b", "set", fmt.Sprint(4+r.IntN(2))))
			rowB++
		}
	}
	sec := 0.0
	for e := 1; e <= commands; e++ {
		sec += 0.1 + float64(r.IntN(25))/10
		dur := randomDuration(r)
		var a action
		var kind, text string
		switch k := r.IntN(10); {
		case k < 7:
			name, s := randomModule(r)
			kind, text = name, fmt.Sprintf("run %s strength=%g for=%.1f as=attack", name, s, dur)
			a = run(e, sec, name, classFor(e, "attack"), s, dur)
		case k < 9:
			every := randomRate(r)
			kind, text = "set", fmt.Sprintf("set every=%s for=%.1f as=normal", every, dur)
			a = set(e, sec, every, classFor(e, "normal"), dur)
		default:
			kind, text = "pause", fmt.Sprintf("pause for=%.1f as=fault", dur+0.5)
			a = command(sec, Command{Event: e, Do: "pause", As: classFor(e, "fault"), ForUS: int64((dur + 0.5) * 1e6)})
		}
		if len(c.kinds) > 0 && c.kinds[len(c.kinds)-1] == "pause" && kind == "pause" {
			continue // refused if the device is still paused
		}
		c.actions, c.kinds = append(c.actions, a), append(c.kinds, kind)
		c.text = append(c.text, fmt.Sprintf("at %.1f: %s (event %d)", sec, text, e))
	}
	return c
}

// randomDuration returns 0, which means no end, in one of three cases.
func randomDuration(r *rand.Rand) float64 {
	if r.IntN(3) == 0 {
		return 0
	}
	return 0.3 + float64(r.IntN(30))/10
}

func randomModule(r *rand.Rand) (name string, strength float64) {
	names := []string{"shift-temp", "shift-hum", "shift-set", "drop", "drop-b", "twice", "delay", "alternate", "freeze"}
	name = names[r.IntN(len(names))]
	strength = float64(1 + r.IntN(2))
	if name == "delay" {
		strength = 0.3 + float64(r.IntN(25))/10
	}
	return name, strength
}

func randomRate(r *rand.Rand) string { return []string{"300ms", "700ms", "1500ms", "3s"}[r.IntN(4)] }

func key(l Line) string { return fmt.Sprintf("%d|%s|%s", l.DueUS, l.Topic, *l.Payload) }

// rowKey is added to key where messages of different readings must not be mixed up:
// a changed value can equal the recorded value of another reading.
func rowKey(l Line) string { return "|" + rowText(l) }

// compare runs a case with and without its commands and returns what is wrong in
// the log of the run with commands.
func compare(t testing.TB, c randomCase, until float64) (findings []string, full, without *recorder) {
	d1 := *c.d
	without = replay(t, &d1, c.rs, until)
	defer func() {
		if e := recover(); e != nil {
			findings = append(findings, fmt.Sprintf("panic: %v", e))
		}
	}()
	d2 := *c.d
	full = replay(t, &d2, c.rs, until, c.actions...)
	expected, exact := map[string]int{}, map[string]int{}
	for _, l := range without.sent() {
		expected[key(l)]++
		exact[key(l)+rowKey(l)]++
	}
	left := map[string]int{}
	for k, n := range expected {
		left[k] = n
	}
	for _, l := range full.sent() {
		k := key(l)
		if left[k] > 0 && (l.Effect == "" || l.Effect == "delayed") {
			left[k]--
		}
		if expected[k] == 0 && l.Event == 0 {
			findings = append(findings, "message without an event that is not a normal message")
		}
		if exact[k+rowKey(l)] > 0 && l.Event != 0 && l.Effect == "changed" {
			findings = append(findings, "normal message with the effect changed")
		}
	}
	for _, want := range without.sent() {
		if left[key(want)] == 0 {
			continue
		}
		explained := false
		for _, l := range full.lines {
			if l.DueUS != want.DueUS || l.Group != want.Group {
				continue
			}
			if l.Type == "withheld" || l.Type == "message" && l.Event != 0 {
				explained = true
			}
		}
		if !explained {
			findings = append(findings, "normal message neither sent nor explained")
			break
		}
	}
	return findings, full, without
}

// search calls one for many seeds and reports each kind of finding once, with its
// smallest example. MQTTWEAVER_SEARCH sets the number of seeds. MQTTWEAVER_SHOW
// prints the examples of the findings whose name contains that text.
func search(t *testing.T, seeds int, one func(t testing.TB, seed int, report func(finding string, size int, example string))) {
	if os.Getenv("MQTTWEAVER_SEARCH") != "" {
		fmt.Sscan(os.Getenv("MQTTWEAVER_SEARCH"), &seeds)
	}
	type result struct {
		n, size int
		example string
	}
	const parts = 4
	var mu sync.Mutex
	all := map[string]*result{}
	t.Run("seeds", func(t *testing.T) {
		for part := range parts {
			t.Run(fmt.Sprint(part), func(t *testing.T) {
				t.Parallel()
				for seed := part; seed < seeds; seed += parts {
					one(t, seed, func(finding string, size int, example string) {
						mu.Lock()
						defer mu.Unlock()
						f := all[finding]
						if f == nil {
							f = &result{size: 1 << 30}
							all[finding] = f
						}
						if f.n++; size < f.size {
							f.size, f.example = size, example
						}
					})
				}
			})
		}
	})
	var findings []string
	for s := range all {
		findings = append(findings, s)
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := all[findings[i]], all[findings[j]]
		return a.size < b.size || a.size == b.size && findings[i] < findings[j]
	})
	show := os.Getenv("MQTTWEAVER_SHOW")
	for _, s := range findings {
		t.Errorf("%6d× %s", all[s].n, s)
		if show != "" && strings.Contains(s, show) {
			t.Logf("=== %s\n%s", s, all[s].example)
		}
	}
}

func TestLabelSearch(t *testing.T) {
	search(t, 6000, func(t testing.TB, seed int, report func(string, int, string)) {
		commands := 1 + seed%2
		r := rand.New(rand.NewPCG(uint64(commands), uint64(seed/2)))
		c := newRandomCase(r, commands, nil)
		findings, full, without := compare(t, c, 14)
		for _, f := range findings {
			kinds := append([]string(nil), c.kinds...)
			sort.Strings(kinds)
			report(fmt.Sprintf("%-60s | %-20s | %s", f, c.mode, strings.Join(kinds, " + ")), len(c.rs)+100*len(c.actions),
				strings.Join(c.text, "\n")+"\n--- without commands\n"+without.String()+"\n--- with commands\n"+fmt.Sprint(full))
		}
	})
}
