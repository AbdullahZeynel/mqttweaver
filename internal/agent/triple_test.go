// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Random search with up to three commands of any class, cuts, buffers and readings
// at the same moment. The reference is the same run without its attacks.

import (
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strings"
	"testing"
)

type classedAction struct {
	action
	class string
	kind  string  // module, set, pause or cut; empty for a change of the connection
	dur   float64 // 0: no end
	text  string
}

type tripleCase struct {
	randomCase
	actions []classedAction
}

// newTripleCase draws a case. It returns false for commands that would be refused.
func newTripleCase(r *rand.Rand) (c tripleCase, ok bool) {
	c.randomCase = newRandomCase(r, 0, nil)
	if r.IntN(5) == 0 && len(c.rs) > 2 { // two readings at the same moment
		i := 1 + r.IntN(len(c.rs)-1)
		if c.rs[i].Group == c.rs[i-1].Group {
			c.rs[i].T = c.rs[i-1].T
		}
	}
	if os.Getenv("MQTTWEAVER_DEADBAND") != "" && c.d.Send.When == "on-change" {
		c.d.Send.MinChange = 2
	}
	if r.IntN(4) == 0 {
		c.d.MQTT.BufferUS = 1 << 60
	}
	sec := 0.0
	paused, cutEnd := false, 0.0
	for e := 1; e <= 1+r.IntN(3); e++ {
		sec += 0.1 + float64(r.IntN(25))/10
		dur := randomDuration(r)
		class := []string{"attack", "fault", "normal"}[r.IntN(3)]
		var a classedAction
		switch k := r.IntN(12); {
		case k < 7:
			name, s := randomModule(r)
			a = classedAction{run(e, sec, name, class, s, dur), class, name, dur,
				fmt.Sprintf("run %s strength=%g for=%.1f as=%s", name, s, dur, class)}
		case k < 9:
			every := randomRate(r)
			a = classedAction{set(e, sec, every, class, dur), class, "set", dur,
				fmt.Sprintf("set every=%s for=%.1f as=%s", every, dur, class)}
		case k < 10:
			if paused {
				return c, false
			}
			paused = true
			dur += 0.5
			a = classedAction{command(sec, Command{Event: e, Do: "pause", As: class, ForUS: int64(dur * 1e6)}), class, "pause", dur,
				fmt.Sprintf("pause for=%.1f as=%s", dur, class)}
		default:
			if sec < cutEnd {
				return c, false
			}
			dur += 0.7
			lost := action{sec + 0.33, func(p *Player, _ int64) { p.SetOnline(false) }}
			restored := action{sec + dur + 0.21, func(p *Player, _ int64) { p.SetOnline(true) }}
			c.actions = append(c.actions,
				classedAction{command(sec, Command{Event: e, Do: "cut", As: class, ForUS: int64(dur * 1e6)}), class, "cut", dur,
					fmt.Sprintf("cut for=%.1f as=%s", dur, class)},
				classedAction{lost, class, "", 0, "(connection lost)"},
				classedAction{restored, class, "", 0, "(connection restored)"})
			cutEnd = sec + dur + 0.3
			continue
		}
		c.actions = append(c.actions, a)
	}
	sort.SliceStable(c.actions, func(i, j int) bool { return c.actions[i].sec < c.actions[j].sec })
	return c, true
}

func TestTripleSearch(t *testing.T) {
	search(t, 8000, func(t testing.TB, seed int, report func(string, int, string)) {
		if c, ok := newTripleCase(rand.New(rand.NewPCG(4711, uint64(seed)))); ok {
			compareLabels(t, c, 14, report)
		}
	})
}

// Here the groups have a new reading only now and then, so messages can hold an old
// one long after the attack: merged ones, and those of a "set every=".
func TestOldReadingSearch(t *testing.T) {
	search(t, 6000, func(t testing.TB, seed int, report func(string, int, string)) {
		r := rand.New(rand.NewPCG(2026, uint64(seed)))
		c, ok := newTripleCase(r)
		if !ok {
			return
		}
		for _, x := range c.actions {
			if x.class != "attack" && (x.kind == "alternate" || x.kind == "freeze") {
				return // an attack can change the state of these modules for good
			}
		}
		row := len(c.rs)
		add := func(gap int, group string, values func() []string) {
			for s := 10 + r.IntN(gap); s < 200; s += 1 + r.IntN(gap) {
				c.rs = append(c.rs, reading(row, float64(s), group, values()...))
				row++
			}
		}
		add(80, "a", func() []string {
			return []string{"temp", fmt.Sprint(20 + r.IntN(3)), "hum", fmt.Sprint(50 + r.IntN(2))}
		})
		add(150, "b", func() []string { return []string{"set", fmt.Sprint(4 + r.IntN(2))} })
		sort.SliceStable(c.rs, func(i, j int) bool { return c.rs[i].T < c.rs[j].T })

		start := float64(r.IntN(150))
		if c.d.Send.When == "on-change" {
			start = 0.05 // suspends the rule, whose memory of the attack would make the runs differ
		}
		c.actions = append(c.actions, classedAction{set(9, start, "7s", "normal", 0), "normal", "set", 0, "set every=7s as=normal"})
		sort.SliceStable(c.actions, func(i, j int) bool { return c.actions[i].sec < c.actions[j].sec })
		compareLabels(t, c, 200, report)
	})
}

// compareLabels runs a case with and without its attacks. It reports messages that
// name an attack wrongly, or do not name one although they should.
func compareLabels(t testing.TB, c tripleCase, until float64, report func(string, int, string)) {
	var others, all []action
	var kinds, text []string
	attack, setClasses := false, map[string]bool{}
	for _, x := range c.actions {
		all = append(all, x.action)
		if x.class == "attack" {
			attack = true
		} else {
			others = append(others, x.action)
		}
		if x.kind != "" {
			kinds = append(kinds, x.kind+"("+x.class+")")
		}
		if x.kind == "set" {
			setClasses[x.class] = true
		}
		text = append(text, fmt.Sprintf("at %.2f: %s", x.sec, x.text))
	}
	if !attack || setClasses["attack"] && len(setClasses) > 1 { // sets of different classes: see TestClassSearch
		return
	}
	d1, d2, d3 := *c.d, *c.d, *c.d
	var without, full *recorder
	func() {
		defer func() {
			if e := recover(); e != nil {
				full = nil
				report(fmt.Sprintf("panic: %v", e), len(c.rs), strings.Join(text, "\n"))
			}
		}()
		without = replay(t, &d1, c.rs, until, others...)
		full = replay(t, &d2, c.rs, until, all...)
	}()
	if full == nil {
		return
	}
	found := func(finding string) {
		report(fmt.Sprintf("%-46s | %-20s | %s", finding, c.mode, strings.Join(kinds, " then ")), len(c.rs)+10*len(c.actions),
			strings.Join(text, "\n")+fmt.Sprintf("\nbuffer %v", d2.MQTT.BufferUS > 0)+
				"\n--- without the attack\n"+without.String()+"\n--- with all commands\n"+full.String())
	}
	expected, exact := map[string]int{}, map[string]int{}
	for _, l := range without.sent() {
		expected[key(l)]++
		exact[key(l)+rowKey(l)]++
	}
	sent, attacks, tolerated, isNormal := map[string]int{}, map[string]int{}, map[string]int{}, map[string]bool{}
	for _, l := range full.sent() {
		k := key(l)
		sent[k]++
		if full.p.commands[l.Event].As == "attack" {
			attacks[k]++
			if l.Effect == "after" || l.Effect == "delayed" {
				tolerated[k]++
			}
			isNormal[k] = isNormal[k] || exact[k+rowKey(l)] > 0
		}
	}
	for k, n := range sent {
		extra := max(0, n-expected[k])
		if attacks[k] < extra {
			found("attack not labelled")
			break
		}
		if attacks[k]-tolerated[k] > extra && isNormal[k] {
			found("normal message labelled as attack")
			break
		}
	}
	// Every normal message must be in the log, sent or withheld.
	normal := replay(t, &d3, c.rs, until)
	logged := map[string]bool{}
	for _, l := range full.lines {
		if l.Type == "message" || l.Type == "withheld" {
			logged[fmt.Sprint(l.DueUS, l.Group)] = true
		}
	}
	for _, l := range normal.sent() {
		if !logged[fmt.Sprint(l.DueUS, l.Group)] {
			found("normal message missing in the log")
			break
		}
	}
}
