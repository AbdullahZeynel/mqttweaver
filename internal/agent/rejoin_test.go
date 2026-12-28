// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Tests of the after-effects of a command: how long they last, and what the log
// says when they are over (docs/formats.md §4).

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// After the rejoin line, the messages must follow from the recording and the value
// that was sent last according to the log.
func TestRejoin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	var rs []source.Reading
	v := 200
	for i := range 400 {
		v += rnd.IntN(3) - 1
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprintf("%.1f", float64(v)/10)))
	}
	r := replay(t, testDevice(config.SendSpec{When: "on-change", MinChange: 0.4}), rs, 400,
		run(1, 50.5, "shift-temp", "attack", 0.2, 10))
	if n := r.count(func(l Line) bool { return l.Type == "rejoin" }); n != 1 {
		t.Fatalf("%d rejoin lines", n)
	}
	last, rejoined := "", false
	want := map[int64]string{}
	for _, l := range r.lines {
		switch {
		case l.Type == "rejoin":
			rejoined = true
			if l.DueUS < 120.5e6 {
				t.Errorf("rejoin at %.1f s, less than a minute after the attack ended at 60.5 s", float64(l.DueUS)/1e6)
			}
			var old float64
			fmt.Sscanf(last, `{"temp":%g}`, &old)
			for _, x := range rs {
				var now float64
				fmt.Sscan(x.V[0].Text, &now)
				if x.T > l.DueUS && max(now-old, old-now) >= 0.4-1e-9 {
					want[x.T], old = fmt.Sprintf(`{"temp":%s}`, x.V[0].Text), now
				}
			}
		case l.Type == "message":
			last = *l.Payload
			if rejoined && (l.Event != 0 || want[l.DueUS] != last) {
				t.Errorf("%.0f s: got %s with event %d, want %q", float64(l.DueUS)/1e6, last, l.Event, want[l.DueUS])
			}
			delete(want, l.DueUS)
		}
	}
	if len(want) > 0 {
		t.Errorf("%d expected messages are missing", len(want))
	}
}

// With min_change, the real gateway and a twin can send at different moments for a
// long time after a short attack.
func TestAfterEffectWithMinChange(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	var rs []source.Reading
	v := 200
	for i := range 7200 {
		v += rnd.IntN(3) - 1
		rs = append(rs, reading(i, float64(i), "a", "temp", fmt.Sprintf("%.1f", float64(v)/10)))
	}
	r := replay(t, testDevice(config.SendSpec{When: "on-change", MinChange: 0.5}), rs, 7200,
		run(1, 60.5, "shift-temp", "attack", 0.3, 10))
	n, all, last := 0, 0, 0.0
	for _, l := range r.sent() {
		if l.DueUS > 100e6 {
			all++
			if l.Event == 1 {
				n, last = n+1, float64(l.DueUS)/1e6
			}
		}
	}
	if n > 5 {
		t.Errorf("%d of %d messages in the two hours after a 10 s attack name it, the last at %.0f s", n, all, last)
	}
}

// A device can send a reading for hours. If an attack changed it, or if it is an
// old one because the attack dropped the newest, every message with it names the
// attack, until the group has a new reading.
func TestOldReadingLongAfterAttack(t *testing.T) {
	merged := config.SendSpec{EveryUS: 5e6, Merge: true}
	for _, c := range []struct {
		name string
		send config.SendSpec
		set  float64 // when a normal "set every=" starts; 0: never
	}{
		{"merged", merged, 0},
		{"merged with set", merged, 0.5},
		{"timer with set", config.SendSpec{EveryUS: 5e6}, 0.5},
		{"every-reading with set", everyReading, 0.5},
		{"on-change with set", onChange, 0.5},
		{"set after the rejoin", onChange, 100},
	} {
		for _, module := range []string{"shift-set", "drop-b"} {
			// The attack from 6 to 9 s hits the second reading of b.
			rs := []source.Reading{
				reading(0, 0, "a", "temp", "20"),
				reading(0, 1, "b", "set", "4"),
				reading(1, 8, "b", "set", "6"),
				reading(2, 201, "b", "set", "7"),
			}
			if c.send.Merge { // a merged message needs a new reading in another group
				for i := range 60 {
					rs = append(rs, reading(i+1, float64(i)*5+3, "a", "temp", "20"))
				}
				sort.SliceStable(rs, func(i, j int) bool { return rs[i].T < rs[j].T })
			}
			actions := []action{run(2, 6, module, "attack", 1, 3)}
			if c.set > 0 {
				actions = append(actions, set(1, c.set, "7s", "normal", 0))
				sort.SliceStable(actions, func(i, j int) bool { return actions[i].sec < actions[j].sec })
			}
			r := replay(t, testDevice(c.send), rs, 250, actions...)
			wrong := 0
			for _, l := range r.sent() {
				// The attack turns 6 into 5, or leaves 4 as the newest value.
				old := l.DueUS > 9e6 && l.DueUS < 201e6 && (strings.Contains(*l.Payload, `"set":5`) || strings.Contains(*l.Payload, `"set":4`))
				if old {
					wrong++
				}
				if got := classOf(l, r.p) == "attack"; got != old && l.DueUS > 9e6 {
					t.Errorf("%s, %s: %.0f s: %s has event %d", c.name, module, float64(l.DueUS)/1e6, *l.Payload, l.Event)
				}
			}
			if wrong < 14 {
				t.Errorf("%s, %s: only %d messages with the old reading\n%s", c.name, module, wrong, r)
			}
		}
	}
}

// Random search for messages that name an attack too long after all attacks are
// over: with another effect than "after", or at all.
func TestAfterEffectSearch(t *testing.T) {
	search(t, 3000, func(t testing.TB, seed int, report func(string, int, string)) {
		r := rand.New(rand.NewPCG(815, uint64(seed)))
		c, ok := newTripleCase(r)
		if !ok || len(c.rs) == 0 {
			return
		}
		row := len(c.rs)
		for s := int(c.rs[row-1].T/1e6) + 1; s < 90; s++ { // extend the recording
			c.rs = append(c.rs, reading(row, float64(s), "a", "temp", fmt.Sprint(20+r.IntN(3)), "hum", fmt.Sprint(50+r.IntN(2))))
			row++
			if s%4 == 0 {
				c.rs = append(c.rs, reading(row, float64(s)+0.5, "b", "set", fmt.Sprint(4+r.IntN(2))))
				row++
			}
		}
		var actions []action
		var kinds, text []string
		attacks, skip := 0, false
		for _, x := range c.actions {
			actions = append(actions, x.action)
			if x.kind != "" {
				kinds = append(kinds, x.kind+"("+x.class+")")
				if x.class == "attack" {
					attacks++
					skip = skip || x.dur == 0 // it is never over
				} else if x.kind == "drop" || x.kind == "drop-b" {
					skip = skip || x.dur == 0 // without new readings, old ones may name the attack to the end
				}
			}
			text = append(text, fmt.Sprintf("at %.2f: %s", x.sec, x.text))
		}
		if attacks == 0 || skip {
			return
		}
		d := *c.d
		full := replay(t, &d, c.rs, 90, actions...)
		end := int64(0)
		for id, x := range full.p.commands {
			if x.As == "attack" {
				end = max(end, full.p.endedAt[id].UnixMicro())
			}
		}
		sort.Strings(kinds)
		for _, l := range full.sent() {
			if full.p.commands[l.Event].As != "attack" {
				continue
			}
			finding := ""
			// Eight seconds: a module can hold a message for three, and the next
			// reading of group b, which a merged message waits for, can be five away.
			if l.DueUS > end+8e6 && l.Effect != "after" {
				finding = "effect " + l.Effect
			}
			if l.DueUS > end+maxAfterEffect+5e6 {
				finding = "no end"
			}
			if finding != "" {
				report(fmt.Sprintf("%-20s | %-20s | %s", finding, c.mode, strings.Join(kinds, " + ")), len(c.actions),
					strings.Join(text, "\n")+"\n"+full.String())
				return
			}
		}
	})
}
