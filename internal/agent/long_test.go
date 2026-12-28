// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Runs of several hours. Neither the memory of a player nor its time per step may grow
// with the length of the run or with the number of past commands.
//
//	MQTTWEAVER_SCALE=12h go test ./internal/agent -run TestLongRun -v

import (
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/source"
)

// counter is a Sink that only counts.
type counter struct{ sent, other int }

func (c *counter) Send(Outgoing) { c.sent++ }
func (c *counter) Log(Line)      { c.other++ }

// entries is the number of messages and reasons that the player keeps for the comparison
// with its twins.
func (p *Player) entries() int {
	n := len(p.pending) + len(p.heldPending) + len(p.matched) + len(p.reasons)
	for _, g := range p.gateways {
		n += len(g.unmatched) + len(g.held)
	}
	return n
}

// longSchedule returns 22 commands: one after the other, of one to six minutes, and two
// of one hour or, in a shorter run, of a tenth of it.
func longSchedule(length float64) (actions []action) {
	r := rand.New(rand.NewPCG(12, 12))
	const n = 22
	for e := 1; e <= n; e++ {
		sec := length * (float64(e) - 0.8) / (n + 5)
		dur := min(60+float64(r.IntN(300)), length/(n+5)-1)
		if e > n/2 {
			sec += 2.5 * length / (n + 5)
		}
		if e == n/2 || e == n {
			dur = min(3600, length/10)
		}
		sec += float64(r.IntN(1000)) / 1000
		switch e % 7 {
		case 1:
			actions = append(actions, run(e, sec, "shift-temp", "attack", 0.7, dur))
		case 2:
			actions = append(actions, set(e, sec, "7s", "normal", dur))
		case 3:
			actions = append(actions, command(sec, Command{Event: e, Do: "pause", ForUS: int64(dur * 1e6)}))
		case 4:
			actions = append(actions, run(e, sec, "delay", "attack", 2.5, dur))
		case 5:
			actions = append(actions, set(e, sec, "200ms", "attack", dur))
		case 6:
			actions = append(actions,
				command(sec, Command{Event: e, Do: "cut", ForUS: int64(dur * 1e6)}),
				action{sec + min(20, dur/2), func(p *Player, _ int64) { p.SetOnline(false) }},
				action{sec + dur + 3, func(p *Player, _ int64) { p.SetOnline(true) }})
		case 0:
			actions = append(actions, run(e, sec, "drop-b", "attack", 1, dur))
		}
	}
	return actions
}

func heap() int {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

func TestLongRun(t *testing.T) {
	length, err := time.ParseDuration(os.Getenv("MQTTWEAVER_SCALE"))
	if err != nil {
		length = 2 * time.Hour
	}
	for _, c := range []struct {
		name string
		send config.SendSpec
	}{
		{"every-reading", everyReading},
		{"on-change with min_change", config.SendSpec{When: "on-change", MinChange: 0.3}},
		{"every 30s", config.SendSpec{EveryUS: 30e6}},
		{"every 30s, merged", config.SendSpec{EveryUS: 30e6, Merge: true}},
	} {
		before := heap()
		r, i := rand.New(rand.NewPCG(3, 5)), 0
		temp, other := 200, 40
		read := func() (*source.Reading, error) { // one reading a second in each group
			row := i / 2
			i++
			if i%2 == 1 {
				temp += r.IntN(3) - 1
				x := reading(row, float64(row)+0.1, "a", "temp", fmt.Sprintf("%.1f", float64(temp)/10), "hum", fmt.Sprint(temp/7))
				return &x, nil
			}
			other += r.IntN(3) - 1
			x := reading(row, float64(row)+0.4, "b", "set", fmt.Sprint(other/4))
			return &x, nil
		}
		sink := &counter{}
		p, err := NewPlayer(testDevice(c.send), 1, 0, read, sink)
		if err != nil {
			t.Fatal(err)
		}
		clock := int64(0)
		p.now = func() time.Time { return time.UnixMicro(clock) }
		p.SetOnline(true)
		actions, end := longSchedule(length.Seconds()), length.Microseconds()
		var perStep [2]float64 // in the first and in the last tenth of the run, µs
		start, steps, most := time.Now(), 0, 0
		for tenth := int64(0); p.Next() < end; {
			if len(actions) > 0 && int64(actions[0].sec*1e6) <= p.Next() {
				clock = int64(actions[0].sec * 1e6)
				actions[0].do(p, clock)
				actions = actions[1:]
				continue
			}
			clock = p.Next()
			if err := p.Step(); err != nil {
				t.Fatal(err)
			}
			steps, most = steps+1, max(most, p.entries())
			if clock > (tenth+1)*end/10 {
				if tenth == 0 || tenth == 8 {
					perStep[tenth/8] = float64(time.Since(start).Microseconds()) / float64(steps)
				}
				tenth, start, steps = tenth+1, time.Now(), 0
			}
		}
		kept := heap() - before
		t.Logf("%-26s %6d messages, %5d other lines; %.1f µs per step at the start, %.1f at the end; at most %d entries; %d KB in memory",
			c.name, sink.sent, sink.other, perStep[0], perStep[1], most, kept/1024)
		if most > 1000 || kept > 1<<20 {
			t.Errorf("%s: %d entries, %d bytes in memory", c.name, most, kept)
		}
		runtime.KeepAlive(p)
	}
}

// A reading that waits for a beat of "set every=" is not attributed to the command if
// it is sent with its own planned time, no matter how long the command lasts.
func TestLongSlowSet(t *testing.T) {
	var rs []source.Reading
	for i := range 7200 {
		rs = append(rs, reading(i, float64(i)+0.1, "a", "temp", fmt.Sprint(20+i%7)), reading(i, float64(i)+0.4, "b", "set", fmt.Sprint(4+i%5)))
	}
	r := replay(t, testDevice(everyReading), rs, 7200, set(1, 600.2, "5s", "attack", 0))
	for _, l := range r.sent() {
		if l.Cause == "tick" && l.Event != 0 {
			t.Errorf("%.1f s: row %d of group %s names event %d, effect %s", float64(l.DueUS)/1e6, *l.Row, l.Group, l.Event, l.Effect)
		}
	}
}
