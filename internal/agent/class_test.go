// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

// Random search with one attack and one normal command. The reference is the same
// run without the attack: a message that is missing there exists because of the
// attack and has to name it; any other message must not.

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestClassSearch(t *testing.T) {
	search(t, 4000, func(t testing.TB, seed int, report func(string, int, string)) {
		r := rand.New(rand.NewPCG(99, uint64(seed)))
		classes := map[int]string{}
		for e := 1; e <= 2; e++ {
			classes[e] = []string{"attack", "normal"}[r.IntN(2)]
		}
		c := newRandomCase(r, 2, classes)
		if len(c.kinds) < 2 || c.kinds[0] == "set" && c.kinds[1] == "set" {
			// When the faster set sends a normal message, it is not known yet whether
			// the slower one would have sent it, so the later command is named.
			return
		}
		if c.kinds[0] == "pause" || c.kinds[1] == "pause" {
			return
		}
		var normal []action
		for i := range c.actions {
			if classes[i+1] != "attack" {
				normal = append(normal, c.actions[i])
			}
		}
		if len(normal) != 1 {
			return
		}
		d1, d2 := *c.d, *c.d
		without := replay(t, &d1, c.rs, 14, normal...)
		full := replay(t, &d2, c.rs, 14, c.actions...)
		expected, exact := map[string]int{}, map[string]int{}
		for _, l := range without.sent() {
			expected[key(l)]++
			exact[key(l)+rowKey(l)]++
		}
		attacks, sent := map[string]int{}, map[string]int{}
		withRow := map[string]string{} // key -> key with row
		effect := map[string]string{}
		for _, l := range full.sent() {
			k := key(l)
			sent[k]++
			withRow[k] = k + rowKey(l)
			if classes[l.Event] == "attack" {
				attacks[k]++
				effect[k] = l.Effect
			}
		}
		found := func(finding string) {
			kinds := []string{c.kinds[0] + "(" + classes[1] + ")", c.kinds[1] + "(" + classes[2] + ")"}
			report(fmt.Sprintf("%-34s | %-20s | %s", finding, c.mode, strings.Join(kinds, " then ")), len(c.rs),
				strings.Join(c.text, "\n")+fmt.Sprintf("\nclasses %v", classes)+
					"\n--- without the attack\n"+without.String()+"\n--- with both commands\n"+full.String())
		}
		for k, n := range sent {
			extra := max(0, n-expected[k])
			if attacks[k] < extra {
				found("attack not labelled")
				break
			}
			if attacks[k] > extra && effect[k] != "after" && effect[k] != "delayed" && exact[withRow[k]] > 0 {
				found("normal message labelled as attack")
				break
			}
		}
	})
}
