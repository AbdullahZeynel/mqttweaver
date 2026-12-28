// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bytes"
	"fmt"
	mrand "math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
)

type testSegment struct {
	up   bool
	off  int
	data []byte
}

// shuffle splits both directions into segments, swaps neighbours and adds
// retransmissions, some with different boundaries. Segments are reordered only
// within one write, so a reply never precedes its request.
func shuffle(r *mrand.Rand, chunks []chunk) (out []testSegment) {
	off := map[bool]int{}
	for _, c := range chunks {
		var part []testSegment
		for d := c.data; len(d) > 0; {
			n := min(len(d), 1+r.IntN(1448))
			if r.IntN(4) == 0 {
				n = min(len(d), 1+r.IntN(8))
			}
			part = append(part, testSegment{c.up, off[c.up], d[:n]})
			off[c.up] += n
			d = d[n:]
		}
		for i := 0; i+1 < len(part); i++ {
			if r.IntN(4) == 0 {
				part[i], part[i+1] = part[i+1], part[i]
			}
		}
		var again []testSegment
		for _, s := range part {
			again = append(again, s)
			if r.IntN(6) == 0 {
				again = append(again, s)
			}
			if r.IntN(8) == 0 && len(s.data) > 2 { // partial retransmission
				x := r.IntN(len(s.data) - 1)
				again = append(again, testSegment{s.up, s.off + x, s.data[x:]})
			}
		}
		out = append(out, again...)
	}
	return out
}

func randomExchange(r *mrand.Rand) []chunk {
	out := []chunk{{true, connect("d1")}, {false, []byte{0x20, 2, 0, 0}}}
	for i := range 1 + r.IntN(8) {
		size := r.IntN(40)
		if r.IntN(3) == 0 {
			size = r.IntN(5000)
		}
		p := publish("a/b", strings.Repeat(string(rune('a'+i)), size)+fmt.Sprint(i), byte(i+1))
		if r.IntN(3) == 0 { // two packets in one write
			p = append(p, publish("a/c", "z", 0)...)
		}
		out = append(out, chunk{true, p}, chunk{false, []byte{0x40, 2, 0, byte(i + 1)}})
	}
	return out
}

func TestRandomSegments(t *testing.T) {
	for seed := range 120 {
		r := mrand.New(mrand.NewPCG(7, uint64(seed)))
		lines := randomExchange(r)
		// expected packets, from an undisturbed capture
		c := newCapture()
		k := c.open(4000, 1883, 1, 1)
		for _, l := range lines {
			c.send(k, l.up, l.data)
		}
		want, err := packets(c.save(t), Ports{MQTT: 1883}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// disturbed capture with sequence numbers that wrap around
		build := func(chunks []chunk, port int) string {
			c := newCapture()
			isnUp, isnDown := uint32(0)-uint32(r.IntN(3000)), uint32(0)-uint32(r.IntN(300))
			c.open(4000, port, isnUp, isnDown)
			seen := map[bool]int{}
			k := &testConn{port: 4000, server: port}
			for _, s := range shuffle(r, chunks) {
				base, other := isnUp+1, isnDown+1
				if !s.up {
					base, other = other, base
				}
				c.add(k.frame(s.up, base+uint32(s.off), other+uint32(seen[!s.up]), 24, nil, s.data))
				seen[s.up] = max(seen[s.up], s.off+len(s.data))
			}
			k.up, k.down = isnUp+1+uint32(seen[true]), isnDown+1+uint32(seen[false])
			c.close(k)
			return c.save(t)
		}
		got, err := packets(build(lines, 1883), Ports{MQTT: 1883}, nil)
		if err != nil || !samePerDirection(got, want) {
			t.Fatalf("seed %d, unencrypted: %v\n%.600s\nwant\n%.600s", seed, err, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		var secrets bytes.Buffer
		path := build(tlsExchange(t, lines, &secrets), 8883)
		keys := loadKeys(t, &secrets)
		got, err = packets(path, Ports{MQTT: 8883}, keys)
		if err != nil || !samePerDirection(got, want) {
			t.Fatalf("seed %d, TLS: %v\n%.600s\nwant\n%.600s", seed, err, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		plain := filepath.Join(t.TempDir(), "p.pcap")
		if _, err := Plain(path, plain, Ports{MQTT: 8883}, Ports{MQTT: 1883}, keys); err != nil {
			t.Fatal(err)
		}
		got, err = packets(plain, Ports{MQTT: 1883}, nil)
		if err != nil || !samePerDirection(got, want) {
			t.Fatalf("seed %d, plain copy: %v\n%.600s\nwant\n%.600s", seed, err, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// samePerDirection compares each direction separately: reordering may change how the two
// directions interleave.
func samePerDirection(a, b []string) bool {
	pick := func(x []string, dir string) string {
		var out []string
		for _, s := range x {
			if strings.HasPrefix(s, dir) {
				out = append(out, s)
			}
		}
		return strings.Join(out, "\n")
	}
	return pick(a, "1>") == pick(b, "1>") && pick(a, "1<") == pick(b, "1<")
}
