// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import "testing"

// Mosquitto 2.1.2 delivers a message once per matching filter, so overlapping
// filters of one listener would create duplicates.
func TestOverlappingFilters(t *testing.T) {
	_, err := resolve(t, data+`devices:
  - { name: d1, kind: store, topic: store/1, from: { temp: t1 } }
listeners: [ { name: panel, topics: ["store/#", "store/1"] } ]
`, map[string]string{"devices/store": sensor}, columns{"t1": nil})
	if err == nil {
		t.Error(`topics: ["store/#", "store/1"] is accepted`)
	}
}

func TestOverlap(t *testing.T) {
	for _, x := range []struct {
		a, b string
		want bool
	}{
		{"store/#", "store/1", true}, {"store/#", "store", true}, {"#", "a/b", true}, {"store/+", "store/1", true}, {"+/1", "store/+", true},
		{"store/+/x", "store/1/#", true}, {"store/+", "store/1/2", false}, {"store/1", "store/2", false}, {"a/#", "b/#", false}, {"a/b", "a", false},
	} {
		if overlap(x.a, x.b) != x.want || overlap(x.b, x.a) != x.want {
			t.Errorf("%s and %s: want %v", x.a, x.b, x.want)
		}
	}
}

func TestDuplicateKeyInMessage(t *testing.T) {
	_, err := resolve(t, data+`devices:
  - { name: d1, kind: store, topic: store/1, from: { temp: t1, hum: h1 }, names: { temp: v, hum: v } }
`, map[string]string{"devices/store": sensor}, columns{"t1": nil, "h1": nil})
	if err == nil {
		t.Error("two fields with the same key are accepted")
	}
}
