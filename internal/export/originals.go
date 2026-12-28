// SPDX-License-Identifier: AGPL-3.0-or-later

package export

import (
	"hash/maphash"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
)

const (
	copyUS   = 5_000_000  // the broker forwards a message within this time
	recentUS = 2 * copyUS // a message is kept for this long
)

// published is a message seen on its way to the broker. line is nil if the log of
// a device does not have it.
type published struct {
	line *agent.Line
	mark label
	at   int64
}

// content is what a message and its copies have in common.
type content struct{ topic, payload string }

// originals finds the message that was copied to a receiver.
//
// Nearly all copies follow at once, so only recent messages are in memory. A few copies
// have an older original, for example a retained message. The first pass over the
// capture finds these copies, and the second one keeps their originals.
type originals struct {
	sent   map[content]*series
	recent []sending      // oldest first
	copies int            // seen in this pass
	old    map[uint64]int // hash of the content -> its last copy that had no recent original
	seed   maphash.Seed
}

type sending struct {
	content
	at int64
}

// series holds the messages with the same content.
type series struct {
	messages []*published // oldest first
	removed  int          // number of messages before these
	old      bool         // the only message is not recent
	taken    []taken
}

// taken is the number of messages up to the last one whose copy a receiver has got.
type taken struct {
	receiver string
	n        int
}

// start begins a pass over the capture.
func (o *originals) start() {
	if o.old == nil {
		o.old, o.seed = map[uint64]int{}, maphash.MakeSeed()
	}
	o.sent, o.recent, o.copies = map[content]*series{}, nil, 0
}

func (o *originals) hash(id content) uint64 { return maphash.Comparable(o.seed, id) }

func (o *originals) add(id content, m *published) {
	o.expire(m.at)
	s := o.sent[id]
	if s == nil {
		s = &series{}
		o.sent[id] = s
	}
	if s.old {
		s.removeFirst()
		s.old = false
	}
	s.messages = append(s.messages, m)
	o.recent = append(o.recent, sending{id, m.at})
}

// expire removes the messages that are not recent at the given time.
func (o *originals) expire(now int64) {
	for len(o.recent) > 0 && now-o.recent[0].at > recentUS {
		id := o.recent[0].content
		o.recent = o.recent[1:]
		if s := o.sent[id]; len(s.messages) > 1 {
			s.removeFirst()
		} else if s.old = o.old[o.hash(id)] > o.copies; !s.old {
			delete(o.sent, id)
		}
	}
}

func (s *series) removeFirst() { s.messages, s.removed = s.messages[1:], s.removed+1 }

// note registers a copy in the first pass.
func (o *originals) note(id content, at int64) {
	o.expire(at)
	o.copies++
	if o.sent[id] == nil {
		o.old[o.hash(id)] = o.copies
	}
}

// find returns the message that was copied to a receiver, or nil. Copies come in the
// order of the originals, but some may be missing: an original older than copyUS
// is skipped if there is a newer one.
func (o *originals) find(receiver string, id content, at int64) *published {
	o.expire(at)
	o.copies++
	s := o.sent[id]
	if s == nil {
		return nil
	}
	if s.old && o.old[o.hash(id)] <= o.copies {
		delete(o.sent, id)
	}
	t := s.takenBy(receiver)
	n, last := max(0, t.n-s.removed), len(s.messages)-1
	if n > last {
		if at-s.messages[last].at < copyUS {
			return s.messages[last] // a second copy: two filters of the receiver match the topic
		}
		return nil
	}
	for n < last && at-s.messages[n].at > copyUS {
		n++
	}
	t.n = s.removed + n + 1
	return s.messages[n]
}

func (s *series) takenBy(receiver string) *taken {
	for i := range s.taken {
		if s.taken[i].receiver == receiver {
			return &s.taken[i]
		}
	}
	s.taken = append(s.taken, taken{receiver: receiver})
	return &s.taken[len(s.taken)-1]
}
