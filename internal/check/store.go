// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"encoding/binary"
	"hash/maphash"
	"iter"
	"math/bits"
	"strings"
)

// A run of twelve hours has more than ten million packets, so what is kept for
// each of them is stored without gaps, and equal texts are stored once.

// list is a slice in blocks. It grows without copying its elements, whose
// addresses therefore stay the same.
type list[T any] struct {
	blocks [][]T
	n      int
}

const blockSize = 1024

func (l *list[T]) add(v T) *T {
	if l.n%blockSize == 0 {
		l.blocks = append(l.blocks, make([]T, blockSize))
	}
	l.n++
	last := l.at(l.n - 1)
	*last = v
	return last
}

func (l *list[T]) at(i int) *T { return &l.blocks[i/blockSize][i%blockSize] }

func (l *list[T]) all() iter.Seq2[int, *T] {
	return func(yield func(int, *T) bool) {
		for i := range l.n {
			if !yield(i, l.at(i)) {
				return
			}
		}
	}
}

// content is the topic and the payload of a publication. Equal ones are the same
// object: the message that the source calls for, its line in the log, the packet
// and its copies for the listeners.
type content struct {
	topic, payload string
	number         uint32 // in the order in which they were added
}

// contents is a set of contents.
type contents struct {
	list   list[content]
	topics map[string]string
	seed   maphash.Seed
	table  []uint32 // hash table with number+1 of a content, 0 for a free place
}

// find returns a content, or nil if it is not in the set.
func (s *contents) find(topic, payload []byte) *content {
	if s.table == nil {
		return nil
	}
	return s.lookup(topic, payload, false)
}

// add returns a content and puts it into the set if it is new.
func (s *contents) add(topic, payload []byte) *content {
	if s.list.n >= len(s.table)/4*3 {
		s.grow()
	}
	return s.lookup(topic, payload, true)
}

func (s *contents) lookup(topic, payload []byte, add bool) *content {
	last := uint64(len(s.table) - 1) // the size is a power of two
	for i := s.hash(topic, payload); ; i++ {
		place := &s.table[i&last]
		if *place == 0 {
			if !add {
				return nil
			}
			shared, ok := s.topics[string(topic)]
			if !ok {
				shared = string(topic)
				s.topics[shared] = shared
			}
			*place = uint32(s.list.n + 1)
			return s.list.add(content{shared, string(payload), uint32(s.list.n)})
		}
		if c := s.list.at(int(*place - 1)); c.payload == string(payload) && c.topic == string(topic) {
			return c
		}
	}
}

func (s *contents) hash(topic, payload []byte) uint64 {
	return maphash.Bytes(s.seed, payload) ^ bits.RotateLeft64(maphash.Bytes(s.seed, topic), 1)
}

func (s *contents) grow() {
	if s.table == nil {
		s.seed, s.topics = maphash.MakeSeed(), map[string]string{}
	}
	s.table = make([]uint32, max(1024, 2*len(s.table)))
	last := uint64(len(s.table) - 1)
	for n, c := range s.list.all() {
		i := s.hash([]byte(c.topic), []byte(c.payload))
		for s.table[i&last] != 0 {
			i++
		}
		s.table[i&last] = uint32(n + 1)
	}
}

// packed holds short texts one after the other, each with its length before it.
type packed []byte

// add returns the position of the text.
func (p *packed) add(text string) int {
	start := len(*p)
	*p = append(binary.AppendUvarint(*p, uint64(len(text))), text...)
	return start
}

// text returns the text at a position, and the position of the next one.
func (p packed) text(start int) (text []byte, next int) {
	size, n := binary.Uvarint(p[start:])
	start += n
	return p[start : start+int(size)], start + int(size)
}

// joined packs a list of names into one text, so that it can be compared.
func joined(names []string) string { return strings.Join(names, "\x00") }
