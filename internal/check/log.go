// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// logLine is one line of a log.jsonl.
type logLine struct {
	commonFields
	At       int64            `json:"at_us"`
	Conn     int32            `json:"conn"`
	Row      int32            `json:"row"`
	Rows     map[string]int32 `json:"rows"`
	Due      int64            `json:"due_us"`
	Beat     int64            `json:"beat_us"` // the beat of "set every=" that the reading waited for
	Topic    string           `json:"topic"`
	Payload  string           `json:"payload"`
	Original *string          `json:"original"`
	Changed  []string         `json:"changed"`
}

// commonFields are the fields that are the same in many lines.
type commonFields struct {
	Type   string `json:"type"`
	Local  string `json:"local"`
	Group  string `json:"group"`
	QoS    byte   `json:"qos"`
	Retain bool   `json:"retain"`
	Cause  string `json:"cause"`
	Module string `json:"module"`
	Event  int    `json:"event"`
	Effect string `json:"effect"`
	Reason string `json:"reason"`
	Kind   string `json:"kind"`

	changed string // the list in logLine, joined
}

// rareFields are the fields that few lines have.
type rareFields struct {
	Beat     int64
	Original *content
	Rows     []groupRow // in order of the groups
}

// groupRow is the number of a reading in its group.
type groupRow struct {
	group string
	row   int32
}

// logRow is a log line in memory.
type logRow struct {
	*commonFields
	*content
	*rareFields
	At, Due   int64
	Row, Conn int32

	packet *outgoing // the publication this line describes
	cmd    *command  // the command that accounts for it, if any
}

// changedFields returns the fields that the line lists as changed.
func (l *logRow) changedFields() []string {
	if l.changed == "" {
		return nil
	}
	return strings.Split(l.changed, "\x00")
}

var noRareFields rareFields

// logReader turns log lines into rows. Rows with the same common fields share them.
type logReader struct {
	contents *contents
	common   map[commonFields]*commonFields
	last     *commonFields
}

func (s *logReader) row(l *logLine) logRow {
	fields := l.commonFields
	fields.changed = joined(l.Changed)
	if s.last == nil || *s.last != fields {
		if s.last = s.common[fields]; s.last == nil {
			s.last = &fields
			s.common[fields] = s.last
		}
	}
	row := logRow{
		commonFields: s.last, content: s.contents.add([]byte(l.Topic), []byte(l.Payload)), rareFields: &noRareFields,
		At: l.At, Due: l.Due, Row: l.Row, Conn: l.Conn,
	}
	if l.Beat != 0 || l.Original != nil || len(l.Rows) > 0 {
		row.rareFields = &rareFields{Beat: l.Beat}
		if l.Original != nil {
			row.Original = s.contents.add([]byte(l.Topic), []byte(*l.Original))
		}
		for group, n := range l.Rows {
			row.Rows = append(row.Rows, groupRow{group, n})
		}
		slices.SortFunc(row.Rows, func(a, b groupRow) int { return cmp.Compare(a.group, b.group) })
	}
	return row
}

// eachJSON calls each for every value in a .jsonl file. The value is only valid
// during the call.
func eachJSON[T any](path string, each func(*T)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<16))
	for n, row := 1, new(T); ; n++ {
		*row = *new(T)
		switch err := dec.Decode(row); err {
		case nil:
			each(row)
		case io.EOF:
			return nil
		default:
			return fmt.Errorf("%s line %d: %w", filepath.Base(path), n, err)
		}
	}
}
