// SPDX-License-Identifier: AGPL-3.0-or-later

package check

// This file builds the records of a run without files.

// handmade returns a run with these commands, whose ends must be set.
func handmade(commands []*command, devices ...*device) *run {
	r := &run{Start: clockAt(0), Speed: 1, Devices: devices}
	r.give(commands...)
	return r
}

// give replaces the commands of the run.
func (r *run) give(commands ...*command) {
	r.commands = commands
	r.assignCommands()
}

// line is a line in the log of a device.
type line struct {
	Type, Local, Group, Topic, Payload, Cause, Effect string
	Row, Conn                                         int32
	Rows                                              map[string]int32
	At, Due, Beat                                     int64
	Event                                             int
	Original                                          *string
	Changed                                           []string

	cmd *command
}

// row returns the line as it is kept in memory.
func (r *run) row(l line) *logRow {
	reader := logReader{contents: &r.contents, common: map[commonFields]*commonFields{}}
	row := reader.row(&logLine{
		commonFields: commonFields{Type: l.Type, Local: l.Local, Group: l.Group, Cause: l.Cause, Event: l.Event, Effect: l.Effect},
		At:           l.At, Conn: l.Conn, Row: l.Row, Rows: l.Rows, Due: l.Due, Beat: l.Beat,
		Topic: l.Topic, Payload: l.Payload, Original: l.Original, Changed: l.Changed,
	})
	row.cmd = l.cmd
	return &row
}

// writeLog replaces the log of a device.
func (r *run) writeLog(d *device, lines ...line) {
	d.log = list[logRow]{}
	for _, l := range lines {
		d.log.add(*r.row(l))
	}
}

// publish adds a publication to the capture and, if the connection is that of a
// device, to its publications.
func (r *run) publish(p packet, topic, payload string) *outgoing {
	p.head, p.up = p.head|typePublish<<4, true
	p.content = r.contents.add([]byte(topic), []byte(payload))
	stored, publications := r.packets.add(p), &r.foreign
	if d := p.conn.device; d != nil {
		publications = &d.published
	}
	stored.original = publications.add(outgoing{packet: stored})
	return stored.original
}

// First bytes of packets, to be combined.
const (
	qos1      = 1 << 1
	qos2      = 2 << 1
	duplicate = 1 << 3
)
