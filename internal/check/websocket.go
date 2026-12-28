// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import "bytes"

// webSocket takes the binary messages out of a WebSocket connection (RFC 6455).
type webSocket struct {
	accepted bool // by the server; the client has to wait for this
	ends     [2]webSocketEnd
}

// webSocketEnd is what one end of the connection sends.
type webSocketEnd struct {
	data       []byte // the start of an incomplete HTTP header or frame
	begun      bool   // the HTTP header is over
	binary     bool   // the current message is binary
	message    []byte // the parts of it so far
	unreadable bool
}

// Opcodes of the frames with data. Control frames have higher ones and can come
// between the parts of a message.
const (
	continuationFrame = 0
	binaryFrame       = 2
	controlFrames     = 8
)

// read takes the next data of one end and calls each with every binary message
// that is complete now.
func (w *webSocket) read(from int, data []byte, each func([]byte)) {
	e := &w.ends[from]
	if e.unreadable {
		return
	}
	e.data = append(e.data, data...)
	data = e.data
	if !e.begun {
		header, rest, complete := bytes.Cut(data, []byte("\r\n\r\n"))
		if !complete {
			return
		}
		if from == server {
			status := bytes.Fields(header)
			w.accepted = len(status) > 1 && string(status[1]) == "101"
		}
		data, e.begun = rest, true
	}
	if !w.accepted && len(data) > 0 {
		*e = webSocketEnd{unreadable: true}
		return
	}
	for {
		final, opcode, content, size := firstFrame(data)
		if size == 0 {
			break
		}
		data = data[size:]
		if opcode >= controlFrames {
			continue
		}
		if opcode != continuationFrame {
			e.binary, e.message = opcode == binaryFrame, nil
		}
		if final && e.message == nil { // in one part
			e.message = content
		} else {
			e.message = append(e.message, content...)
		}
		if final && e.binary {
			each(e.message)
		}
		if final {
			e.message = nil
		}
	}
	e.data = append(e.data[:0], data...)
}

// firstFrame decodes the frame at the start of b, in place, and returns its
// length, which is 0 if the frame is incomplete.
func firstFrame(b []byte) (final bool, opcode byte, content []byte, size int) {
	if len(b) < 2 {
		return false, 0, nil, 0
	}
	head, length := 2, uint64(b[1]&127)
	if length > 125 { // the length is in the next two or eight bytes
		wide := 2
		if length == 127 {
			wide = 8
		}
		if len(b) < head+wide {
			return false, 0, nil, 0
		}
		length = 0
		for _, digit := range b[head : head+wide] {
			length = length<<8 | uint64(digit)
		}
		head += wide
	}
	masked := b[1]&128 != 0
	if masked {
		head += 4
	}
	if len(b) < head || uint64(len(b)-head) < length {
		return false, 0, nil, 0
	}
	size = head + int(length)
	content = b[head:size]
	if masked {
		mask := b[head-4 : head]
		for i := range content {
			content[i] ^= mask[i%4]
		}
	}
	return b[0]&128 != 0, b[0] & 15, content, size
}
