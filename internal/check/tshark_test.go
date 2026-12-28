// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This file reads captures with tshark, as a reference for the decoder of the
// package.

// readWithTshark does what readPackets does. tshark reassembles the TCP streams,
// decrypts TLS and unwraps WebSocket. The MQTT packets are decoded here, because
// tshark's own dissector loses track when a frame ends within the length field of
// a packet.
func (r *run) readWithTshark() error {
	args := []string{"-n", "-r", filepath.Join(r.dir, "capture.pcap"), "-o", "tcp.reassemble_out_of_order:TRUE",
		"-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"}
	for _, field := range []string{"frame.number", "frame.time_epoch", "tcp.stream", "tcp.time_relative",
		"ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.flags", "data.data"} {
		args = append(args, "-e", field)
	}
	decodeAs := func(port int, protocol string) {
		if r.Broker.TLS {
			args = append(args, "-d", fmt.Sprintf("tcp.port==%d,tls", port), "-d", fmt.Sprintf("tls.port==%d,%s", port, protocol))
		} else {
			args = append(args, "-d", fmt.Sprintf("tcp.port==%d,%s", port, protocol))
		}
	}
	closeFilter := func(port int) string {
		return fmt.Sprintf("(tcp.srcport==%d && (tcp.flags.fin==1 || tcp.flags.reset==1))", port)
	}
	decodeAs(r.Broker.Port, "data")
	filter := fmt.Sprintf("(data.data && tcp.port==%d) || %s", r.Broker.Port, closeFilter(r.Broker.Port))
	if r.Broker.WSPort != 0 {
		decodeAs(r.Broker.WSPort, "http")
		filter += " || (data.data && websocket) || " + closeFilter(r.Broker.WSPort)
	}
	args = append(args, "-Y", filter)
	if r.Broker.TLS {
		args = append(args, "-o", "tls.keylog_file:"+filepath.Join(r.dir, "keys.log"))
	}

	cmd := exec.Command("tshark", args...)
	// Ignore the Wireshark preferences of the user.
	cmd.Env = append(os.Environ(), "WIRESHARK_CONFIG_DIR="+filepath.Join(r.dir, "no-such-folder"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	streamErr := r.readStreams(out)
	io.Copy(io.Discard, out) // after an error, let tshark finish
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("tshark: %s", strings.TrimSpace(stderr.String()))
	}
	if streamErr != nil {
		return fmt.Errorf("tshark output: %w", streamErr)
	}
	if r.packets.n == 0 {
		return errors.New("no readable MQTT packet in the capture")
	}
	return nil
}

// readStreams decodes the output of tshark: one line per frame with new data or
// with a FIN or RST from the broker. It cuts the packets out of the byte stream
// of each direction of each connection.
func (r *run) readStreams(out io.Reader) error {
	type direction struct {
		stream string
		up     bool
	}
	conns := map[string]*conn{}
	pending := map[direction][]byte{}
	brokerPorts := map[string]bool{strconv.Itoa(r.Broker.Port): true, strconv.Itoa(r.Broker.WSPort): true}
	for in := bufio.NewReaderSize(out, 1<<20); ; {
		text, err := in.ReadString('\n')
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		f := strings.Split(strings.TrimSuffix(text, "\n"), "\t")
		if len(f) != 10 {
			return fmt.Errorf("expected 10 fields, got %d", len(f))
		}
		frame, err := strconv.Atoi(f[0])
		if err != nil {
			return err
		}
		at, err := epoch(f[1])
		if err != nil {
			return err
		}
		elapsed, err := epoch(f[3])
		if err != nil {
			return err
		}
		flags, err := strconv.ParseUint(f[8], 0, 16)
		if err != nil {
			return err
		}
		data, err := hex.DecodeString(strings.ReplaceAll(f[9], ",", ""))
		if err != nil {
			return err
		}
		stream, src, srcPort, dst, dstPort := f[2], f[4], f[5], f[6], f[7]
		dir := direction{stream, dst == r.Broker.IP && brokerPorts[dstPort]}
		pending[dir] = append(pending[dir], data...)
		for {
			p, size := firstPacket(pending[dir])
			if size == 0 {
				break
			}
			k := conns[stream]
			if k == nil {
				k = &conn{n: len(r.conns) + 1, ip: src, port: srcPort, opened: at - elapsed}
				if !dir.up {
					k.ip, k.port = dst, dstPort
				}
				conns[stream] = k
				r.conns = append(r.conns, k)
			}
			if k.connect == nil {
				k.connect = p.connect
			}
			k.accepted = k.accepted || p.head>>4 == typeConnack && !p.refused
			stored := packet{conn: k, at: at, frame: uint32(frame), id: p.id, head: p.head, up: dir.up}
			if stored.kind() == typePublish {
				stored.content = r.contents.add(p.topic, p.payload)
			}
			r.packets.add(stored)
			pending[dir] = pending[dir][size:]
		}
		if k := conns[stream]; k != nil && k.closed == 0 && !dir.up && flags&5 != 0 { // FIN is 1, RST is 4
			k.closed = uint32(frame)
		}
	}
}

// epoch parses a time printed by tshark: seconds with a fraction or, for some
// fields of newer versions, a date.
func epoch(s string) (int64, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UnixMicro(), nil
	}
	whole, fraction, _ := strings.Cut(s, ".")
	seconds, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cannot read the time: %q", s)
	}
	micros, _ := strconv.ParseInt((fraction + "000000")[:6], 10, 64)
	return seconds*1e6 + micros, nil
}

// compareWithTshark decodes the capture of a run folder again with tshark and
// reports the first difference to what readPackets has found.
func compareWithTshark(t testing.TB, r *run) {
	t.Helper()
	if _, err := exec.LookPath("tshark"); err != nil {
		return
	}
	reference := &run{dir: r.dir, Broker: r.Broker}
	if err := reference.readWithTshark(); err != nil && reference.packets.n > 0 {
		t.Fatal(err)
	}
	got, want := decoded(r), decoded(reference)
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || got[i] != want[i] {
			line := func(lines []string) string {
				if i < len(lines) {
					return lines[i]
				}
				return "nothing"
			}
			t.Errorf("difference to tshark in item %d of %d and %d:\n got %s\nwant %s", i, len(got), len(want), line(got), line(want))
			return
		}
	}
}

// decoded lists all packets and connections of a run with all their fields.
func decoded(r *run) []string {
	var out []string
	for _, p := range r.packets.all() {
		text := fmt.Sprintf("frame %d at %d connection %d up %v %s first byte %x id %d", p.frame, p.at, p.conn.n, p.up, typeNames[p.kind()], p.head, p.id)
		if p.content != nil {
			text += fmt.Sprintf(" %q %q", p.topic, p.payload)
		}
		out = append(out, text)
	}
	for _, k := range r.conns {
		text := fmt.Sprintf("connection %d from %s:%s opened %d accepted %v closed %d", k.n, k.ip, k.port, k.opened, k.accepted, k.closed)
		if k.connect != nil {
			text += fmt.Sprintf(" %+v", *k.connect)
		}
		out = append(out, text)
	}
	return out
}
