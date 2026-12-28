// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// frames holds the link-level findings of the capture, for checks 4 and 9. They
// are read from the file itself, because a protocol decoder hides duplicate and
// truncated frames.
type frames struct {
	total      int
	doubled    []int          // numbers of the frames recorded twice
	long       []int          // numbers of the frames above maxFrame
	clipped    []int          // numbers of the frames tcpdump truncated
	unknown    map[string]int // frames per address that is not in run.json
	mismatched map[string]int // frames per "IP MAC" where the MAC belongs to another IP
}

const (
	maxFrame  = 1514 // MTU of 1500 bytes and the Ethernet header
	broadcast = "ff:ff:ff:ff:ff:ff"
)

// readFrames fills r.frames from capture.pcap.
func (r *run) readFrames() error {
	macOf := map[string]string{r.Broker.IP: r.Broker.MAC}
	for _, d := range r.Devices {
		macOf[d.IP] = d.MAC
	}
	for _, l := range r.Listeners {
		macOf[l.IP] = l.MAC
	}
	machines := map[string]bool{}
	for _, m := range r.Machines {
		macOf[m.IP] = m.MAC
		machines[m.IP] = true
	}
	known := map[string]bool{"": true, broadcast: true}
	for ip, mac := range macOf {
		known[ip], known[strings.ToLower(mac)] = true, true
	}

	recent := recentFrames{seed: maphash.MakeSeed()}
	r.frames = frames{unknown: map[string]int{}, mismatched: map[string]int{}}
	return eachFrame(filepath.Join(r.dir, "capture.pcap"), func(n int, at int64, size int, data []byte) {
		r.frames.total = n
		if size > maxFrame {
			r.frames.long = append(r.frames.long, n)
		}
		if len(data) < size {
			r.frames.clipped = append(r.frames.clipped, n)
		}
		h := parseHeader(data)
		// An external machine may send identical frames on purpose. A capture
		// fault doubles the frames of the other hosts, too.
		if h.consumesSeq && recent.duplicate(at, data) && !machines[h.srcIP] {
			r.frames.doubled = append(r.frames.doubled, n)
		}
		for _, address := range []string{h.srcMAC, h.dstMAC, h.srcIP, h.dstIP} {
			if !known[address] {
				r.frames.unknown[address]++
			}
		}
		for _, end := range [][2]string{{h.srcIP, h.srcMAC}, {h.dstIP, h.dstMAC}} {
			if own, ok := macOf[end[0]]; ok && end[1] != broadcast && !strings.EqualFold(own, end[1]) {
				r.frames.mismatched[end[0]+" "+end[1]]++
			}
		}
	})
}

// frameHeader holds the addresses of one frame.
type frameHeader struct {
	srcMAC, dstMAC string
	srcIP, dstIP   string
	consumesSeq    bool // TCP with data, SYN or FIN; pure acknowledgements may repeat
}

func parseHeader(frame []byte) frameHeader {
	var h frameHeader
	if len(frame) < 14 {
		return h
	}
	h.dstMAC, h.srcMAC = mac(frame[:6]), mac(frame[6:12])
	body := frame[14:]
	switch kind := binary.BigEndian.Uint16(frame[12:]); {
	case kind == 0x0800 && len(body) >= 20: // IPv4
		h.srcIP, h.dstIP = ip(body[12:16]), ip(body[16:20])
		if tcp := int(body[0]&15) * 4; body[9] == 6 && len(body) >= tcp+20 {
			data := int(binary.BigEndian.Uint16(body[2:])) - tcp - int(body[tcp+12]>>4)*4
			h.consumesSeq = data > 0 || body[tcp+13]&3 != 0 // FIN is 1, SYN is 2
		}
	case kind == 0x0806 && len(body) >= 28: // ARP: sender and target
		h.srcIP, h.dstIP = ip(body[14:18]), ip(body[24:28])
	case kind == 0x86dd && len(body) >= 40: // IPv6
		h.srcIP, h.dstIP = ip(body[8:24]), ip(body[24:40])
	}
	return h
}

func mac(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func ip(b []byte) string {
	a, _ := netip.AddrFromSlice(b)
	return a.String()
}

// recentFrames remembers the frames of the last one to two windows.
type recentFrames struct {
	seed              maphash.Seed
	since             int64            // when current was started
	current, previous map[uint64]int64 // hash of a frame -> when it was last seen
}

// duplicateWindow separates capture faults from retransmissions, which TCP
// sends several milliseconds later at the earliest.
const duplicateWindow = millisecond

// duplicate records a frame and reports whether the same bytes were already
// seen within duplicateWindow.
func (s *recentFrames) duplicate(at int64, data []byte) bool {
	if s.current == nil || at-s.since > duplicateWindow {
		s.previous, s.current, s.since = s.current, map[uint64]int64{}, at
	}
	h := maphash.Bytes(s.seed, data)
	last, ok := s.current[h]
	if !ok {
		last, ok = s.previous[h]
	}
	s.current[h] = at
	return ok && at-last < duplicateWindow
}

// eachFrame calls each for every frame of a classic pcap file. size is the
// length on the wire; data is the captured part and only valid during the call.
func eachFrame(path string, each func(n int, at int64, size int, data []byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	in := bufio.NewReaderSize(f, 1<<20)
	head := make([]byte, 24)
	if _, err := io.ReadFull(in, head); err != nil {
		return errors.New("capture.pcap is empty")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if head[0] == 0xa1 {
		order = binary.BigEndian
	}
	perMicro := int64(1)
	switch order.Uint32(head) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d: // nanosecond time stamps
		perMicro = 1000
	default:
		return errors.New("capture.pcap is not in the classic pcap format")
	}
	if link := order.Uint32(head[20:]) & 0xffff; link != 1 {
		return fmt.Errorf("capture.pcap is not an Ethernet capture (type %d)", link)
	}
	record := make([]byte, 16)
	var data []byte
	for n := 1; ; n++ {
		if _, err := io.ReadFull(in, record); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("capture.pcap breaks off in frame %d", n)
		}
		kept, size := int(order.Uint32(record[8:])), int(order.Uint32(record[12:]))
		if kept > 1<<20 {
			return fmt.Errorf("capture.pcap is broken at frame %d", n)
		}
		if kept > cap(data) {
			data = make([]byte, kept)
		}
		data = data[:kept]
		if _, err := io.ReadFull(in, data); err != nil {
			return fmt.Errorf("capture.pcap breaks off in frame %d", n)
		}
		at := int64(order.Uint32(record))*1e6 + int64(order.Uint32(record[4:]))/perMicro
		each(n, at, size, data)
	}
}

var tcpdumpCount = regexp.MustCompile(`(\d+) packets? (captured|dropped)`)

// checkCapture is check 9: is the capture complete and free of artefacts?
func (r *run) checkCapture(c *Check) {
	if c.blocked(r.framesErr) {
		return
	}
	f := &r.frames
	dropped, reported := 0, false
	data, _ := os.ReadFile(filepath.Join(r.dir, "capture.log")) // without it, reported stays false
	for _, match := range tcpdumpCount.FindAllStringSubmatch(string(data), -1) {
		n, _ := strconv.Atoi(match[1])
		if match[2] == "dropped" {
			dropped, reported = dropped+n, true
		} else {
			dropped += max(0, n-f.total) // captured, but not in the file
		}
	}
	if !reported {
		c.skipf("capture.log does not give the number of dropped packets")
	}
	if dropped > 0 {
		c.failf("packets missed by tcpdump: %s", num(dropped))
	}
	for _, list := range []struct {
		frames []int
		what   string
	}{
		{f.doubled, "recorded twice"},
		{f.long, "longer than 1,514 bytes"},
		{f.clipped, "cut short by the recorder"},
	} {
		for _, n := range list.frames {
			c.failf("frame %d %s", n, list.what)
		}
	}
	for _, address := range slices.Sorted(maps.Keys(f.unknown)) {
		c.failf("unknown address %s (frames: %s)", address, num(f.unknown[address]))
	}
	c.Numbers = map[string]any{
		"frames":            f.total,
		"doubled":           len(f.doubled),
		"too_long":          len(f.long),
		"clipped":           len(f.clipped),
		"dropped":           dropped,
		"unknown_addresses": len(f.unknown),
	}
	c.summaryf("frames %s: doubled %s, too long %s, cut short %s, dropped %s · unknown addresses %s", num(f.total),
		num(len(f.doubled)), num(len(f.long)), num(len(f.clipped)), num(dropped), num(len(f.unknown)))
}
