// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// Unknown keys in run.json are ignored, and codes are written as numbers. A log
// with a broken line is an error of its device only.
func TestRunFileVariants(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "run.json", `{"start_us":5,"unknown_key":[1,{}],
 "data":{"layout":"long","sensor":"sensor","value":"value","missing":["-200","none"]},
 "devices":[{"name":"a","where":{"room":"7"},"no_value":{"how":"code","codes":[127,-999]},"send":{"missing":null}},
            {"name":"b","send":{"missing":"-"}}]}`)
	writeFile(t, dir, "devices/a/log.jsonl",
		`{"type":"note","at_us":1,"text":"x"}`+"\n"+`{"type":"connect-failed","at_us":2,"strength":"5"}`+"\n")
	writeFile(t, dir, "devices/b/log.jsonl", `{"type":"message","at_us":3,"pay`)
	r, err := open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, b := r.Devices[0], r.Devices[1]
	if r.Speed != 1 || r.Data.Sensor != "sensor" || r.Data.Value != "value" || !among("-200.0", r.Data.Missing) ||
		a.Where["room"] != "7" || !among("127", a.NoValue.Codes) || a.Send.Missing != nil || b.Send.Missing == nil || *b.Send.Missing != "-" {
		t.Errorf("run.json is read as %+v", r)
	}
	if a.log.n != 2 || a.logErr != nil || b.log.n != 0 || b.logErr == nil {
		t.Errorf("log of a: %d lines, error %v; log of b: %d lines, error %v", a.log.n, a.logErr, b.log.n, b.logErr)
	}
}

// The data section is copied from the output of config.DataSpec, so the test fails
// if the auditor expects other keys.
func TestRunFileWithLongLayout(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "run.json", `{"speed":1,"window":{"from_us":0,"to_us":3000000},
 "data":{"dir":"/data","layout":"long","file":"long.csv","delimiter":",","time":{"column":"time","unit":"s","merge_us":0},"sensor":"tag","value":"reading","missing":["-200"]},
 "devices":[{"name":"store-1","messages":[{"name":"air","within_us":0,"fields":[
  {"name":"temp","key":"temp","unit":"C","decimals":1,"source":"temp_1","shift_us":0},
  {"name":"hum","key":"hum","unit":"%","decimals":0,"source":"hum_1","shift_us":0}]}]}]}`)
	r, err := open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := readFixture(t, r, map[string]string{
		"long.csv": "time,tag,reading\n0,temp_1,21.5\n0,hum_1,40\n1,temp_1,21.6\n2,temp_1,-200\n2,hum_1,41\n",
	})
	compareLines(t, got, []string{
		"air#0@0 temp=21.5 hum=40",
		"air#1@1000000 temp=21.6",
		"air#2@2000000 hum=41",
	})
}

func TestEpoch(t *testing.T) {
	for text, want := range map[string]int64{
		"1798340000.000123456":           1798340000000123,
		"1798340000.5":                   1798340000500000,
		"1798340000":                     1798340000000000,
		"2026-12-27T02:53:20.001000000Z": 1798340000001000,
	} {
		if got, err := epoch(text); got != want || err != nil {
			t.Errorf("%s is read as %d (%v)", text, got, err)
		}
	}
	if _, err := epoch("yesterday"); err == nil {
		t.Error("an invalid time was accepted")
	}
}

// Captures may have nanosecond time stamps or the other byte order.
func TestPcapVariants(t *testing.T) {
	file := func(order binary.AppendByteOrder, magic, link, fraction uint32) []byte {
		out := order.AppendUint32(nil, magic)
		for _, v := range []uint32{2<<16 | 4, 0, 0, 262144, link, 1798340000, fraction, 3, 3} {
			out = order.AppendUint32(out, v)
		}
		return append(out, 1, 2, 3)
	}
	path := filepath.Join(t.TempDir(), "x.pcap")
	for name, data := range map[string][]byte{
		"nanoseconds": file(binary.LittleEndian, 0xa1b23c4d, 1, 7000),
		"big-endian":  file(binary.BigEndian, 0xa1b2c3d4, 1, 7),
	} {
		os.WriteFile(path, data, 0o644)
		n := 0
		err := eachFrame(path, func(_ int, at int64, size int, data []byte) {
			if n++; at != 1798340000000007 || size != 3 || len(data) != 3 {
				t.Errorf("%s: %d bytes at %d", name, size, at)
			}
		})
		if err != nil || n != 1 {
			t.Errorf("%s: %d frames, %v", name, n, err)
		}
	}
	for name, data := range map[string][]byte{
		"not a capture": []byte("0123456789012345678901234567890123456789"),
		"not Ethernet":  file(binary.LittleEndian, 0xa1b2c3d4, 113, 0),
		"empty":         nil,
	} {
		os.WriteFile(path, data, 0o644)
		if err := eachFrame(path, func(int, int64, int, []byte) {}); err == nil {
			t.Errorf("%s was read as a capture", name)
		}
	}
}
