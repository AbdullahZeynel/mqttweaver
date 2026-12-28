// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With acl: own-topic, a topic_form that adds a prefix (Tasmota:
// tele/<topic>/SENSOR) needs its own rule. The broker drops a denied publish
// but still sends the PUBACK.
func TestACLAllowsTopicForm(t *testing.T) {
	kind := "device: Store\nsensors: { temp: { decimals: 0 } }\ntopic_form: { pattern: \"tele/{topic}/SENSOR\" }\n"
	dir := writeProject(t, "t,temp\n0,1\n1,2\n", storeProject+"broker: { acl: own-topic }\n", kind)
	_, spec, _, err := Prepare(Options{Project: dir, Home: "../..", Out: &bytes.Buffer{}})
	if err != nil {
		return // rejecting the project is also correct
	}
	out := t.TempDir()
	if _, err := brokerFiles(out, spec); err != nil {
		t.Fatal(err)
	}
	acl, _ := os.ReadFile(filepath.Join(out, "acl"))
	if !strings.Contains(string(acl), "tele/") {
		t.Errorf("the device publishes to tele/d/1/SENSOR, the acl allows only:\n%s", acl)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := mosquittoHash("secret")
	if p := strings.Split(h, "$"); err != nil || len(p) != 5 || p[1] != "7" || p[2] != "101" || len(p[4]) != 88 {
		t.Errorf("%s %v", h, err)
	}
}

func TestSaveBrokerLogs(t *testing.T) {
	sock, dir := t.TempDir(), t.TempDir()
	if err := saveBrokerLogs(sock, dir); err != nil {
		t.Errorf("without any file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sock, "broker.log"), []byte("running\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveBrokerLogs(sock, dir); err != nil { // a plain recording has no keys.log
		t.Error(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "broker.log")); string(b) != "running\n" {
		t.Errorf("broker.log in the run folder: %q", b)
	}
	if err := saveBrokerLogs(sock, filepath.Join(dir, "missing")); err == nil {
		t.Error("no error although the log was not saved")
	}
}
