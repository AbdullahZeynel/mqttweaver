// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// All examples in docs/settings.md are valid, and the page mentions every setting.
func TestSettingsPage(t *testing.T) {
	raw, err := os.ReadFile("../../docs/settings.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(page, -1)
	if len(blocks) < 6 {
		t.Fatalf("only %d examples found", len(blocks))
	}
	for _, b := range blocks {
		text := strings.ReplaceAll(b[1], "[ … ]", "[]")
		var err error
		switch first := strings.TrimSpace(text); {
		case strings.HasPrefix(first, "name: store"):
			p := &Project{}
			if err = decode([]byte(text), p); err == nil && (p.Data.Time.Merge == nil || p.Data.From != "1h" || len(p.Machines) != 1) {
				t.Errorf("project example: %+v", p)
			}
		case strings.HasPrefix(first, "- name:"), strings.HasPrefix(first, "- each:"):
			var d []DeviceEntry
			if err = decode([]byte(text), &d); err == nil && !d[0].Override.IsZero() {
				g := defaults()
				err = decodeNode(&d[0].Override, &g)
				if g.QoS.Value != 1 || g.Send.Every == 0 {
					t.Errorf("override: %+v", g)
				}
			}
		case strings.HasPrefix(first, "device:"):
			err = decode([]byte(text), &Kind{})
		case strings.HasPrefix(first, "gateway:"):
			g := Gateway{}
			if err = decode([]byte(text), &g); err == nil {
				want := defaults()
				if g.Send.When != want.Send.When || g.Send.As != want.Send.As || g.MQTT != want.MQTT || g.Reconnect != want.Reconnect ||
					g.Buffer != want.Buffer || g.TopicForm != want.TopicForm || g.Transport != want.Transport || g.Client != want.Client ||
					g.QoS != want.QoS || g.Status != want.Status || g.Send.Missing != nil {
					t.Errorf("the gateway example does not show the defaults:\ngot  %+v\nwant %+v", g, want)
				}
			}
		case strings.HasPrefix(first, "- { at:"):
			var s []Step
			err = decode([]byte(text), &s)
		default:
			t.Errorf("unknown kind of example:\n%s", text)
		}
		if err != nil {
			t.Errorf("%v in:\n%s", err, text)
		}
	}
	for _, of := range []any{Project{}, Kind{}, Step{}} {
		for _, k := range keysOf(reflect.TypeOf(of), map[reflect.Type]bool{}) {
			if !regexp.MustCompile(`\b` + k + `\b`).MatchString(page) {
				t.Errorf("setting %q is not documented", k)
			}
		}
	}
}

// Error messages do not mention Go types and give the line in the file.
func TestSettingErrors(t *testing.T) {
	for text, want := range map[string]string{
		"name: a\ndata:\n  layuot: rows\n":                              `line 3: unknown setting "layuot" (did you mean "layout"?)`,
		"name: a\nspeed: fast\n":                                        "line 2: `fast` does not fit here",
		"name: a\nlisteners:\n  - { name: b, colour: red }\n":           `line 3: unknown setting "colour"`,
		"name: a\ndevices:\n  - name: b\n    link:\n      dealy: 5ms\n": `line 5: unknown setting "dealy" (did you mean "delay"?)`,
	} {
		err := decode([]byte(text), &Project{})
		if err == nil || err.Error() != want {
			t.Errorf("got  %v\nwant %s", err, want)
		}
	}
	// Nested parts are decoded separately.
	err := decode([]byte("device: x\nmessages:\n  one:\n    fields:\n      temp:\n        unit: C\n        decimal: 1\n"), &Kind{})
	if err == nil || !strings.Contains(err.Error(), `line 7: unknown setting "decimal" (did you mean "decimals"?)`) {
		t.Errorf("got %v", err)
	}
}
