// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config reads projects and templates and resolves them into the
// description of a run, run.json.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Kind is a device template.
type Kind struct {
	Device    string  `yaml:"device"`
	NoValue   NoValue `yaml:"no_value"`
	Messages  Groups  `yaml:"messages"`
	Sensors   Fields  `yaml:"sensors"` // short form of one message group
	Behaviour string  `yaml:"behaviour"`
	Speaks    Speaks  `yaml:"speaks"`

	// Gateway settings of a device that speaks MQTT itself.
	Gateway `yaml:",inline"`

	// Documentation of the device; not used by the program.
	Rhythm     yaml.Node `yaml:"rhythm"`
	Gaps       yaml.Node `yaml:"gaps"`
	Commands   yaml.Node `yaml:"commands"`
	Refresh    yaml.Node `yaml:"refresh"`
	StartsLate yaml.Node `yaml:"starts_late"`
	Extra      yaml.Node `yaml:"extra"`
	Note       string    `yaml:"note"`
}

// Speaks describes the interface of the device itself. Only Protocol is used, to
// warn about gateways that cannot read it.
type Speaks struct {
	Port     string    `yaml:"port"`
	Protocol string    `yaml:"protocol"`
	Starts   string    `yaml:"starts"`
	Every    yaml.Node `yaml:"every"`
	Source   string    `yaml:"source"`
}

// NoValue describes how the device represents a missing value.
type NoValue struct {
	How    string    `yaml:"how" json:"how,omitempty"`
	Field  string    `yaml:"field" json:"field,omitempty"`
	Codes  []float64 `yaml:"codes" json:"codes,omitempty"`
	Source string    `yaml:"source" json:"-"`
}

// Matches reports whether v stands for a missing value in the given field.
func (n NoValue) Matches(field string, v float64) bool {
	if n.Field != "" && n.Field != field {
		return false
	}
	switch n.How {
	case "zero":
		return v == 0
	case "code":
		for _, c := range n.Codes {
			if v == c {
				return true
			}
		}
	}
	return false
}

// Groups is a list because the order in the template is the order in the message.
type Groups []Group

type Group struct {
	Name   string
	Within *Duration // largest distance between the time stamps of one reading
	Fields Fields
}

type Fields []Field

type Field struct {
	Name     string     `yaml:"-"`
	Unit     string     `yaml:"unit"`
	Decimals *int       `yaml:"decimals"`
	Usual    [2]float64 `yaml:"usual"`
	Limits   [2]float64 `yaml:"limits"`
	Changes  string     `yaml:"changes"`
	Missing  []string   `yaml:"missing"` // markers for missing values in this field only
}

func (g *Groups) UnmarshalYAML(n *yaml.Node) error {
	return eachKey(n, func(name string, v *yaml.Node) error {
		var body struct {
			After  Duration  `yaml:"after"`
			Within *Duration `yaml:"within"`
			Source string    `yaml:"source"`
			Fields Fields    `yaml:"fields"`
		}
		if err := decodeNode(v, &body); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*g = append(*g, Group{Name: name, Within: body.Within, Fields: body.Fields})
		return nil
	})
}

func (f *Fields) UnmarshalYAML(n *yaml.Node) error {
	return eachKey(n, func(name string, v *yaml.Node) error {
		field := Field{Name: name}
		if err := decodeNode(v, &field); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*f = append(*f, field)
		return nil
	})
}

// Gateway is a gateway template: how readings are sent over MQTT.
type Gateway struct {
	Title     string    `yaml:"gateway"`
	Reads     []string  `yaml:"reads"` // protocols it can read; "any" for a program written for the device
	Send      Send      `yaml:"send"`
	MQTT      MQTT      `yaml:"mqtt"`
	QoS       QoS       `yaml:"qos"`
	Status    Status    `yaml:"status"`
	Reconnect Reconnect `yaml:"reconnect"`
	Buffer    Buffer    `yaml:"buffer"`
	TopicForm TopicForm `yaml:"topic_form"`
	Transport Transport `yaml:"transport"`
	Client    Client    `yaml:"client"`
	Network   Net       `yaml:"network"`
}

type Send struct {
	When      string   `yaml:"when"`
	Every     Duration `yaml:"every"`
	MinChange float64  `yaml:"min_change"`
	Merge     bool     `yaml:"merge"`
	Split     string   `yaml:"split"`
	As        string   `yaml:"as"`
	Template  string   `yaml:"template"`
	Item      string   `yaml:"item"`
	Missing   *string  `yaml:"missing"` // text for a field without a value; nil omits the field
	Source    string   `yaml:"source"`
}

// UnmarshalYAML clears "every" if the block sets "when" and vice versa, so that an
// override can switch from one to the other.
func (s *Send) UnmarshalYAML(n *yaml.Node) error {
	type plain Send
	p := plain(*s)
	if err := decodeNode(n, &p); err != nil {
		return err
	}
	when, every := hasKey(n, "when"), hasKey(n, "every")
	switch {
	case when && every:
		return errors.New("send: use either when or every, not both")
	case when:
		p.Every = 0
	case every:
		p.When = ""
	}
	*s = Send(p)
	return nil
}

type MQTT struct {
	KeepAlive    Duration `yaml:"keepalive"`
	Retain       bool     `yaml:"retain"`
	CleanSession bool     `yaml:"clean_session"`
	Connection   string   `yaml:"connection"`
	Source       string   `yaml:"source"`
}

type QoS struct {
	Value  int    `yaml:"value"`
	Source string `yaml:"source"`
}

type Status struct {
	Enabled bool   `yaml:"enabled"`
	Topic   string `yaml:"topic"`
	Online  string `yaml:"online"`
	Offline string `yaml:"offline"`
	QoS     int    `yaml:"qos"`
	Retain  bool   `yaml:"retain"`
	Source  string `yaml:"source"`
}

type Reconnect struct {
	Retry  Duration `yaml:"retry"`
	Source string   `yaml:"source"`
}

type Buffer struct {
	Seconds Seconds `yaml:"seconds"`
	Source  string  `yaml:"source"`
}

// Seconds is a number or "unlimited".
type Seconds float64

func (s *Seconds) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "unlimited" {
		*s = Seconds(math.Inf(1))
		return nil
	}
	v, err := strconv.ParseFloat(n.Value, 64)
	*s = Seconds(v)
	return err
}

func (s Seconds) micro() int64 {
	if math.IsInf(float64(s), 1) {
		return 1 << 60
	}
	return int64(float64(s) * 1e6)
}

type TopicForm struct {
	Pattern string `yaml:"pattern"`
	Source  string `yaml:"source"`
}

type Transport struct {
	Value  string `yaml:"value"`
	Source string `yaml:"source"`
}

// Client holds the MQTT client identifier.
type Client struct {
	ID     string `yaml:"id"`
	Source string `yaml:"source"`
}

// Net holds the MAC prefix and the IP and TCP options of the gateway.
type Net struct {
	MACPrefix  string `yaml:"mac_prefix" json:"mac_prefix,omitempty"`
	TTL        int    `yaml:"ttl" json:"ttl,omitempty"`
	MSS        int    `yaml:"mss" json:"mss,omitempty"`
	Window     int    `yaml:"window" json:"window,omitempty"`
	Timestamps *bool  `yaml:"timestamps" json:"timestamps,omitempty"`
	SACK       *bool  `yaml:"sack" json:"sack,omitempty"`
	Scaling    *bool  `yaml:"window_scaling" json:"window_scaling,omitempty"`
	Source     string `yaml:"source" json:"-"`
}

// defaults returns the settings that templates and overrides start from.
func defaults() Gateway {
	return Gateway{
		Send:      Send{When: "every-reading", As: "json"},
		MQTT:      MQTT{KeepAlive: Duration(60 * time.Second), CleanSession: true, Connection: "persistent"},
		Status:    Status{Topic: "{topic}/LWT", Online: "online", Offline: "offline", Retain: true},
		Reconnect: Reconnect{Retry: Duration(5 * time.Second)},
		TopicForm: TopicForm{Pattern: "{topic}"},
		Transport: Transport{Value: "tcp"},
		Client:    Client{ID: "{device}"},
	}
}

func (g Gateway) check() error {
	s := g.Send
	switch {
	case s.Every == 0 && s.When != "every-reading" && s.When != "on-change":
		return fmt.Errorf("send.when: unknown value %q (every-reading, on-change)", s.When)
	case s.Every < 0:
		return errors.New("send.every must not be negative")
	case s.As != "json" && s.As != "number" && s.As != "template":
		return fmt.Errorf("send.as: unknown value %q (json, number, template)", s.As)
	case s.As == "template" && s.Template == "":
		return errors.New("send.as: template needs send.template")
	case s.Split != "" && s.Split != "field":
		return fmt.Errorf("send.split: unknown value %q (field)", s.Split)
	case s.Split == "field" && !strings.Contains(g.TopicForm.Pattern, "{field}"):
		return errors.New("send.split: field needs {field} in topic_form, otherwise all fields share one topic")
	case s.As == "number" && s.Split == "":
		return errors.New("send.as: number carries a single value; it needs send.split: field")
	case s.Merge && s.Every == 0:
		return errors.New("send.merge only works together with send.every")
	case g.QoS.Value < 0 || g.QoS.Value > 2:
		return fmt.Errorf("qos: %d is not possible (0, 1 or 2)", g.QoS.Value)
	case g.MQTT.Connection != "persistent" && g.MQTT.Connection != "per-message":
		return fmt.Errorf("mqtt.connection: unknown value %q (persistent, per-message)", g.MQTT.Connection)
	case g.Transport.Value != "tcp" && g.Transport.Value != "websocket":
		return fmt.Errorf("transport: unknown value %q (tcp, websocket)", g.Transport.Value)
	case g.Status.Enabled && g.Status.Topic == "":
		return errors.New("status.topic is required")
	}
	return nil
}

// Duration reads "5s", "2m30s" or a plain number of seconds.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDuration(n.Value)
	*d = Duration(v)
	return err
}

func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if f, err := strconv.ParseFloat(s, 64); err == nil && math.Abs(f) < 1e9 {
		return time.Duration(f * float64(time.Second)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("cannot read the duration %q (examples: 20ms, 5s, 10m)", s)
	}
	return d, nil
}

func (d Duration) Micro() int64 { return time.Duration(d).Microseconds() }

// decode parses YAML and treats unknown keys as errors.
func decode(data []byte, out any) error {
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	err := d.Decode(out)
	if errors.Is(err, io.EOF) {
		return nil
	}
	var wrong *yaml.TypeError
	if !errors.As(err, &wrong) {
		return err
	}
	for i, e := range wrong.Errors { // replace messages that mention Go types
		if m := unknownKey.FindStringSubmatch(e); m != nil {
			wrong.Errors[i] = fmt.Sprintf("%sunknown setting %q", m[1], m[2])
			if near := nearest(m[2], keysOf(reflect.TypeOf(out), map[reflect.Type]bool{})); near != "" {
				wrong.Errors[i] += fmt.Sprintf(" (did you mean %q?)", near)
			}
		} else if m := wrongType.FindStringSubmatch(e); m != nil {
			wrong.Errors[i] = fmt.Sprintf("%s%s does not fit here", m[1], m[2])
		}
	}
	return errors.New(strings.Join(wrong.Errors, "; "))
}

var (
	unknownKey = regexp.MustCompile(`^(line \d+: )field (.+) not found in type \S+$`)
	wrongType  = regexp.MustCompile(`^(line \d+: )cannot unmarshal \S+ (.+) into \S+$`)
	lineNumber = regexp.MustCompile(`\bline (\d+)\b`)
)

// keysOf returns the YAML keys of a type and of all types it contains.
func keysOf(t reflect.Type, seen map[reflect.Type]bool) (keys []string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return nil
	}
	seen[t] = true
	for i := range t.NumField() {
		f := t.Field(i)
		if name, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); name != "" && name != "-" {
			keys = append(keys, name)
		}
		keys = append(keys, keysOf(f.Type, seen)...)
	}
	return keys
}

// nearest returns the key with the smallest edit distance to word, up to a
// distance of two.
func nearest(word string, keys []string) (best string) {
	least := min(3, max(2, len(word)/2+1))
	for _, k := range keys {
		row := make([]int, len(k)+1)
		for j := range row {
			row[j] = j
		}
		for i := range len(word) {
			last := row[0]
			row[0] = i + 1
			for j := range len(k) {
				cost := last
				if word[i] != k[j] {
					cost++
				}
				last, row[j+1] = row[j+1], min(cost, row[j]+1, row[j+1]+1)
			}
		}
		if d := row[len(k)]; d < least {
			best, least = k, d
		}
	}
	return best
}

func decodeNode(n *yaml.Node, out any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	if err = decode(b, out); err == nil {
		return nil
	}
	// Line numbers are relative to the node; convert them to those of the file.
	return errors.New(lineNumber.ReplaceAllStringFunc(err.Error(), func(s string) string {
		i, _ := strconv.Atoi(strings.TrimPrefix(s, "line "))
		return fmt.Sprintf("line %d", i+n.Line-1)
	}))
}

func eachKey(n *yaml.Node, f func(string, *yaml.Node) error) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: must have the form name: value", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if seen[k] {
			return fmt.Errorf("line %d: %q is written twice", n.Content[i].Line, k)
		}
		seen[k] = true
		if err := f(k, n.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func hasKey(n *yaml.Node, key string) bool {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return true
		}
	}
	return false
}
