// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Project is a project file: a dataset, its devices and the network.
type Project struct {
	Name      string        `yaml:"name"`
	Data      Data          `yaml:"data"`
	Speed     float64       `yaml:"speed"`
	Seed      uint64        `yaml:"seed"`
	Start     Start         `yaml:"start"`
	Network   Network       `yaml:"network"`
	Broker    Broker        `yaml:"broker"`
	Record    string        `yaml:"record"`
	Devices   []DeviceEntry `yaml:"devices"`
	Listeners []Listener    `yaml:"listeners"`
	Machines  []Machine     `yaml:"machines"`

	Dir     string `yaml:"-"` // folder of the project file
	Library string `yaml:"-"` // template library of the program
}

type Data struct {
	Dir     string   `yaml:"dir"`
	Layout  string   `yaml:"layout"` // rows, long, files
	File    string   `yaml:"file"`
	Comma   string   `yaml:"delimiter"`
	Time    TimeSpec `yaml:"time"`
	Sensor  string   `yaml:"sensor"` // long: column with the field name
	Value   string   `yaml:"value"`  // long: column with the value
	Missing []string `yaml:"missing"`
	From    string   `yaml:"from"`
	To      string   `yaml:"to"`
}

type TimeSpec struct {
	Column string    `yaml:"column"`
	Unit   string    `yaml:"unit"`   // s, ms, us, date
	Format string    `yaml:"format"` // Go layout, for unit: date
	Merge  *Duration `yaml:"merge"`
}

type Start struct {
	Spread Duration `yaml:"spread"`
}

type Network struct {
	Subnet string `yaml:"subnet"`
}

type Broker struct {
	Image     string `yaml:"image"`
	Login     string `yaml:"login"` // password, none
	ACL       string `yaml:"acl"`   // open, own-topic
	MACPrefix string `yaml:"mac_prefix"`
}

type DeviceEntry struct {
	Name     string            `yaml:"name"`
	Kind     string            `yaml:"kind"`
	Via      string            `yaml:"via"`
	Topic    string            `yaml:"topic"`
	From     Mapping           `yaml:"from"`
	Names    map[string]string `yaml:"names"`
	Where    map[string]string `yaml:"where"`
	Shift    map[string]string `yaml:"shift"` // clock correction: field (or "*") -> duration to add
	Each     string            `yaml:"each"`
	IP       string            `yaml:"ip"`
	MAC      string            `yaml:"mac"`
	Link     Link              `yaml:"link"`
	Override yaml.Node         `yaml:"override"`
}

// Link is the network quality of a device, applied with tc netem.
type Link struct {
	Delay  Duration `yaml:"delay" json:"delay_us,omitempty"`
	Jitter Duration `yaml:"jitter" json:"jitter_us,omitempty"`
	Loss   float64  `yaml:"loss" json:"loss_percent,omitempty"`
	Rate   string   `yaml:"rate" json:"rate,omitempty"`
}

// Mapping maps the fields of a template to the data, one by one or with a pattern
// for all of them ("Primus__{FIELD}.csv.gz").
type Mapping struct {
	Pattern string
	Fields  map[string]string
}

func (m *Mapping) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		m.Pattern = n.Value
		return nil
	}
	return n.Decode(&m.Fields)
}

type Listener struct {
	Name      string   `yaml:"name"`
	Topics    []string `yaml:"topics"`
	QoS       *int     `yaml:"qos"`
	IP        string   `yaml:"ip"`
	MACPrefix string   `yaml:"mac_prefix"`
}

// Machine is an external machine. It joins the network only while a command runs
// on it.
type Machine struct {
	Name      string `yaml:"name"`
	IP        string `yaml:"ip"`
	MACPrefix string `yaml:"mac_prefix"`
}

// Step is one timed command of a scenario. Do has the syntax of the command line:
//
//   - { at: 12m, do: "run store-1 cool-down strength=5 for=6m" }
type Step struct {
	At  Duration `yaml:"at"`
	Do  string   `yaml:"do"`
	Why string   `yaml:"why"`
}

// LoadScenario reads a scenario file. The steps must be in order of time.
func LoadScenario(path string) ([]Step, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the scenario: %w", err)
	}
	var steps []Step
	if err := decode(raw, &steps); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i := 1; i < len(steps); i++ {
		if steps[i].At < steps[i-1].At {
			return nil, fmt.Errorf("%s: step %d is earlier than the one before it", path, i+1)
		}
	}
	return steps, nil
}

// Load reads a project folder or file.
func Load(path, library string) (*Project, error) {
	if st, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("project not found: %s", path)
	} else if st.IsDir() {
		path = filepath.Join(path, "project.yaml")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the project file: %w", err)
	}
	p := &Project{Speed: 1, Seed: 1, Record: "plain", Library: library}
	p.Start.Spread = Duration(5e9)
	p.Data.Layout = "rows"
	p.Data.Comma = ","
	p.Data.Time.Unit = "s"
	p.Network.Subnet = "10.77.0.0/24"
	p.Broker = Broker{Image: "docker.io/library/eclipse-mosquitto:2.1.2-alpine", Login: "password", ACL: "open"}
	if err := decode(raw, p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	p.Dir = abs
	if p.Name == "" {
		p.Name = filepath.Base(abs)
	}
	if !filepath.IsAbs(p.Data.Dir) {
		p.Data.Dir = filepath.Join(abs, p.Data.Dir)
	}
	return p, p.check()
}

var safeName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,40}$`)

func (p *Project) check() error {
	switch {
	case !safeName.MatchString(p.Name):
		return fmt.Errorf("name: %q may only contain lower-case letters, digits and - _ .", p.Name)
	case p.Speed <= 0:
		return errors.New("speed must be above zero")
	case p.Record != "plain" && p.Record != "encrypted" && p.Record != "both":
		return fmt.Errorf("record: unknown value %q (plain, encrypted, both)", p.Record)
	case p.Data.Layout != "rows" && p.Data.Layout != "long" && p.Data.Layout != "files":
		return fmt.Errorf("data.layout: unknown value %q (rows, long, files)", p.Data.Layout)
	case p.Data.Layout != "files" && p.Data.File == "":
		return errors.New("data.file is required")
	case p.Data.Layout != "files" && p.Data.Time.Column == "":
		return errors.New("data.time.column is required")
	case p.Data.Layout == "long" && (p.Data.Sensor == "" || p.Data.Value == ""):
		return errors.New("data.layout: long needs data.sensor and data.value")
	case p.Broker.Login != "password" && p.Broker.Login != "none":
		return fmt.Errorf("broker.login: unknown value %q (password, none)", p.Broker.Login)
	case p.Broker.ACL != "open" && p.Broker.ACL != "own-topic":
		return fmt.Errorf("broker.acl: unknown value %q (open, own-topic)", p.Broker.ACL)
	case p.Broker.ACL == "own-topic" && p.Broker.Login == "none":
		return errors.New("broker.acl: own-topic needs broker.login: password")
	case len(p.Data.Comma) != 1:
		return fmt.Errorf("data.delimiter must be a single character: %q", p.Data.Comma)
	case len(p.Devices) == 0:
		return errors.New("devices is empty")
	}
	switch p.Data.Time.Unit {
	case "s", "ms", "us":
	case "date":
		if p.Data.Time.Format == "" {
			return errors.New("data.time.unit: date needs data.time.format")
		}
	default:
		return fmt.Errorf("data.time.unit: unknown value %q (s, ms, us, date)", p.Data.Time.Unit)
	}
	return nil
}

// kind loads a device template. Templates of the project take precedence over
// those of the program.
func (p *Project) kind(name string) (*Kind, error) {
	k := &Kind{Gateway: defaults()}
	if err := p.template("devices", name, k); err != nil {
		return nil, err
	}
	switch {
	case len(k.Messages) > 0 && len(k.Sensors) > 0:
		return nil, fmt.Errorf("%s: use either messages or sensors, not both", name)
	case len(k.Sensors) > 0:
		k.Messages = Groups{{Name: "all", Fields: k.Sensors}}
	case len(k.Messages) == 0:
		return nil, fmt.Errorf("%s: messages or sensors is required", name)
	}
	seen := map[string]bool{}
	for _, g := range k.Messages {
		for _, f := range g.Fields {
			if seen[f.Name] {
				return nil, fmt.Errorf("%s: field %q appears twice", name, f.Name)
			}
			seen[f.Name] = true
		}
	}
	return k, nil
}

func (p *Project) template(sort, name string, out any) error {
	if !safeName.MatchString(name) {
		return fmt.Errorf("not a valid template name: %q", name)
	}
	path := p.TemplatePath(sort, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("template not found: %s/%s.yaml", sort, name)
	}
	if err := decode(raw, out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (p *Project) TemplatePath(sort, name string) string {
	own := filepath.Join(p.Dir, "library", sort, name+".yaml")
	if _, err := os.Stat(own); err == nil {
		return own
	}
	return filepath.Join(p.Library, sort, name+".yaml")
}

// settings applies, in this order, the defaults, the gateway template (or the
// gateway settings of the device template) and the override of the project.
func (p *Project) settings(e DeviceEntry, k *Kind) (Gateway, error) {
	g := k.Gateway
	if e.Via != "" {
		g = defaults()
		if err := p.template("gateways", e.Via, &g); err != nil {
			return g, err
		}
	}
	if !e.Override.IsZero() {
		if err := decodeNode(&e.Override, &g); err != nil {
			return g, fmt.Errorf("%s: override: %w", e.Name, err)
		}
	}
	if err := g.check(); err != nil {
		return g, fmt.Errorf("%s: %w", e.Name, err)
	}
	return g, nil
}

func expand(s string, pairs ...string) string { return strings.NewReplacer(pairs...).Replace(s) }
