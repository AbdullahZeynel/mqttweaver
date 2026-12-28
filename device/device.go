// SPDX-License-Identifier: AGPL-3.0-or-later

// Package device defines the interfaces for code that is plugged into a device.
//
//	Module    changes, delays, drops or repeats the readings of a device
//	Program   produces traffic of its own, on a device or on an external machine
//	Behaviour selects the readings that a device sends
//
// Each implementation is registered under a name in an init function. Labels
// are derived by the program and cannot be set from here.
package device

import (
	"context"
	"crypto/tls"
	"slices"
	"sort"
	"time"
)

// Field describes one value of a message, as given in the device template.
type Field struct {
	Unit     string
	Decimals *int       // resolution of the real device; nil if unknown
	Usual    [2]float64 // usual range; both zero if unknown
	Limits   [2]float64 // alarm limits set by the user; both zero if none
}

// Message is one reading before it is sent.
type Message struct {
	Device   string
	Group    string             // message group in the device template
	Row      int                // number of the reading in the recording
	Time     time.Duration      // since the start of the run
	Original map[string]float64 // the recorded values; changing them has no effect
	Values   map[string]float64 // the values that will be sent; delete a key to omit it
	Fields   map[string]Field   // unit, resolution and usual range of each value
	Delay    time.Duration      // hold the message back for this long
	Selected []string           // fields named with field= on the run command; empty means all fields
}

// Selects reports whether a module may change the field with this name. It is
// true when the run command named no fields, or when the field is one of the
// names given with field=.
func (m Message) Selects(name string) bool {
	if len(m.Selected) == 0 {
		return true
	}
	return slices.Contains(m.Selected, name)
}

// Copy returns a message with its own Values map. Use it to store or repeat messages.
func (m Message) Copy() Message {
	v := make(map[string]float64, len(m.Values))
	for k, x := range m.Values {
		v[k] = x
	}
	m.Values = v
	return m
}

// Module processes the readings of a device while its command is active, before
// the send rule of the gateway. The returned messages replace the reading;
// returning none drops it.
//
// State belongs in the struct, not in package variables: the program runs
// further instances of the module to find out what would have been sent without
// the attack.
type Module interface {
	Apply(m Message, strength float64) []Message
}

// Env is the environment of a Program.
type Env struct {
	Broker             string      // host:port of the MQTT broker
	TLS                *tls.Config // nil when the network is not encrypted
	Username, Password string      // credentials of the device; empty on an external machine
	Device             string      // name of the device or machine
	Topics             []string    // topics the device publishes to; empty on an external machine
	Strength           float64
	Log                func(format string, args ...any)
}

// Program runs until it returns or ctx ends.
type Program interface {
	Run(ctx context.Context, env Env) error
}

// Reading is the input of a Behaviour.
type Reading struct {
	Group  string
	Row    int
	Values map[string]float64
	Fields map[string]Field
}

// Outside reports whether a value is present and beyond its alarm limits.
func (r Reading) Outside(field string) bool {
	v, ok := r.Values[field]
	l := r.Fields[field].Limits
	return ok && l != [2]float64{} && (v < l[0] || v > l[1])
}

// Behaviour replaces the send rule of the gateway. It must be deterministic: the
// same readings always give the same results, without random numbers or a clock.
// Prefer decisions based on the reading itself (values, row). A behaviour with
// its own counter can remain out of step with the other instances after an
// attack, and all later messages are then labelled as affected.
type Behaviour interface {
	Send(r Reading) bool
}

var (
	modules    = map[string]func() Module{}
	programs   = map[string]func() Program{}
	behaviours = map[string]func() Behaviour{}
)

func RegisterModule(name string, new func() Module)       { add(modules, name, new) }
func RegisterProgram(name string, new func() Program)     { add(programs, name, new) }
func RegisterBehaviour(name string, new func() Behaviour) { add(behaviours, name, new) }

func NewModule(name string) (Module, bool)       { return get(modules, name) }
func NewProgram(name string) (Program, bool)     { return get(programs, name) }
func NewBehaviour(name string) (Behaviour, bool) { return get(behaviours, name) }

// Names returns the names of the registered modules, programs and behaviours.
func Names() (m, p, b []string) { return keys(modules), keys(programs), keys(behaviours) }

func add[T any](to map[string]func() T, name string, new func() T) {
	if _, taken := to[name]; taken || name == "" {
		panic("mqttweaver: name empty or registered twice: " + name)
	}
	to[name] = new
}

func get[T any](from map[string]func() T, name string) (v T, ok bool) {
	if new, found := from[name]; found {
		return new(), true
	}
	return v, false
}

func keys[T any](m map[string]func() T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
