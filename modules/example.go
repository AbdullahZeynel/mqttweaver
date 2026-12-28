// SPDX-License-Identifier: AGPL-3.0-or-later

// Package modules contains user code. `mqttweaver up` compiles the .go files in
// this folder, and `mqttweaver run <device> <name>` starts a module or program.
package modules

import (
	"context"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterModule("example-shift", func() device.Module { return Shift{} })
	device.RegisterProgram("example-hello", func() device.Program { return Hello{} })
}

// Shift lowers every value by strength percent of its usual range, or by strength
// itself if the template gives no usual range.
type Shift struct{}

func (Shift) Apply(m device.Message, strength float64) []device.Message {
	for name := range m.Values {
		if !m.Selects(name) {
			continue
		}
		by := strength
		if u := m.Fields[name].Usual; u[1] > u[0] {
			by = strength / 100 * (u[1] - u[0])
		}
		m.Values[name] = m.Original[name] - by
	}
	return []device.Message{m}
}

// Hello opens its own connection and publishes one message.
type Hello struct{}

func (Hello) Run(ctx context.Context, env device.Env) error {
	scheme := "tcp://"
	if env.TLS != nil {
		scheme = "ssl://"
	}
	c := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(scheme + env.Broker).SetTLSConfig(env.TLS).
		SetClientID(env.Device + "-hello").SetUsername(env.Username).SetPassword(env.Password).SetAutoReconnect(false))
	if t := c.Connect(); t.Wait() && t.Error() != nil {
		return t.Error()
	}
	defer c.Disconnect(100)
	t := c.Publish("example/hello", 1, false, env.Device)
	t.Wait()
	env.Log("greeting sent")
	return t.Error()
}
