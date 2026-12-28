// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"errors"
	"math"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterProgram("publish-flood", func() device.Program { return publishFlood{} })
}

// publishFlood opens its own connection with the device credentials and
// publishes the device's observed message format on the device's first topic at
// strength messages per second until ctx ends. It waits for a non-empty message
// from the device on that topic and repeats its payload and QoS. The duration
// comes from for=.
type publishFlood struct{}

func (publishFlood) Run(ctx context.Context, env device.Env) error {
	if len(env.Topics) == 0 {
		return errors.New("publish-flood: device has no topics")
	}
	period, err := floodPeriod(env.Strength)
	if err != nil {
		return err
	}
	scheme := "tcp://"
	if env.TLS != nil {
		scheme = "ssl://"
	}
	opts := mqtt.NewClientOptions().AddBroker(scheme + env.Broker).SetTLSConfig(env.TLS).
		SetClientID(env.Device + "-flood").SetUsername(env.Username).SetPassword(env.Password).
		SetAutoReconnect(false).SetConnectTimeout(5 * time.Second)
	c := mqtt.NewClient(opts)
	t := c.Connect()
	if !t.WaitTimeout(5 * time.Second) {
		return errors.New("publish-flood: broker connection timed out")
	}
	if err := t.Error(); err != nil {
		return err
	}
	defer c.Disconnect(100)

	topic := env.Topics[0]
	var capture payloadCapture
	cb := func(_ mqtt.Client, msg mqtt.Message) {
		capture.offer(msg.Payload(), msg.Qos())
	}
	// QoS 2 keeps the QoS of the device's own publish when the callback runs.
	sub := c.Subscribe(topic, 2, cb)
	if !sub.WaitTimeout(5 * time.Second) {
		return errors.New("publish-flood: subscription timed out")
	}
	if err := sub.Error(); err != nil {
		return err
	}

	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			payload, qos, ok := capture.snapshot()
			if !ok {
				continue // wait for a message in the device's own format
			}
			c.Publish(topic, qos, false, payload).Wait()
		}
	}
}

func floodPeriod(strength float64) (time.Duration, error) {
	if strength <= 0 || math.IsNaN(strength) || math.IsInf(strength, 0) {
		return 0, errors.New("publish-flood: strength must be a finite number greater than zero (messages/s)")
	}
	period := time.Duration(float64(time.Second) / strength)
	if period <= 0 {
		return 0, errors.New("publish-flood: rate too high")
	}
	return period, nil
}
