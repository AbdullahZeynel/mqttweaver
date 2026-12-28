// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterProgram("false-publish", func() device.Program { return &falsePublish{} })
}

// falsePublish connects with the device credentials, subscribes to "#" to learn
// another device's topic (with an open ACL), and publishes that device's
// observed message format to the first non-retained foreign topic at strength
// messages per second until ctx ends. It ignores its own topics, $SYS, retained
// status messages and empty payloads, and waits for a non-empty payload before
// publishing.
type falsePublish struct {
	mu      sync.Mutex
	target  string
	capture payloadCapture
}

func (s *falsePublish) Run(ctx context.Context, env device.Env) error {
	period, err := falsePublishPeriod(env.Strength)
	if err != nil {
		return err
	}
	scheme := "tcp://"
	if env.TLS != nil {
		scheme = "ssl://"
	}
	opts := mqtt.NewClientOptions().AddBroker(scheme + env.Broker).SetTLSConfig(env.TLS).
		SetClientID(env.Device + "-false").SetUsername(env.Username).SetPassword(env.Password).
		SetAutoReconnect(false).SetConnectTimeout(5 * time.Second)
	c := mqtt.NewClient(opts)
	t := c.Connect()
	if !t.WaitTimeout(5 * time.Second) {
		return errors.New("false-publish: broker connection timed out")
	}
	if err := t.Error(); err != nil {
		return err
	}
	defer c.Disconnect(250)

	own := make(map[string]bool, len(env.Topics))
	for _, topic := range env.Topics {
		own[topic] = true
	}
	cb := func(_ mqtt.Client, msg mqtt.Message) {
		// Retained messages are usually status or LWT topics; prefer live data.
		if msg.Retained() || !falsePublishCandidate(msg.Topic(), own) || len(msg.Payload()) == 0 {
			return
		}
		s.mu.Lock()
		if s.target == "" && s.capture.offer(msg.Payload(), msg.Qos()) {
			s.target = msg.Topic()
		}
		s.mu.Unlock()
	}
	// QoS 2 keeps the QoS of the other device's publish when the callback runs.
	sub := c.Subscribe("#", 2, cb)
	if !sub.WaitTimeout(5 * time.Second) {
		return errors.New("false-publish: subscription timed out")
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
			s.mu.Lock()
			target := s.target
			payload, qos, ok := s.capture.snapshot()
			s.mu.Unlock()
			if target == "" || !ok {
				continue
			}
			c.Publish(target, qos, false, payload).Wait()
		}
	}
}

func falsePublishCandidate(topic string, own map[string]bool) bool {
	return topic != "" && !own[topic] && !strings.HasPrefix(topic, "$")
}

func falsePublishPeriod(strength float64) (time.Duration, error) {
	if strength <= 0 || math.IsNaN(strength) || math.IsInf(strength, 0) {
		return 0, errors.New("false-publish: strength must be a finite number greater than zero (messages/s)")
	}
	period := time.Duration(float64(time.Second) / strength)
	if period <= 0 {
		return 0, errors.New("false-publish: rate too high")
	}
	return period, nil
}
