// SPDX-License-Identifier: AGPL-3.0-or-later

package modules

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

// passwordGuessSuccess switches to the valid password after this many failures.
const passwordGuessSuccess = 20

func init() {
	device.RegisterProgram("password-guess", func() device.Program { return passwordGuess{} })
	device.RegisterProgram("password-guess-success", func() device.Program { return passwordGuess{succeeds: true} })
}

// passwordGuess opens one fresh MQTT connection per tick with a wrong password;
// strength is attempts per second and for= sets the duration. The default
// program always fails. password-guess-success switches to env.Username and
// env.Password after 20 failures when valid credentials exist. It never publishes.
type passwordGuess struct{ succeeds bool }

func (p passwordGuess) Run(ctx context.Context, env device.Env) error {
	period, err := guessPeriod(env.Strength)
	if err != nil {
		return err
	}
	scheme := "tcp://"
	if env.TLS != nil {
		scheme = "ssl://"
	}
	opts := mqtt.NewClientOptions().AddBroker(scheme + env.Broker).SetTLSConfig(env.TLS).
		SetAutoReconnect(false).SetConnectTimeout(2 * time.Second)
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			user, pass := guessCredentials(env, n, p.succeeds)
			n++
			opts.SetClientID(fmt.Sprintf("%s-guess-%d", env.Device, n)).SetUsername(user).SetPassword(pass)
			c := mqtt.NewClient(opts)
			t := c.Connect()
			if t.WaitTimeout(2*time.Second) && t.Error() == nil {
				c.Disconnect(50)
			} else {
				c.Disconnect(0)
			}
		}
	}
}

func guessPeriod(strength float64) (time.Duration, error) {
	if strength <= 0 || math.IsNaN(strength) || math.IsInf(strength, 0) {
		return 0, errors.New("password-guess: strength must be a finite number greater than zero (attempts/s)")
	}
	period := time.Duration(float64(time.Second) / strength)
	if period <= 0 {
		return 0, errors.New("password-guess: rate too high")
	}
	return period, nil
}

// guessCredentials returns the login for attempt n. A missing username uses
// env.Device; a missing password always tries a wrong one.
func guessCredentials(env device.Env, n int, succeeds bool) (string, string) {
	user, pass := env.Username, env.Password
	if user == "" {
		user = env.Device
	}
	if pass == "" {
		return user, "wrong"
	}
	if succeeds && n >= passwordGuessSuccess {
		return user, pass
	}
	return user, pass + "-wrong"
}
