# Writing modules

Put a `.go` file into this folder. The next `mqttweaver up` compiles it into the program. The interfaces are defined in package [`device`](../device/device.go):

| Kind | Purpose | Registered with |
|---|---|---|
| Module | changes, delays, drops or repeats the readings of a device | `device.RegisterModule` |
| Program | produces traffic of its own, on a device or on an external machine | `device.RegisterProgram` |
| Behaviour | selects the readings that a device sends | `device.RegisterBehaviour` |

## Modules

```go
package modules

import "github.com/AbdullahZeynel/mqttweaver/device"

func init() {
	device.RegisterModule("my-module", func() device.Module { return &MyModule{} })
}

type MyModule struct{ count int }

func (x *MyModule) Apply(m device.Message, strength float64) []device.Message {
	x.count++
	for name := range m.Values {
		if !m.Selects(name) {
			continue
		}
		m.Values[name] += strength
	}
	return []device.Message{m}
}
```

While the command is active, `Apply` is called once for every reading of the device. It receives:

| Field | Content |
|---|---|
| `m.Device`, `m.Group` | name of the device and of the message group |
| `m.Row` | number of the reading in the recording |
| `m.Time` | time since the start of the run |
| `m.Original` | the recorded values; changing them has no effect |
| `m.Values` | the values that will be sent |
| `m.Fields["temp"].Usual` | usual range of the sensor, `[2]float64{low, high}`; both 0 if unknown |
| `m.Fields["temp"].Decimals`, `.Unit`, `.Limits` | decimals (`nil` if unknown), unit, alarm limits |
| `m.Delay` | how long the message is held back |
| `m.Selected` | fields named with `field=temp,hum` on the run command; empty means all fields |
| `m.Selects("temp")` | true when the field may be changed: no `field=` was given, or it names `temp` |

The returned messages are sent instead of the reading:

| Purpose | Code |
|---|---|
| change a value | `m.Values["temp"] = 20` |
| omit a field | `delete(m.Values, "temp")` |
| drop the message | `return nil` |
| delay it by 3 seconds | `m.Delay = 3 * time.Second` |
| send it twice | `return []device.Message{m, m.Copy()}` |
| send an earlier reading | keep a `device.Message` in the struct, stored with `m.Copy()` |

Rules:

1. Keep state in the struct, not in package variables. The program runs further instances of the module to determine the labels.
2. Do not rely on field names, because not every device has a `temp`. Test with `if v, ok := m.Values["temp"]; ok { … }`, or iterate over `m.Values`.
3. Scale changes with `strength` and `Usual` where the template gives a usual range. 20 % of the range suits every sensor, 5 degrees does not.
4. `Apply` has to return within half a second, with at most 1,000 messages per reading.
5. Modules that change values must change only selected fields, so `run … field=temp` leaves the other readings alone. Check `m.Selects(name)` in every loop that writes `m.Values`: `if !m.Selects(name) { continue }`. Without `field=`, every field is selected.

If a module panics, the reading is sent unchanged. A module that does not return in time is switched off for the rest of the command, and of more than 1,000 messages only the first 1,000 are used. All three cases are logged.

Changed values are rounded to the resolution of the device. Modules cannot set labels; the program derives them from the messages.

## Programs

```go
package modules

import (
	"context"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/AbdullahZeynel/mqttweaver/device"
)

func init() {
	device.RegisterProgram("my-program", func() device.Program { return MyProgram{} })
}

type MyProgram struct{}

func (MyProgram) Run(ctx context.Context, env device.Env) error {
	scheme := "tcp://"
	if env.TLS != nil {
		scheme = "ssl://"
	}
	c := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(scheme + env.Broker).SetTLSConfig(env.TLS).
		SetClientID(env.Device + "-extra").SetUsername(env.Username).SetPassword(env.Password))
	if t := c.Connect(); t.Wait() && t.Error() != nil {
		return t.Error()
	}
	defer c.Disconnect(100)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
			c.Publish("greeting", 0, false, "hello").Wait()
		}
	}
}
```

The context ends when the command does. `env.Topics` lists the topics the device publishes to, and `env.Strength` is the strength given in the command.

On an external machine (`machines:` in the project), user name, password and topics are empty. By default the broker asks for a password and rejects the connection; the attempt is recorded.

## Behaviours

If a device template contains `behaviour: alarm-mode`, this code replaces the send rule of the gateway:

```go
package modules

import "github.com/AbdullahZeynel/mqttweaver/device"

func init() {
	device.RegisterBehaviour("alarm-mode", func() device.Behaviour { return AlarmMode{} })
}

// AlarmMode sends every reading outside the alarm limits, and otherwise one in twelve.
type AlarmMode struct{}

func (AlarmMode) Send(r device.Reading) bool { return r.Outside("temp") || r.Row%12 == 0 }
```

A behaviour can only select recorded readings. It must be deterministic: no random numbers and no clock.

## Trying a module

```bash
bin/mqttweaver modules                          # compiles this folder and lists its contents and its path
bin/mqttweaver up projects/operating-room --for 1m
```

While it is recording, from a second terminal:

```bash
bin/mqttweaver run monitor my-module strength=2 for=20s
```

Afterwards `messages.csv` contains the original value (`original`) next to the value that was sent (`payload`), and `attack` is 1 for the changed messages.
