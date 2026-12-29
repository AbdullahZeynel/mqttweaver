# Architecture

A project file maps the columns of a dataset to device and gateway templates. `mqttweaver up` resolves these files into `run.json`, starts the broker, the listeners and one container per device, and records the traffic on the bridge. After the run it writes `messages.csv` from the capture and the device logs, and checks the recording.

```
sensor data ──► project.yaml ──► mqttweaver up
                                    │
        ┌───────────────────────────┼──────────────────────────┐
        ▼                           ▼                          ▼
   device container  …  device container               external machine
        └───────────────┬───────────┴──────────────────────────┘
                        ▼
                  MQTT broker ──► listeners
                        │
              tcpdump on the bridge ──► capture.pcap + logs ──► messages.csv ──► check
```

## Packages

| Path | Purpose |
|---|---|
| `cmd/mqttweaver` | command line |
| `device` | API for modules, programs and behaviours |
| `library/devices`, `library/gateways` | included templates |
| `modules` | user code, compiled into the program |
| `embed.go` | carries the source folder inside the program, so that an installed copy needs no checkout |
| `projects/<name>` | one folder per dataset: data, `project.yaml`, optionally `scenario.yaml` and its own `library/` |
| `internal/platform` | the system calls of a recording, with stand-ins outside Linux |
| `internal/config` | templates and projects, resolved into `run.json` |
| `internal/source` | reads the data and groups it into readings |
| `internal/gate` | send rule of a gateway: which readings become messages, and their payload |
| `internal/agent` | runs inside the containers: player, MQTT connection, listener |
| `internal/engine` | Podman, veth settings, tcpdump |
| `internal/run` | starts a run, executes commands, cleans up |
| `internal/pcap` | reads captures, decrypts TLS 1.3, writes the plain copy |
| `internal/export` | writes `messages.csv` and the labels |
| `internal/check` | checks a recording; shares no code with the packages above |
| `internal/learn` | `mqttweaver init` |

## Templates

A device template describes what a device measures: its fields, which of them arrive together, and how it marks a missing value. A gateway template describes how readings are sent: send rule, payload, QoS, keepalive, reconnecting and TCP options. A project combines them with `kind:` and `via:`. A device that speaks MQTT itself has both parts in one file and needs no `via`:

```yaml
device: Soil moisture sensors
sensors: { bed1: { unit: "%", decimals: 1 }, bed2: { unit: "%", decimals: 1 } }
send: { when: on-change, as: number, split: field }     # one topic per sensor, sent when the value changes
topic_form: { pattern: "{topic}/{field}" }
```

`plan` prints a warning if the gateway cannot read the protocol of the device. Unknown settings are errors.

A device that needs its own send logic, for example a higher rate beyond an alarm limit, sets `behaviour: <name>`. The name refers to Go code registered with `device.RegisterBehaviour`. A behaviour selects the readings that are sent and cannot create new ones.

## Inside a device container

1. The device streams its own readings from `source.jsonl`.
2. Each reading is released at its planned time. All times are counted from the common start, so delays do not add up.
3. Active modules process the reading. They run before the send rule of the gateway, as if the sensor had measured something else.
4. The send rule decides whether the reading becomes a message, and formats the payload.
5. The MQTT client publishes the message, with the connection settings of the gateway.

Three twins process the same readings next to the real gateway: one without any commands, one with the `normal` commands, and one with the `normal` and `fault` commands. A message that the twin without attacks sends as well was not caused by an attack. The labels are derived from this comparison.

Commands arrive through a Unix socket mounted into the container, so they do not appear in the capture. `log.jsonl` records every message that was sent or withheld, its planned time and the reason.

## Network

The network is a Podman bridge without a route to the outside. IP addresses are assigned in order; MAC addresses are derived from the seed of the project. `link:` settings are applied with `tc netem`, and `cut` takes down the host end of a device's veth pair.

During a run, the computer does not go to sleep on its own (`systemd-inhibit`); the screen can still turn off. Closing the lid of a laptop suspends it as usual, and that ruins the recording. A run that was started over SSH ends when you log out, unless you enable lingering (`loginctl enable-linger`): systemd removes the runtime folder, which holds the control sockets.

A busy disk can block a write for some hundred milliseconds. So that this does not delay messages, devices write their logs in the background, and the log and the TLS keys of the broker stay in the runtime folder (`$XDG_RUNTIME_DIR`) until the end of the run.

Two defaults are changed because they would be visible in a capture. The MTU is set to 1,500 bytes; rootless Podman uses 65,520. Hardware offloading is switched off; otherwise tcpdump records segments of up to 8 KB that never exist on a real cable.

## Check

`internal/check` reads the source data and the capture, rebuilds the expected messages and labels from the rules in [formats.md](formats.md), and compares them with the recording. It was written separately from the player and shares no code with it, so an error in the player is not repeated in the check. `up` runs it at the end of every recording. If several networks end at the same time, they are exported and checked one after another, to save memory.

## Long runs

A device needs about 15 MB of memory, no matter how long the run is. Measured with a simulated run of 12 hours with 36 devices, two listeners, 3.4 million messages, 560 commands and 3,500 encrypted connections:

| | Time | Memory |
|---|---|---|
| Reading the data at the start | 15 s | 1.3 GB |
| `export` | 42 s | 50 MB |
| `decrypt` | 14 s | 260 MB |
| `check` | 77 s | 2.1 GB |

The run folder of this run takes up 6.5 GB, and the decrypted capture another 2.1 GB. `internal/run/scale_test.go` repeats the measurement.

## Design decisions

- Devices are containers rather than goroutines of one process, because each needs its own address and TCP connections.
- All devices use the same image. Their differences are in the templates, and a new sensor needs no Dockerfile.
- Modules are compiled into the program instead of being loaded at run time. Go plugins must be built with exactly the same toolchain and dependencies as the program that loads them.
