<h1 align="center">MQTTWeaver</h1>

<p align="center"><strong>Turn recorded sensor readings into live MQTT traffic and labelled packet captures.</strong></p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#record-an-operating-room">First recording</a> ·
  <a href="#commands-and-attacks">Commands and attacks</a> ·
  <a href="docs/settings.md">Configuration</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/formats.md">File formats</a> ·
  <a href="CITATION.cff">Cite</a>
</p>

<p align="center">
  <a href="https://mqttweaver.abdullahzeynel.dev">Website and video</a> ·
  <a href="https://doi.org/10.5281/zenodo.25755595">doi:10.5281/zenodo.25755595</a>
</p>

MQTTWeaver replays CSV measurements through real MQTT 3.1.1 clients on an isolated Linux network. Each device runs in its own rootless Podman container with its own IP address, MAC address and connection to Eclipse Mosquitto.

Use it to evaluate an intrusion detector against known events. Introduce a fault or change a reading during replay, then compare what went over the wire with what the device would have sent without the intervention.

<p align="center">
  <img src="assets/terminal.png" width="860" alt="MQTTWeaver in a terminal: an ASCII spider, the commands next to it and the console prompt below">
</p>

## Install

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/AbdullahZeynel/mqttweaver/main/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/AbdullahZeynel/mqttweaver/main/install.ps1 | iex
```

The scripts put one program into your user folder and need no administrator rights. The archives are also on the [release page](https://github.com/AbdullahZeynel/mqttweaver/releases). To build it yourself with Go 1.27 or newer, clone the repository and run `go build -o bin/mqttweaver ./cmd/mqttweaver`.

| | Linux | Windows | macOS |
|---|---|---|---|
| Console, `plan`, `init`, `check`, `export`, `decrypt` | yes | yes | yes |
| `up`, `replay` and commands on a running network | yes | in WSL 2 | in a Linux virtual machine |

A recording uses Linux network namespaces, which Windows and macOS do not have. On Windows, open a WSL 2 terminal and install the Linux version there.

## Record an operating room

Type `mqttweaver` in any folder. The console opens, and commands need no program name there. They also work directly from the shell, as below.

```sh
mqttweaver plan operating-room --summary
```

```text
DEVICE      READINGS  SKIPPED  MESSAGES  PER MINUTE
monitor     300       0        300       30
anesthesia  172       0        172       17
bis         600       0        600       60
pump        836       0        836       84
vigileo     300       0        300       30

2208 messages in all.
```

The [included example](projects/operating-room) holds ten minutes from a real operation in the open [VitalDB](https://vitaldb.net) dataset: a patient monitor, an anaesthesia machine, a depth-of-anaesthesia monitor, an infusion pump and a cardiac output monitor. The readings are measured. The devices did not speak MQTT in the hospital, so gateways, topics and addresses are assumptions. Omit `--summary` to see the addresses and the first payloads.

To record it, install rootless [Podman](https://podman.io), `tcpdump`, `ethtool`, `iproute2` and `util-linux`, and run as your normal user. On first use Podman downloads the Mosquitto and Alpine images.

```sh
mqttweaver up operating-room --for 2m
```

At the end, MQTTWeaver shuts down the network, exports the packets and independently checks the recording against the source. A successful run ends with `checks: 9 passed, 0 failed, 0 not possible`. The run folder is created under `runs/` in the current folder.

| File | What to look for |
|---|---|
| `capture.pcap` | Packets on the network bridge |
| `messages.csv` | One row per MQTT packet, including payload, planned time, delay and labels |
| `devices/<name>/log.jsonl` | Readings sent or withheld and the reason |
| `check.json` | Results of the [nine checks](docs/formats.md#8-checks-mqttweaver-check-run) |
| `run.json`, `commands.jsonl`, `modules/` | Settings, recorded commands and a snapshot of the module code |

> [!WARNING]
> **Keep run folders private.** They can contain raw readings, absolute paths, passwords, broker keys and TLS session secrets. Review and redact any excerpts before sharing them.

## Dataset

[Gazi-MQTT-2026](https://huggingface.co/datasets/gazisiber/gazi-mqtt-2026) was recorded with MQTTWeaver 0.1.0: labelled traffic of three simulated hospital networks, 36 hours in all, with measurements from 282 operations in VitalDB ([doi:10.57967/hf/12862](https://doi.org/10.57967/hf/12862), CC BY 4.0).

## Commands and attacks

Commands act on a running network. Start a recording, then enter them in a second terminal.

```sh
mqttweaver ps
mqttweaver set bis every=500ms for=10s
mqttweaver run monitor bias strength=20 for=30s field=art_mbp
mqttweaver cut pump for=8s
```

`set` changes how often the depth-of-anaesthesia monitor publishes, `run` starts a module on the patient monitor and `cut` disconnects the pump from the network. `pause`, `resume` and `stop` are described in the [command reference](docs/settings.md#commands).

MQTTWeaver comes with these modules and programs. `mqttweaver modules` also lists their variants and two examples.

| Name | Effect |
|---|---|
| `bias`, `bias-slow` | shifts readings, at once or gradually |
| `false-value` | replaces readings with false ones |
| `stale-replay` | sends earlier readings again |
| `drop`, `delay` | withholds messages or sends them late |
| `publish-flood` | floods a topic |
| `false-publish` | publishes on another device's topic |
| `password-guess` | tries passwords at the broker |

Modules that change values accept `field=art_sbp,art_mbp` to limit the change to those fields.

To repeat an experiment, write the commands to a file and pass it with `--scenario`, or save it as `scenario.yaml` in the project folder. This one is `bias.yaml`:

```yaml
- { at: 30s, do: "run monitor bias strength=20 for=30s field=art_sbp,art_dbp,art_mbp" }
```

## How labels work

With the scenario above, `mqttweaver up operating-room --for 90s --scenario bias.yaml` raises the blood pressure readings for thirty seconds. This is the mean arterial pressure in `messages.csv`, with times rounded to seconds.

| Time | Published `art_mbp` | Original `art_mbp` | `attack` |
|---:|---:|---:|---:|
| 28 s | 81 | — | 0 |
| 30 s | 87 | 81 | 1 |
| 58 s | 87 | 81 | 1 |
| 60 s | 83 | — | 0 |

The `original` column records the baseline payload when it differs. A reading that would have gone out unchanged during the same time window can keep its normal label.

- **`attack`** marks direct changes, delays, repeated or additional messages attributed to an attack.
- **`affected`** marks indirect effects, such as a message that arrives late after the intervention.
- **`fault`** marks effects attributed to a fault, such as a cut connection or a paused device.

Commands accept `as=normal`, `as=fault` or `as=attack`. See the [labelling rules](docs/formats.md#7-messagescsv) for precedence and the handling of subscriber copies.

## Use your own data

```sh
mqttweaver init warehouse.csv warehouse
mqttweaver plan warehouse --summary
```

Review the generated YAML before recording. Check timestamps, field names, units and missing values. The input can have a row per instant, a row per measurement, or a file per sensor.

A module is a Go file. `mqttweaver modules` prints the folder it belongs in, and the next `up` compiles it into the program, which needs Go 1.27. This one lowers a body temperature called `bt`:

```go
package modules

import "github.com/AbdullahZeynel/mqttweaver/device"

func init() {
	device.RegisterModule("cool-down", func() device.Module { return CoolDown{} })
}

type CoolDown struct{}

func (CoolDown) Apply(m device.Message, strength float64) []device.Message {
	if v, ok := m.Original["bt"]; ok {
		m.Values["bt"] = v - strength
	}
	return []device.Message{m}
}
```

In the operating room, the patient monitor has such a field: `mqttweaver run monitor cool-down strength=2 for=10s`.

| To do this | Start here |
|---|---|
| Map CSV columns to devices and topics | [Operating room project](projects/operating-room/project.yaml) · [Project settings](docs/settings.md) |
| Choose payload format, QoS and connection behaviour | [Device and gateway templates](docs/devices.md) |
| Schedule events or write a module in Go | [Scenarios](docs/settings.md#scenarioyaml) · [Module API](modules/README.md) |
| Understand the network and independent verifier | [Architecture](docs/architecture.md) · [File formats](docs/formats.md) |

## Command line

In the console, Tab completes commands and paths, the arrow keys bring back earlier lines, Ctrl+C ends a running command and `exit` leaves. `mqttweaver help` lists every command and `mqttweaver --version` prints the version stored in a run.

- `NO_COLOR=1` disables terminal colours. `MQTTWEAVER_NO_BANNER=1` skips the artwork and headings. Redirected output stays plain.
- `up --record encrypted` records TLS traffic. `decrypt <run>` writes `capture-plain.pcap` using the recorded session keys. Choose `--record both` for both files automatically.
- `replay <run>` reuses the saved settings and commands. It compiles the current modules and warns about changes to recorded files. Keep the original data available.

## Research limits

- **MQTT 3.1.1 and rootless Podman on Linux** are supported. Containers share the host kernel. Per-device TCP settings reproduce only part of a physical device's network behaviour.
- Measurements follow the recording. A simulated switch cannot change the temperature already recorded in a CSV. Templates distinguish [observed properties from assumptions](docs/devices.md#measured-and-assumed).
- A busy host can delay messages. Check the timing report before using a run. Manual traffic from `mqttweaver shell` cannot be labelled reliably and can fail verification.
- Use an isolated lab you control. Only compile modules you trust, and use attack code only on systems you own or have permission to test. The build and the module code run with your user account's privileges. File formats may change.

## Contributing

Run `go test ./...` for the standard tests. When available, `tshark` provides an extra check on packet decoding. The optional live tests start Podman networks.

```sh
MQTTWEAVER_LIVE=1 go test ./internal/run ./internal/engine -run Live
```

See [Contributing](CONTRIBUTING.md) for bug reports and template provenance and [CITATION.cff](CITATION.cff) for research attribution.

## Licence

Copyright (C) 2026 Abdullah Zainel. Released under the [GNU Affero General Public License](LICENSE), version 3 or later.

The [device templates](library/devices) were derived from [VitalDB](https://vitaldb.net) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). See [attribution](docs/devices.md#attribution). The [operating room example](projects/operating-room) contains ten minutes of one VitalDB case, also under CC BY 4.0.

MQTT is a trademark of OASIS. This project is not affiliated with OASIS, Eclipse Mosquitto or the manufacturers of the devices named here.
