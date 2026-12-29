# Five devices in one operating room

These are real measurements: ten minutes from an operation in [VitalDB](https://vitaldb.net), an open dataset of surgical patients. [The project](project.yaml) uses the [device templates](../../docs/devices.md) that come with MQTTWeaver. The devices did not speak MQTT in the hospital. The gateways, topics and addresses are assumptions.

The example comes with the program, so these commands work in any folder after [installing MQTTWeaver](../../README.md#install).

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

The plan also names the template fields that this operation has no data for.

| Device | Measures | Connected through |
|---|---|---|
| `monitor` | heart rate, blood pressure, oxygen saturation, temperature | ESP32 |
| `anesthesia` | breathing, gas and ventilator settings | ESP32 |
| `bis` | depth of anaesthesia | PC with VSCapture, a new WebSocket connection per message |
| `pump` | propofol and remifentanil infusion | ESP32 |
| `vigileo` | cardiac output | ESP32 |

## Change the blood pressure

Save this as `bias.yaml`:

```yaml
- { at: 30s, do: "run monitor bias strength=20 for=30s field=art_sbp,art_dbp,art_mbp" }
```

```sh
mqttweaver up operating-room --for 90s --scenario bias.yaml
```

The mean arterial pressure in `messages.csv`, with times rounded to seconds:

| Time | Published `art_mbp` | Original `art_mbp` | `attack` |
|---:|---:|---:|---:|
| 28 s | 81 | — | 0 |
| 30 s | 87 | 81 | 1 |
| 58 s | 87 | 81 | 1 |
| 60 s | 83 | — | 0 |

## Source and changes

The files in `data` come from case 3329 of the VitalDB open dataset ([doi:10.13026/czw8-9p62](https://doi.org/10.13026/czw8-9p62)), downloaded from [vitaldb.net](https://vitaldb.net) on 26 December 2026. They are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), not under the AGPL.

> Lee HC, Park Y, Yoon SB, Yang SM, Park D, Jung CW. VitalDB, a high-fidelity multi-parameter vital signs database in surgical patients. *Scientific Data* 9, 279 (2022). https://doi.org/10.1038/s41597-022-01411-5

Changes: 66 of the numeric tracks were selected, cut to the ten minutes from second 5183 of the recording, and their times count from the start of that window. The values are unchanged. VitalDB does not endorse this project.

VitalDB is de-identified. Its [data use agreement](https://vitaldb.net/dataset/) forbids any attempt to identify a person.
