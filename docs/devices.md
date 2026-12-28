# Included devices

The six templates in `library/devices` describe operating-room devices recorded in the open VitalDB dataset.

| Template | Device | One reading every | Messages | New values, on average, every |
|---|---|---|---|---|
| `covidien-bis-vista` | Covidien BIS Vista, depth of anaesthesia | 1 s | one | 1 s (signal quality 4 s, suppression ratio 11 min) |
| `fresenius-orchestra` | Fresenius Kabi Orchestra, infusion pumps | 1 s, plus two extra readings every 10 s for each drug that has a target | one | volume 1 s, rate 12–13 s, target 12–20 min |
| `ge-solar-8000m` | GE Solar 8000M, patient monitor | 2 s | one, up to 27 fields | arterial pressure 3–4 s, heart rate 7 s, temperature 77 s, cuff about 21 min |
| `drager-primus` | Dräger Primus, anaesthesia machine | about 7 s (6.45–7.62) | two: 19 measurements, then 8 settings 0.9 s later | most measurements 8–53 s, the others 2 min or more; settings fewer than five times per operation |
| `edwards-ev1000` | Edwards EV1000, cardiac output | 2 s | one | 22–45 s |
| `edwards-vigileo` | Edwards Vigileo, cardiac output | 2 s | one | 30–42 s |

They were derived from 40 recordings of operations. Of these, 35 include infusion pumps, 9 a Vigileo and 8 an EV1000.

Two properties of VitalDB affect projects that use it:

- The tracks `BT`, `SET_FIO2` and those of the pumps have a clock offset that is constant within a recording, between 0 and 1 s. `shift` corrects it.
- The fields of one reading can have time stamps up to 150 ms apart, 700 ms for the settings of the Primus. `within` groups them.

## Measured and assumed

Measured: intervals, fields that arrive together, decimals and usual ranges. The representation of missing values comes from the data or the manual; for three devices it is unknown.

Assumed: the behaviour on an MQTT network. None of these devices speaks MQTT; they were recorded over serial cables. An open-source program, [VSCaptureBISV](https://github.com/xeonfusion/VSCaptureBISV), publishes the BIS monitor to MQTT, and `vscapture-pc` follows its code. For the other five devices the same settings are assumed.

The templates state the origin of their settings in `source:`: `data` (measured in the recordings), `manual` (manual of the manufacturer), `driver` (open-source software for the device), `guide` (set-up guide of VitalDB) or `assumed`.

## Gateways

| Template | Reads | Behaviour | Based on |
|---|---|---|---|
| `vscapture-pc` | any device (program on a PC) | every reading; values as text in a list; a new WebSocket connection per message; QoS 1, retained | source code; confirmed for the BIS monitor only |
| `esp32-pubsubclient` | any device (firmware written for it) | every reading; flat JSON; persistent connection; QoS 0; keepalive 15 s | an article on a blood pressure monitor and the defaults of the library |
| `openmqttgateway-esp32` | devices that print JSON lines | forwards each line unchanged | source code |
| `moxa-mgate` | Modbus | sends when a value changes | manual |

## Attribution

The numbers in `library/devices` were computed from VitalDB and are not part of the original dataset. The only VitalDB recording in this repository is the ten-minute excerpt in [projects/operating-room](../projects/operating-room/README.md).

> Lee HC, Park Y, Yoon SB, Yang SM, Park D, Jung CW. VitalDB, a high-fidelity multi-parameter vital signs database in surgical patients. *Scientific Data* 9, 279 (2022). https://doi.org/10.1038/s41597-022-01411-5

Licence of the dataset: [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/).

Product names belong to their owners and are used only to identify the devices.
