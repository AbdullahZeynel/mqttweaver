# Settings

All files are YAML. Unknown settings are errors. Durations are written as `20ms`, `5s`, `10m` or `1h30m`; a plain number means seconds.

## `project.yaml`

Only `data` and `devices` are required.

```yaml
name: store                       # default: name of the folder; lower-case letters, digits and - _ .

data:
  dir: ../data                    # default: the folder of the project
  layout: rows                    # rows (default), long or files; see below
  file: store.csv                 # rows, long
  delimiter: ","
  time:
    column: time                  # rows, long
    unit: s                       # s (default), ms, us or date
    format: "02.01.2006 15:04:05" # only with unit: date
    merge: 15ms                   # values this close together form one reading; default 15 ms for files, else 0
  sensor: sensor                  # long: column with the name of the field
  value: value                    # long: column with the value
  missing: ["-200", "n/a"]        # markers for missing values; not sent, but counted
  from: 1h                        # use part of the data: time after the first reading, or a time in the data
  to: 2h

devices: [ … ]                    # see below
listeners:
  - { name: panel, topics: ["store/#"], qos: 1 }   # default qos: 1; the topics of one listener must not overlap
machines:
  - { name: guest }               # external machine; joins the network only while a command runs on it

record: plain                     # plain (default), encrypted, or both
speed: 1                          # 60 replays the data 60 times as fast
seed: 1                           # determines MAC addresses, client names, timer phases and connection times
start: { spread: 5s }             # devices connect one after another within this time
network: { subnet: 10.77.0.0/24 }
broker:
  image: docker.io/library/eclipse-mosquitto:2.1.2-alpine   # encrypted recordings need 2.1 or newer
  login: password                 # password (default) or none
  acl: open                       # open (default), or own-topic: devices may only publish to their own topics
```

`format` is a [Go time layout](https://pkg.go.dev/time#pkg-constants), the date 2 January 2006, 15:04:05 written in the format of the data. `2026-03-05 08:00:00` has the layout `2006-01-02 15:04:05`, and `05.03.2026 08:00` has `02.01.2006 15:04`. Dates without a time zone are read as UTC.

The layouts of the data:

| `layout` | Format |
|---|---|
| `rows` | `time,temperature,humidity`: one row per moment, one column per field |
| `long` | `time,sensor,value`: one row per measurement |
| `files` | one file per field: time in the first column, value in the second; may be compressed (`.gz`) |

### Devices

```yaml
- name: store-1
  kind: store-sensor              # device template, from library/devices of the project or of the tool
  via: esp32-pubsubclient         # gateway template, from library/gateways; omit it if the device speaks MQTT itself
  topic: store/1
  from: { temp: temperature_1, hum: humidity_1 }   # field of the template: column, field name or file
  names: { temp: t }              # use another key in the payload
  where: { station: north }       # only rows with this value
  shift: { hum: -0.4s }           # clock correction per field; "*" for all fields
  link: { delay: 50ms, jitter: 5ms, loss: 0.5, rate: 1mbit }   # network quality; loss in percent
  override: { send: { every: 30s }, qos: { value: 1 } }        # any gateway setting, for this device only
  ip: 10.77.0.50                  # ip and mac are assigned automatically if omitted
  mac: "02:00:00:00:00:50"
```

`from` can also be a pattern that applies to all fields: `from: "Primus__{FIELD}.csv.gz"`. `{field}` is the name of the field as written in the template, `{FIELD}` the same in capitals. Fields that a pattern does not find are left out and reported. Names given one by one must exist.

`each` creates one device per distinct value of a column:

```yaml
- each: station
  name: "store-{station}"
  kind: store-sensor
  topic: "store/{station}"
  from: { temp: temperature }
```

## Device template: `library/devices/<name>.yaml`

```yaml
device: Store sensor, model X     # description

# All fields in one message:
sensors:
  temp: { unit: C, decimals: 1, usual: [18, 24], limits: [2, 8], missing: ["-1"] }
  hum:  { unit: "%", decimals: 0 }

# Or several messages with their own fields (use either sensors or messages):
messages:
  measured: { within: 150ms, fields: { temp: { unit: C, decimals: 1 } } }
  settings: { fields: { set_temp: { unit: C, decimals: 1 } } }

no_value: { how: zero, field: temp }        # temp 0 means "no value"; or: { how: code, codes: [-1, 9999] }
speaks:   { protocol: modbus, port: RS-485, starts: when-asked }   # protocol is compared with reads of the gateway
behaviour: alarm-mode                       # send logic written in Go, see modules/README.md
```

| Field setting | Meaning |
|---|---|
| `unit` | shown to modules |
| `decimals` | resolution of the device; removes rounding errors of the recording and rounds changed values |
| `usual` | usual range; modules can scale their strength with it |
| `limits` | alarm limits, for modules and behaviours |
| `missing` | texts or numbers that mean "no value" in this field only |

`within` is the largest distance between the time stamps of one reading. For a device that speaks MQTT itself, the template can also contain all gateway settings.

`rhythm`, `gaps`, `refresh`, `starts_late`, `extra`, `commands`, `changes`, `after` and `note` are documentation and have no effect. `source:` can be added to any block except a single field, to state where its settings come from; the included templates use `data`, `manual`, `driver`, `guide` and `assumed` (see [devices.md](devices.md#measured-and-assumed)).

## Gateway template: `library/gateways/<name>.yaml`

The values shown are the defaults, except for `network`: it has none, and settings that are left out keep the values of the Linux kernel.

```yaml
gateway: Name of the gateway
reads: [any]                      # protocols it can read; any = a program written for the device

send:
  when: every-reading             # or on-change; or every: 30s instead of when
  min_change: 0                   # on-change: smallest difference that counts as a change
  merge: false                    # with every: all messages of the device in one
  split: ""                       # field = one message per field; needs {field} in topic_form
  as: json                        # json, number (needs split: field) or template
  template: ""                    # as: template, for example '{"T":{temp},"H":{hum}}'
  item: ""                        # text per field, inserted by {items} in the template
  missing: null                   # text for a field without a value; null = omit the field

topic_form: { pattern: "{topic}" }          # {topic} {message} {device} {field}
mqtt:       { keepalive: 60s, retain: false, clean_session: true, connection: persistent }   # or per-message
qos:        { value: 0 }                    # 0, 1 or 2
status:     { enabled: false, topic: "{topic}/LWT", online: online, offline: offline, qos: 0, retain: true }
reconnect:  { retry: 5s }
buffer:     { seconds: 0 }                  # how long messages are kept while offline; a number or unlimited
transport:  { value: tcp }                  # or websocket
client:     { id: "{device}" }              # {device} {topic} {mac} {random} {guid}
network:    { mac_prefix: "24:0A:C4", ttl: 64, mss: 1436, window: 5760, timestamps: false, sack: true, window_scaling: false }
```

The placeholders of `template` and `item` are listed in [formats.md](formats.md#3-from-readings-to-messages).

## `scenario.yaml`

A list of commands in the order of their time. The file is used if it is in the project folder, or with `--scenario file.yaml`. `at` is counted from the start of the recording.

```yaml
- { at: 2m,  do: "run store-1 example-shift strength=5 for=1m" }
- { at: 5m,  do: "cut store-2 for=30s", why: "somebody trips over the cable" }
```

Steps are given 20 ms early. A reading at exactly 2:00 is therefore affected by the first step above, and a reading at 3:00 is not.

## Commands

| Command | Effect | Default class |
|---|---|---|
| `set <device> every=20ms [for=10s]` | sends the newest reading at this rate, repeating it if there is no new one | normal |
| `run <device> <module or program> [strength=5] [for=6m] [field=temp,hum]` | runs a module or program on the device | attack |
| `pause <device> [for=1m]`, `resume <device>` | the device stays connected but sends nothing | fault |
| `cut <device> for=30s` | disconnects the device from the network | fault |
| `stop <device> [module or program]` | ends one module or program, or everything on the device except a `cut` | |

`as=attack`, `as=fault` or `as=normal` changes the class. Without `for=`, a command lasts until `stop`, `resume` or the end of the run; `cut` requires it. `strength` is 1 if it is not given. `field=` limits a module that changes values to the named fields, comma separates several; without it every field is seen. If several networks are running, select one with `--run <name>`.
