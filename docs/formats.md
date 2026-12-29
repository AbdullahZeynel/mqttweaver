# File formats and rules

This document specifies the files of a run and the rules by which messages and labels are derived from the data. The player (`internal/agent`, `internal/export`) and the check (`internal/check`) were each written from this specification and share no code. A change to a rule has to be made in both.

## 1. Time and numbers

- With `data.time.unit: date`, the time column is parsed with `data.time.format` (a Go time layout). Times without a zone are UTC.
- Times in files are integers in microseconds. `at_us` is wall-clock time (Unix). `t_us` is the time in the source minus the start of the window. `due_us = start_us + t_us / speed` is the time at which a message has to leave.
- `speed` scales only the time of the data. The timers of a gateway (`every: 5s`, keepalive) run in real time.
- Number format: let `v` be the source value, `d` the `decimals` of the field, and `s` the shortest text of `v` rounded to `d` decimals (`36.0` → `36`). `s` is used in three cases:
  - (a) `|s − v| ≤ |v|·1e-12`;
  - (b) `v` is the 32-bit equivalent of `s`: `|float32(s) − v| ≤ h`, where `h` is half a unit in the last place of the shortest text of `v` (36.29999924 in the source → `36.3`; 1234567.89 is kept, even with `d = 1`);
  - (c) `v` is a 32-bit number (`|float32(v) − v| ≤ h`), at most one step away from `float32(s)`, and `|v − s| ≤ 0.01·10⁻ᵈ` (a 36.1 that a calculation has moved by one step).

  In all other cases, and for fields without `decimals`, the text of the source is used unchanged. If that text is not a JSON number (`.5`, `+5.2`), the shortest decimal text of the same number is used. This removes floating-point artefacts of the recording software and changes no value. If the data contains an infinite number, the run does not start.

## 2. From the source to readings

A reading is what one message group of one device measured at one moment.

1. Layout (`data.layout`): `rows` (one row per moment, one column per field), `long` (each row has a field name and a value) or `files` (one file per field, time in the first column, value in the second, optionally `.gz`). With `rows` and `long`, a device column is selected with `where: {column: value}`.
2. Missing values: a value that is empty, `NaN`, or listed in `data.missing` or in `missing` of the field (same text after trimming, or same number) does not enter a reading. It is counted. Clock correction: `shift_us` of the field is added to the time when it is read; window, merging and `t_us` use the corrected time.
3. `no_value`: with `how: zero, field: bis`, a `bis` of 0 does not enter the reading and is counted. `how: code, codes: [...]` does the same for the listed numbers. Other values of `how` only document the device.
4. Merging: the fields of one reading can have time stamps a few milliseconds apart. The values of a group are processed in order of time; at the same time, in the order of the file (`long`) or of the fields in the template (`files`). A value joins the open reading if it is at most M later than the first value of that reading and the reading does not contain that field yet. Otherwise it starts a new reading. No value is dropped. M is `within` of the group, or `data.time.merge` if that is not set (default 15 ms for `files`, 0 for `long`). The time of a reading is the time of its last value, because a gateway sends once it has the whole answer. With `rows`, every row is a separate reading. Readings are sorted by time; at the same time, by the order of the groups in the template, then by the order in the file.
5. A reading without any value does not exist. The window applies to the time of the reading (`from ≤ time < to`) and never splits a reading. Skipped values are counted by their own times. Without `from`, the window begins at the earliest time of all fields used in the project.
6. Readings are numbered from 0 per device and group: `row`.

## 3. From readings to messages

| `send` | Rule |
|---|---|
| `when: every-reading` | one message per reading, at its time |
| `when: on-change` | sent when a field differs from the text that was sent last, or appears for the first time; the message contains all fields of the reading. With `min_change`, the difference must be at least that large |
| `every: 5s` | at `start_us + tick_phase_us + k·5s` (k = 0, 1, …; before `end_us`), the latest reading of each group that has a new one. With `merge: true`, one message with the latest reading of every group that has had one, provided that at least one group has a new one; `rows` names all groups in the message |

Order follows the planned time: all readings planned at or before T are processed before anything that is sent at T.

- Payload (`as`): `json` → `{"tv":412,"etco2":36}`, without spaces, fields in template order. Keys can be renamed with `names` in the project. Fields that the reading does not contain are omitted. `number` → the value alone. `template` → text with placeholders:
  - `{items}`: the text of `item` once per field, joined with `,`. In `item`: `{name}` (key), `{NAME}` (upper case), `{value}` (as in §1), `{fixed}` (with the decimals of the device: 92 → `92.0`), `{unit}`.
  - In `template`: `{items}`, `{json}`, `{<key>}`; in a message with a single field also `{value}`, `{fixed}`, `{name}`. The placeholder of a known field without a value is replaced by the text of `missing`, or `null`.
  - In both: `{device}`, `{topic}`, `{client}`, `{unix}`, `{unix_ms}`, `{now:FORMAT}` (a Go time layout; local time of the gateway when the message is created).
  - If `send.missing` is set, missing fields of the group are written too, in template order, with that text as their value (`"-"`). This also applies to `json`.
- `split: field`: every field becomes a separate message, and the rules above apply per field.
- Topic: `topic_form` of the gateway. `{topic}` is the topic in the project, `{message}` the group, `{device}` the device, `{field}` the key of the field.

## 4. Commands and modules

- Every command has a number (`event`) and a class (`as`): `attack`, `fault` or `normal`. Defaults: `run` → attack; `cut`, `pause` → fault; `set` → normal. `as=` overrides them.
- `run ... field=A,B` gives a module the named fields: `Message.Selected` holds them and `Message.Selects(name)` reports whether a field may be changed. Without `field=` every field is selected. Modules that change values must respect it.
- A module processes a reading before the rule of the gateway, as if the sensor had measured something else. The gateway then applies its rule. With `on-change`, a frozen value therefore results in silence, as it would with a real device.
- Attribution: three twins of the gateway process the same recording: one without commands, one with the `normal` commands, one with the `normal` and `fault` commands. A message (planned time, topic, values) that the twin without attacks sends as well is not an attack. Otherwise `event` names an `attack` command. `fault` and `normal` are separated in the same way. `event` is omitted only if all three twins send the message. Example: a device has been slowed down with `set every=1s`, and an attack makes it faster. A message that the slow device would not have sent is attributed to the attack, even if it would have been sent without any command.
- `set every=X` suspends the rule of the gateway. From the time of the command, the newest reading of each group is sent every X. A reading that arrived since the last beat is sent with its own planned time and `cause: tick`. If no group has a new reading, the group that was sent last is repeated with `cause: repeat`; the planned time is that of the beat. A reading that is replaced before its beat is `withheld` with `reason: set`. For a gateway with a timer (`every`), the timer message waits for the next beat. If its reading is still the newest one, it is sent with the planned time of the timer and `cause: tick`. If a newer reading has arrived since, it is `withheld` with `reason: set`, and the beat sends the newest reading with `cause: repeat` and the planned time of the beat. In a merged message, a newer reading of any group counts; with `split: field`, each field is treated separately.
- Overlapping `set` commands: the later one applies. If it has a duration, the earlier one continues afterwards. If it has none, it ends all earlier ones of the same or a higher class (`normal` < `fault` < `attack`).
- After-effects on later readings last at most one minute. After a command, the state of the gateway can differ for hours, for example with `min_change`, and a short attack would mark the rest of the day as affected. When a command has been over for 60 s and the device has sent something since, the twins take over the values that the real gateway sent last and the results of its modules. When the twin without commands does so, the log contains `rejoin`. For readings planned after its `due_us`, a change is determined against the values that were sent last according to the log before that line.
- A reading that a command changed is attributed to the command for as long as the device sends it, because the twins do not take over readings. The same applies if the newest reading of a group was lost because of the command, and an older one or none is sent in its place. With `merge: true` or `set every=X`, this can last for hours. It ends when the group has a new reading.
- Randomness: a module may use random numbers. For the same reading, the twins use the result of the real gateway. A `behaviour` must be deterministic; `mqttweaver plan` tests this and rejects it otherwise.
- A program is a separate process in the container of the device. On an external machine, it joins the network with its own address.
- `cut` takes down the host end of the device's veth pair. If the connection is lost during a cut or within five minutes after it, the loss is attributed to the cut. Commands are not sent over the network.

## 5. Run folder

```
runs/<project>-<YYYYMMDD-HHMMSS>/   (-2 is appended for a second run in the same second)
  run.json                     all settings, resolved (see below)
  project.yaml                 copy of the project file
  library/devices/*.yaml  library/gateways/*.yaml   copies of the templates used
  modules/*.go                 copies of the modules (go.mod keeps the Go tool from compiling them)
  devices/<name>/source.jsonl  the readings that the device replays
  devices/<name>/skipped.json  skipped values: {"field": {"missing": 12, "no_value": 3}}
  devices/<name>/log.jsonl     log of the device
  devices/<name>/settings.json settings of the container (internal)
  devices/<name>/crash.txt     output of the device process, only if it crashed
  listeners/<name>/log.jsonl   log of the listener
  machines/<name>/log.jsonl    log of an external machine
  commands.jsonl               commands given
  capture.pcap  capture.log    the capture, and the messages of tcpdump
  capture-plain.pcap           plain copy of an encrypted capture (`--record both`, or `mqttweaver decrypt`)
  keys.log                     TLS keys, only with an encrypted recording
  broker/  broker.log          configuration of the broker (mosquitto.conf, passwd, certificates) and its log
  messages.csv                 the labelled table (§7)
  check.json                   result of the check (§8)
```

`run.json`, shortened to one device:

```json
{"run":"operating-room-20261229-150045","project":"operating-room","tool":"0.2.0","engine":"podman 6.2.1",
 "start_us":1798545654479949,"end_us":1798545744479949,"speed":1,"seed":1,"spread_us":5000000,
 "window":{"from_us":225000,"to_us":90225000},
 "data":{"dir":"/home/user/.local/share/mqttweaver/0.2.0/projects/operating-room/data","layout":"files","delimiter":",","time":{"unit":"s","merge_us":15000},"missing":[]},
 "network":{"name":"mqttweaver-operating-room-20261229-150045","bridge":"mqwea65d2ac","subnet":"10.77.0.0/24","mtu":1500},
 "broker":{"image":"docker.io/library/eclipse-mosquitto:2.1.2-alpine","ip":"10.77.0.2","mac":"02:00:00:0a:03:fb","port":1883,"ws_port":9001,"tls":false,"login":"password","acl":"open"},
 "record":"plain",
 "devices":[{"name":"vigileo","title":"Edwards Vigileo cardiac output monitor","kind":"edwards-vigileo","via":"esp32-pubsubclient",
   "ip":"10.77.0.15","mac":"24:0a:c4:fb:dc:8a","client":"vigileo","topic":"or/1/vigileo",
   "tick_phase_us":0,"connect_at_us":1798545650574881,"no_value":{"how":"unknown"},
   "send":{"when":"every-reading","every_us":0,"min_change":0,"merge":false,"split":"","as":"json","template":"","missing":null,"topic_form":"{topic}"},
   "mqtt":{"qos":0,"retain":false,"keepalive_s":15,"clean_session":true,"connection":"persistent","transport":"tcp","retry_us":5000000,"buffer_us":0},
   "status":{"enabled":false,"qos":0,"retain":false},
   "net":{"mac_prefix":"24:0A:C4","ttl":64,"mss":1436,"window":5760,"timestamps":false,"sack":true,"window_scaling":false},"link":{},
   "messages":[{"name":"all","within_us":120000,"fields":[
     {"name":"svv","key":"svv","unit":"%","decimals":0,"usual":[4,9],"limits":[0,0],"source":"Vigileo__SVV.csv","shift_us":0},
     {"name":"sv","key":"sv","unit":"mL/beat","decimals":0,"usual":[42,61],"limits":[0,0],"source":"Vigileo__SV.csv","shift_us":0},
     {"name":"co","key":"co","unit":"L/min","decimals":1,"usual":[3.6,4.2],"limits":[0,0],"source":"Vigileo__CO.csv","shift_us":0},
     {"name":"svi","key":"svi","unit":"mL/beat/m2","decimals":0,"usual":[28,41],"limits":[0,0],"source":"Vigileo__SVI.csv","shift_us":0},
     {"name":"ci","key":"ci","unit":"L/min/m2","decimals":1,"usual":[2.1,2.8],"limits":[0,0],"source":"Vigileo__CI.csv","shift_us":0}]}]}],
 "listeners":[{"name":"central-screen","ip":"10.77.0.3","mac":"02:00:00:20:ac:d8","client":"central-screen","topics":["or/#"],"qos":1}]}
```

- `window` is in the time of the source. `end_us` is the actual end, which is earlier if the run was stopped. Every reading and timer planned before it must have been processed; nothing after it is expected.
- `source` of a field is the column name with `rows`, the field name with `long`, and the file name relative to `data.dir` with `files`. `decimals` is `null` if unknown.
- Fields that do not apply are omitted, for example `data.time.format`, `data.sensor` and `data.value`, or `where`, `behaviour`, `absent` and `warning` of a device. `status` also has `topic`, `online` and `offline` if it is enabled. `broken` contains the reason if the run ended early because of an error.
- A device with `transport: websocket` uses MQTT over WebSocket on `broker.ws_port` (HTTP upgrade, path `/mqtt`, subprotocol `mqtt`). With `tls`, both ports use TLS. `connection: per-message` opens and closes a connection for every message, with the same client identifier.

`source.jsonl`, one line per reading. Values are texts as defined in §1. The first item of each pair is the field name, not the key.

```json
{"row":0,"t_us":295000,"group":"all","v":[["svv","4"],["sv","46"],["co","3.3"],["svi","29"],["ci","2.1"]]}
```

Device log `log.jsonl`; every line has `type` and `at_us`:

| `type` | Fields |
|---|---|
| `connect` / `disconnect` | `conn` (number of the connection, from 1), `local` ("ip:port"), `reason` |
| `message` | `n`, `conn`, `group`, `row`, `t_us`, `due_us`, `beat_us` (only for a new reading that waited for a beat of `set`: the time of that beat), `topic`, `qos`, `retain`, `payload`, `cause`; where they apply: `original` (what would have been sent without commands), `changed` (fields), `event`, `effect`, `module`, `strength` |
| `withheld` | `group`, `row`, `due_us`, `reason`: `module`, `paused`, `offline`, `set` (a reading skipped while `set every=` is active); `event`: the command responsible, omitted if the connection was lost for another reason |
| `command` / `command-end` | `event`, `text`, `as`; for `run` also `kind`: `module` or `program` |
| `connect-failed` | `local` ("ip:port"), `reason`: a failed connection attempt of the device |
| `rejoin` | `due_us`: the after-effects of all commands are over (§4) |
| `note` | information for the user; not used by the check |
| `bye` | `sent`, `acked`, `unacked` |

- `cause` is `reading`, `tick`, `repeat` (the last value, repeated by `set every=`), `status` (online/offline) or `buffer` (kept while offline and sent later).
- `effect` is the first that applies: `after`, `delayed` (held back by a module), `repeated` (by `set every=`), `changed` (the list `changed` is not empty), `added` (correct values, but would not have been sent). `after` means that the command is over and did not touch this message itself; the message differs because of what the command left in the state of the gateway or of another module.
- A command has touched a message if a module changed, multiplied or delayed one of its readings, if a beat of `set` released it, or if the newest reading of its group was lost because of the command and no newer one has arrived.
- `changed` lists the fields that differ from `original` (or are missing, or additional) if there is one, and otherwise the fields that differ from the recording, additional ones included. `original` is the payload that the twin without commands sends at the same time to the same topic; it is omitted if there is none or if it is identical.
- `at_us` is taken immediately before the publish call. A message with several groups (`merge`) has an empty `group` and `rows` = `{"group": row}`.

A line of `commands.jsonl` (`from` is `cli` or `scenario`), and the message it changed in the log of the device and in the log of a listener:

```json
{"as":"attack","at_us":1798545684460542,"device":"monitor","event":1,"from":"scenario","text":"run monitor bias strength=20 for=30s field=art_sbp,art_dbp,art_mbp"}
{"type":"message","at_us":1798545684495643,"n":16,"conn":1,"group":"vitals","row":15,"t_us":30015000,"due_us":1798545684494949,"topic":"or/1/monitor","payload":"{\"art_sbp\":136,\"art_dbp\":65,\"art_mbp\":87,\"hr\":72,\"pleth_hr\":87,\"vent_tv\":42,\"vent_pplat\":17,\"cvp\":5,\"etco2\":33,\"vent_pip\":24,\"vent_mv\":2.3,\"feo2\":70,\"fio2\":75,\"pleth_spo2\":100,\"bt\":34.7,\"vent_mawp\":12,\"vent_rr\":16,\"inco2\":1,\"rr_co2\":16,\"vent_insp_tm\":1.2}","cause":"reading","original":"{\"art_sbp\":128,\"art_dbp\":60,\"art_mbp\":81,\"hr\":72,\"pleth_hr\":87,\"vent_tv\":42,\"vent_pplat\":17,\"cvp\":5,\"etco2\":33,\"vent_pip\":24,\"vent_mv\":2.3,\"feo2\":70,\"fio2\":75,\"pleth_spo2\":100,\"bt\":34.7,\"vent_mawp\":12,\"vent_rr\":16,\"inco2\":1,\"rr_co2\":16,\"vent_insp_tm\":1.2}","changed":["art_dbp","art_mbp","art_sbp"],"event":1,"effect":"changed","module":"bias","strength":20}
{"type":"received","at_us":1798545684495846,"topic":"or/1/monitor","payload":"{\"art_sbp\":136,\"art_dbp\":65,\"art_mbp\":87,\"hr\":72,\"pleth_hr\":87,\"vent_tv\":42,\"vent_pplat\":17,\"cvp\":5,\"etco2\":33,\"vent_pip\":24,\"vent_mv\":2.3,\"feo2\":70,\"fio2\":75,\"pleth_spo2\":100,\"bt\":34.7,\"vent_mawp\":12,\"vent_rr\":16,\"inco2\":1,\"rr_co2\":16,\"vent_insp_tm\":1.2}","qos":0,"retain":false,"dup":false}
```

## 6. Identity

Every device has its own IP address, MAC address, client identifier and connection. No address appears in the capture that is not in `run.json`. The MTU of the network is 1,500 bytes, so no frame in the capture is longer than 1,514 bytes.

## 7. `messages.csv`

One row per MQTT packet on the wire, with these columns:

`frame, time, src, dst, conn, name, role, dir, type, topic, qos, retain, dup, id, len, payload, group, row, due, late_ms, original, changed, module, strength, event, cause, effect, attack, affected, fault`

`frame` is the number of the frame with the last byte of the packet, from 1. `time` and `due` are seconds since `start_us`. `conn` is the number of the TCP connection in the capture. `role` is device, listener, program or machine. `dir` is up (client to broker) or down. `late_ms` is the time of the packet minus `due`. Lists are separated by `|`.

A message is late if it is on the wire more than 250 ms later than usual for this device, counted from the planned time (from `beat_us` if there is one, because waiting for a beat is not a delay). The usual delay is the value at index ⌊0.95·(n−1)⌋, counted from 0, of the sorted delays of the undisturbed messages of the device: those without `event`, not sent during an `attack` command or in the 10 s after it, and not planned between 1 s before and 60 s after a `cut` of this device. It is 0 if negative or if there are no such messages. In this way, a device with a slow link is not labelled as affected by an attack on another device.

Labels (at most one of the three is 1; attack > fault > affected):

1. Every packet on a connection of a program or an external machine, including copies sent by the broker, gets the class of the `run` command that was the latest to start on that machine when the connection was opened (`kind: module` does not count; `normal` gives 0). A connection with a `connect` or `connect-failed` line in the log of the device is not a program.
2. A publication of a device whose log line has an `event` and an `effect` other than `after` gets the class of that command. With `effect: after`, it gets `affected` if the class is `attack`, otherwise that class. If the command is `normal`, rules 4 and 5 apply as well.
3. A copy for a listener has the label of its original. A message sent on a connection that the broker had already closed (FIN or RST) was never read; no copy is expected, and it is skipped when copies are matched. Copies arrive in the order of the originals. The copy of an original older than 5 s counts as lost.
4. Consequences of a `cut` (`as=fault` → `fault`; `as=attack` → `affected`):
   - a late message planned between 1 s before the cut and 60 s after its end, and on the wire at most 60 s after its end;
   - the reconnection: only CONNECT, CONNACK and the status message of the first connection opened after the cut began (at most 60 s after its end), and of the failed attempts before it. For a `per-message` device: CONNECT and CONNACK of a connection whose message is late as defined above.
5. A publication of a device that is late during an attack or in the 10 s after it, and is not covered above, gets `affected`.
6. All other packets get 0. Modules cannot set labels.

## 8. Checks (`mqttweaver check <run>`)

The check reads the source data and the capture itself, and rebuilds §1 to §3 independently. Its packet decoder is separate from that of `messages.csv` and is compared with `tshark` in the tests. All nine checks are tested with recordings that contain deliberate errors.

| | Question | Passes if |
|---|---|---|
| 1 `source` | Do the readings contain every value of the source, and nothing else? | 100 %; skipped values as in `skipped.json` |
| 2 `expected` | Are the messages on the wire those that follow from the source and the rule of the gateway? | where no command was active: missing 0, extra 0, different values 0 |
| 3 `timing` | Were they sent on time? | 99 % within ±50 ms; median delay of the first and the last minute at most 10 ms apart. For a device with `link` settings, `at_us` of the log is used, because the delay is intended. Messages planned while a `set` is active are not measured. For messages sent under a command of another device, the check only reports how many were on time, because an attack can slow down the network |
| 4 `identity` | Does every connection have the right client identifier, IP and MAC address? | 100 %; no shared or unknown address |
| 5 `delivery` | Did they arrive? | every QoS 1 publication acknowledged; every listener with a matching topic received each payload once. Messages on a connection that the broker had already closed are counted, but are not errors |
| 6 `settings` | Do the connection settings match the template? | keepalive, session, will, QoS, retain 100 % |
| 7 `log` | Do log and wire match one to one? | one packet per `message` line and one line per publication; connections matched by port and nearest time (at most 20 s) |
| 8 `labels` | Are the labels right? | every publication that differs from the source is explained by a command; no difference between `messages.csv` and the labels rebuilt by the check |
| 9 `capture` | Is the capture clean? | no duplicate frame (a frame with data, SYN or FIN repeated with the same bytes within 1 ms; TCP itself repeats pure acknowledgements and lost segments), no frame longer than 1,514 bytes, no dropped packet, no address from outside |

`check.json`, shortened to one check:

```json
{"passed":true,"checks":[{"id":3,"name":"timing","status":"pass","summary":"messages 56, on time (±50 ms) 100.0% · lateness median 0.8 ms, max 6.8 ms, drift 0.0 ms · not measured, sent under a command: 3","numbers":{"drift_ms":0,"held_up_by_command":3,"max_ms":6.803,"median_ms":0.84,"messages":56,"on_time_percent":100},"examples":[]}]}
```

`status` is `pass`, `fail` or `skipped`. There are at most five examples per check, and they contain no measured values. A check that was not possible is `skipped` and does not count as passed.

### Limits

- When commands overlap, the check cannot determine which of them a message comes from, and reports nothing. These cases are covered by the random tests in `internal/agent` (`search_test.go`, `class_test.go`, `triple_test.go`), which compare each run with the same run without its attacks.
- It cannot detect that a time window was chosen by mistake. It only reports how many values are outside.
- With `on-change` and a `template` payload, it cannot read which values a changed message contained, so it can reject a correct message after a `rejoin`.
- For a message with an `event`, it checks that the planned time is not before the reading, but not that it is a tick of the gateway's timer.
- `len` and `strength` are not checked.
