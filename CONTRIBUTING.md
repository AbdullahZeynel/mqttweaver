# Contributing to MQTTWeaver

## Report a bug

Include the version, operating system and exact command. Describe
what you expected and what happened. For a recording issue, include the Podman
version and the name of any failed check.

Try to reproduce the problem with [the operating room example](projects/operating-room) or a
few invented CSV rows and the smallest YAML file that shows it. For a timing
issue, keep the original intervals when replacing timestamps.

**Keep run folders private.** Captures, logs and `messages.csv` can expose
sensor readings. Run files can also contain passwords, local paths and TLS
keys. Share only the relevant lines after removing sensitive details.

## Add a device or gateway

Describe the measurements in [library/devices](library/devices) and the
gateway's publishing rules in [library/gateways](library/gateways). A device
that speaks MQTT directly can include both in its device template.

Cite the recording, manual or driver behind each setting. Use the
[`source` conventions](docs/devices.md#measured-and-assumed) to distinguish
observations from assumptions. For example, timestamps can tell you how
often a device was recorded. If you choose QoS 1 for the replay without
evidence from the gateway, write `qos: { value: 1, source: assumed }`.

## Check a change

Run these commands from the repository root on Linux with Go 1.27 or newer.
They need neither root privileges nor a running broker.

```sh
go build -o bin/mqttweaver ./cmd/mqttweaver
bin/mqttweaver plan operating-room --for 2m
go test ./...
```

Leave `MQTTWEAVER_LIVE` unset to skip the Podman tests. For a quick check of
the library templates and the YAML examples in [settings.md](docs/settings.md),
run `go test ./internal/config`.

If you change a replay or labelling rule, update [formats.md](docs/formats.md)
and test both the implementation and the independent verifier in
[`internal/check`](internal/check). In your pull request, describe the observable
change and which checks you ran.
