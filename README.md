# MQTTWeaver

Replay recorded sensor data as a live MQTT network. Each device runs in its own rootless Podman container and publishes its readings to an Eclipse Mosquitto broker at their recorded times. MQTTWeaver captures the traffic, writes one labelled row per MQTT packet and checks the recording against the source.

## Try it

Needs Linux, Go 1.27, Podman, `tcpdump`, `ethtool`, `iproute2` and `util-linux`. `plan` works without Podman.

```sh
go build -o bin/mqttweaver ./cmd/mqttweaver
bin/mqttweaver plan projects/operating-room
bin/mqttweaver up projects/operating-room --for 2m
```

The [example](projects/operating-room) holds ten minutes from one operation in the open [VitalDB](https://vitaldb.net) dataset.

## Documentation

- [Project settings, scenarios and commands](docs/settings.md)
- [Device and gateway templates](docs/devices.md)
- [Writing modules](modules/README.md)
- [Architecture](docs/architecture.md)
- [File formats, labels and checks](docs/formats.md)

Use attack modules only on systems you own or have permission to test.

## Licence

Copyright (C) 2026 Abdullah Zainel. [GNU AGPL](LICENSE), version 3 or later. The example data and the measurements behind the [device templates](docs/devices.md#attribution) come from VitalDB (CC BY 4.0).
