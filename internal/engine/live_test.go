// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

// Leftovers must parse Podman's JSON output: with Podman 6 a label template
// fails as soon as there is something to list.
// MQTTWEAVER_LIVE=1 go test ./internal/engine -run Live
func TestLiveLeftovers(t *testing.T) {
	if os.Getenv("MQTTWEAVER_LIVE") == "" {
		t.Skip("MQTTWEAVER_LIVE not set: this test opens a network")
	}
	const run = "leftover-test"
	e, err := New(run, config.NetworkSpec{Name: "mqttweaver-" + run, Bridge: "mqwtest0", Subnet: "10.90.9.0/24", MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Clean()
	if err := e.Network(); err != nil {
		t.Fatal(err)
	}
	got, err := Leftovers()
	if err != nil {
		t.Errorf("Leftovers with an existing network: %v", err)
	} else if !slices.Contains(got, run) {
		t.Errorf("leftovers: %v, want %s among them", got, run)
	}
}

// The Mosquitto image declares two volumes. Podman creates them for every
// container, and they must not remain after the run.
func TestLiveAnonymousVolumes(t *testing.T) {
	if os.Getenv("MQTTWEAVER_LIVE") == "" {
		t.Skip("MQTTWEAVER_LIVE not set: this test opens a network")
	}
	const run = "volume-test"
	e, err := New(run, config.NetworkSpec{Name: "mqttweaver-" + run, Bridge: "mqwtest1", Subnet: "10.90.10.0/24", MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Clean()
	if err := e.Network(); err != nil {
		t.Fatal(err)
	}
	image := cmp.Or(os.Getenv("MQTTWEAVER_BROKER"), "docker.io/library/eclipse-mosquitto:2.1.2-alpine")
	if err := e.Pull(image, func() { t.Log("downloading ", image) }); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stop", "clean"} { // Clean also removes the network
		c := Container{Name: name, Image: image, IP: "10.90.10.9", MAC: "02:00:00:00:00:09", Args: []string{"sleep", "60"}}
		if err := e.Start(c); err != nil {
			t.Fatal(err)
		}
		out, err := e.podman("inspect", "--format", `{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}`, e.name(name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "stop" {
			err = e.Stop(name, 0)
		} else {
			err = e.Clean()
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range strings.Fields(out) {
			if _, err := e.podman("volume", "exists", v); err == nil {
				t.Errorf("%s: volume %.12s remains", name, v)
			}
		}
	}
}
