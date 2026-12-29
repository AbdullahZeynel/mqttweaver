// SPDX-License-Identifier: AGPL-3.0-or-later

// Package mqttweaver carries the source folder inside the program, so that an
// installed copy needs no checkout of the repository.
package mqttweaver

import "embed"

//go:embed embed.go go.mod go.sum Dockerfile assets/terminal cmd device internal library modules projects
var Source embed.FS
