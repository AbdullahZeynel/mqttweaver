// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package main

import "os"

func enableColours(*os.File) {}
