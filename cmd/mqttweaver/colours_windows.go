// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableColours makes an older Windows console understand escape sequences.
func enableColours(out *os.File) {
	h := windows.Handle(out.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) == nil {
		windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}
}
