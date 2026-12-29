// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package platform

import (
	"os"
	"syscall"
)

// Lock reports whether it could lock the file. It does not wait. The lock ends
// when the file is closed.
func Lock(f *os.File) bool {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}
