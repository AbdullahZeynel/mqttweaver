// SPDX-License-Identifier: AGPL-3.0-or-later

package platform

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock reports whether it could lock the file. It does not wait. The lock ends
// when the file is closed.
func Lock(f *os.File) bool {
	const flags = windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, new(windows.Overlapped)) == nil
}
