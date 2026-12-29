// SPDX-License-Identifier: AGPL-3.0-or-later

// Package platform holds the system calls of a recording. Recordings need Linux.
// The other systems get stand-ins, so that everything else runs there too.
package platform

import "syscall"

const Records = true

// OwnGroup keeps Ctrl-C in the terminal from reaching a child process.
func OwnGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// Kill signals a process, or a process group if pid is negative.
func Kill(pid int, s syscall.Signal) error { return syscall.Kill(pid, s) }

// SetTCP sets the maximum segment size and the receive window of a socket. Zero
// leaves a value unchanged.
func SetTCP(fd uintptr, mss, window int) error {
	if mss > 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss); err != nil {
			return err
		}
	}
	if window > 0 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, window)
	}
	return nil
}
