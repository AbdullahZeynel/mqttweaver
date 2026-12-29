// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build !linux

package platform

import (
	"errors"
	"syscall"
)

const Records = false

var errLinux = errors.New("this needs Linux")

func OwnGroup() *syscall.SysProcAttr { return nil }

func Kill(int, syscall.Signal) error { return errLinux }

func SetTCP(uintptr, int, int) error { return errLinux }
