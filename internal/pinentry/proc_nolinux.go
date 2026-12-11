//go:build unix && !linux

package pinentry

import "syscall"

func platformAttr(*syscall.SysProcAttr) {}
