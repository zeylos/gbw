//go:build !linux

package agentproc

import "golang.org/x/sys/unix"

func ownedByUs(pid int) bool {
	// kill with signal 0 fails with EPERM for a process of another user.
	return unix.Kill(pid, 0) == nil
}
