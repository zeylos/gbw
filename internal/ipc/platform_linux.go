//go:build linux

package ipc

import (
	"golang.org/x/sys/unix"
)

const ttyLinkPath = "/proc/self/fd/0"

func termiosRequest() uint { return unix.TCGETS }

func peerCred(fd int) (pid, uid int, err error) {
	uc, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return int(uc.Pid), int(uc.Uid), nil
}

// peerGone waits up to ms milliseconds and reports whether the peer closed
// or half-closed the socket. It never reads, thus pipelined bytes stay.
func peerGone(fd, ms int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
	n, err := unix.Poll(fds, ms)
	if err == unix.EINTR {
		return false
	}
	if err != nil {
		return true
	}
	return n > 0 && fds[0].Revents&(unix.POLLRDHUP|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
}
