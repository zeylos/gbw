//go:build darwin

package ipc

import (
	"time"

	"golang.org/x/sys/unix"
)

const ttyLinkPath = "/dev/fd/0"

func termiosRequest() uint { return unix.TIOCGETA }

func peerCred(fd int) (pid, uid int, err error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	p, _ := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	return p, int(x.Uid), nil
}

// peerGone reports whether the peer closed the socket. Darwin has no
// POLLRDHUP, thus it peeks one byte when the socket is readable.
func peerGone(fd, ms int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, ms)
	if err == unix.EINTR {
		return false
	}
	if err != nil {
		return true
	}
	if n == 0 {
		return false
	}
	if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
		return true
	}
	var b [1]byte
	got, _, err := unix.Recvfrom(fd, b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
	if err == nil && got == 0 {
		return true
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
	return false
}
