//go:build !linux && !darwin

package ipc

import (
	"errors"
	"time"
)

const ttyLinkPath = ""

func termiosRequest() uint { return 0 }

func peerCred(fd int) (pid, uid int, err error) {
	return 0, 0, errors.New("peer credentials are not supported on this system")
}

func peerGone(fd, ms int) bool {
	time.Sleep(time.Duration(ms) * time.Millisecond)
	return false
}
