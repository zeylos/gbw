package ipc

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const maxPeerCmdBytes = 4096

// PeerCommand reads the command line of a process. It returns an empty string on any error.
func PeerCommand(pid int) string {
	if pid <= 0 {
		return ""
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPeerCmdBytes))
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(string(b), "\x00", " ")
}
