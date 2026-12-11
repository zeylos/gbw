package agentproc

import (
	"os"
	"strconv"
	"syscall"
)

// ownedByUs reports whether the process pid exists and has our effective user id.
func ownedByUs(pid int) bool {
	fi, err := os.Stat("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
