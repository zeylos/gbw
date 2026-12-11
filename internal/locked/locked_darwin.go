package locked

import "golang.org/x/sys/unix"

func adviseData([]byte) {}

func denyDebugger() error {
	return unix.PtraceDenyAttach()
}
