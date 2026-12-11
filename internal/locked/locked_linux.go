package locked

import "golang.org/x/sys/unix"

func adviseData(p []byte) {
	_ = unix.Madvise(p, unix.MADV_DONTDUMP)
	// EINVAL on kernels before 4.14.
	_ = unix.Madvise(p, unix.MADV_WIPEONFORK)
}

func denyDebugger() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
