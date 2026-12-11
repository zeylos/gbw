package agentproc

import "time"

var ExitNow = &exitNow

func SetTimeouts(start, quit, term time.Duration) (restore func()) {
	a, b, c := startTimeout, stopQuitWait, stopTermWait
	startTimeout, stopQuitWait, stopTermWait = start, quit, term
	return func() { startTimeout, stopQuitWait, stopTermWait = a, b, c }
}

func ReadReady(r interface{ Read([]byte) (int, error) }) error { return readReady(r) }

var AgentVersion = agentVersion

var VersionText = versionText

func SetRestartLockWait(d time.Duration) (restore func()) {
	old := restartLockWait
	restartLockWait = d
	return func() { restartLockWait = old }
}

var LockRestart = lockRestart
