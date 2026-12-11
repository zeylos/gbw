//go:build unix

package fakepinentry

import (
	"os"
	"syscall"
)

// withLock runs fn while it holds an exclusive lock on the state file of the script.
// The lock serialises the pinentry processes that rbw starts.
func withLock(script string, fn func() error) error {
	f, err := os.OpenFile(statePath(script)+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return fn()
}
