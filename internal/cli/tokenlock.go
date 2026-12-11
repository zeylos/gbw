package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
)

var (
	errLockTimeout   = errors.New("timeout while waiting for the database lock")
	tokenLockTimeout = 10 * time.Second
)

// lockWithTimeout takes the lock of db.Lock (flock on path+".lock") without blocking forever: the agent holds
// it during a sync, and a hung server must not hang the CLI.
func lockWithTimeout(ctx context.Context, path string, limit time.Duration) (func(), error) {
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	name := path + ".lock"
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			f.Close()
			return nil, fmt.Errorf("lock %s: %w", name, err)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-deadline.C:
			f.Close()
			return nil, errLockTimeout
		case <-tick.C:
		}
	}
}
