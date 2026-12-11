package db

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/zeylos/gbw/internal/dirs"
)

// Lock takes an exclusive cross-process lock on path+".lock". It blocks
// until the lock is free. Hold it for a read-modify-write sequence.
func Lock(path string) (unlock func(), err error) {
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	name := path + ".lock"
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", name, err)
	}
	return func() { f.Close() }, nil
}
