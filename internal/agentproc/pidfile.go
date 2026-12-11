package agentproc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
)

type pidFile struct {
	fd   int
	path string
}

// lockPIDFile creates the pidfile, takes the exclusive lock, and writes the
// pid. The lock lives as long as the descriptor, which has close-on-exec so
// that a child of the agent cannot hold it.
func lockPIDFile(path string) (*pidFile, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", dirs.ErrSymlink, path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: %s", dirs.ErrNotRegular, path)
	}
	if int(st.Uid) != os.Geteuid() {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: %s", dirs.ErrOwner, path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, &fs.PathError{Op: "flock", Path: path, Err: err}
	}
	p := &pidFile{fd: fd, path: path}
	if err := unix.Ftruncate(fd, 0); err != nil {
		p.close()
		return nil, &fs.PathError{Op: "truncate", Path: path, Err: err}
	}
	if _, err := unix.Pwrite(fd, []byte(strconv.Itoa(os.Getpid())+"\n"), 0); err != nil {
		p.close()
		return nil, &fs.PathError{Op: "write", Path: path, Err: err}
	}
	return p, nil
}

// close removes the pidfile when it is still the locked file, then releases the lock.
func (p *pidFile) close() {
	var a, b unix.Stat_t
	if unix.Fstat(p.fd, &a) == nil && unix.Lstat(p.path, &b) == nil && a.Ino == b.Ino && a.Dev == b.Dev {
		_ = unix.Unlink(p.path)
	}
	unix.Close(p.fd)
}

// pidLocked reports whether a process holds the pidfile lock, and the pid in the file.
func pidLocked(path string) (held bool, pid int, err error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, 0, nil
		}
		return false, 0, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)
	// A shared lock fails only when an exclusive holder exists.
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err == nil {
		_ = unix.Flock(fd, unix.LOCK_UN)
		return false, 0, nil
	} else if !errors.Is(err, unix.EWOULDBLOCK) {
		return false, 0, &fs.PathError{Op: "flock", Path: path, Err: err}
	}
	buf := make([]byte, 32)
	n, err := unix.Pread(fd, buf, 0)
	if err != nil {
		return true, 0, &fs.PathError{Op: "read", Path: path, Err: err}
	}
	pid, _ = strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	return true, pid, nil
}
