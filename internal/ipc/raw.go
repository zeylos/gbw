package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/zeylos/gbw/internal/dirs"
	"golang.org/x/sys/unix"
)

// Bound is a Unix socket that Bind created with the same hardening as Listen. The caller runs its own protocol.
type Bound struct {
	Listener *net.UnixListener
	path     string
	dev, ino uint64
}

// Bind creates a socket at path: private parent directory, stale socket removal only, mode 0600 from creation.
func Bind(path string) (*Bound, error) {
	if len(path) >= maxSocketPath() {
		return nil, fmt.Errorf("%w: %s", dirs.ErrSocketPath, path)
	}
	if err := dirs.CheckPrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ipc: socket directory: %w", err)
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("ipc: listen: %w", err)
	}
	ln.SetUnlinkOnClose(false)
	b := &Bound{Listener: ln, path: path}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		ln.Close()
		return nil, fmt.Errorf("ipc: stat socket: %w", err)
	}
	b.dev, b.ino = uint64(st.Dev), uint64(st.Ino)
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0o7777 != 0o600 {
		mode := st.Mode & 0o7777
		b.Close()
		return nil, fmt.Errorf("ipc: socket %s has mode %04o, expected 0600", path, mode)
	}
	return b, nil
}

// Path returns the socket path.
func (b *Bound) Path() string { return b.path }

// Close closes the listener and removes the socket file when it is still the one that Bind created.
func (b *Bound) Close() error {
	err := b.Listener.Close()
	var st unix.Stat_t
	if unix.Lstat(b.path, &st) == nil && uint64(st.Dev) == b.dev && uint64(st.Ino) == b.ino {
		os.Remove(b.path)
	}
	return err
}

// PeerCred returns the process id and the user id of the peer of a connection.
func PeerCred(uc *net.UnixConn) (pid, uid int, err error) {
	rc, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cerr error
	if err := rc.Control(func(fd uintptr) { pid, uid, cerr = peerCred(int(fd)) }); err != nil {
		return 0, 0, err
	}
	return pid, uid, cerr
}

// WatchPeer calls cancel when the peer closes or half-closes the connection. It never reads. stop ends the watch.
func WatchPeer(uc *net.UnixConn, cancel context.CancelFunc) (stop func()) {
	rc, err := uc.SyscallConn()
	done := make(chan struct{})
	if err != nil {
		return func() {}
	}
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			gone := false
			if err := rc.Control(func(fd uintptr) { gone = peerGone(int(fd), hangupPoll) }); err != nil || gone {
				cancel()
				return
			}
		}
	}()
	return func() {
		select {
		case <-done:
		default:
			close(done)
		}
	}
}
