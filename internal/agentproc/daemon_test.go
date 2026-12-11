package agentproc_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/dirs"
)

func restoreUmask(t *testing.T) {
	old := unix.Umask(0o022)
	unix.Umask(old)
	t.Cleanup(func() { unix.Umask(old) })
}

func startDaemon(t *testing.T, o agentproc.DaemonOptions) (done chan error, cancel context.CancelFunc) {
	t.Helper()
	restoreUmask(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if o.Harden == nil {
		o.Harden = noHarden
	}
	if o.Log == nil {
		o.Log = t.Logf
	}
	done = make(chan error, 1)
	go func() { done <- agentproc.RunDaemon(ctx, o) }()
	return done, cancel
}

func waitDone(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("RunDaemon did not return")
		return nil
	}
}

func TestReadyProtocol(t *testing.T) {
	paths := testPaths(t)
	r := readyPipe(t)
	f := newFake()
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f)})
	if err := agentproc.ReadReady(r); err != nil {
		t.Fatalf("ready: %v", err)
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.shutdown:
	default:
		t.Fatal("server shutdown did not run")
	}
}

func TestStartupErrorReachesStarter(t *testing.T) {
	for name, mk := range map[string]func(*fakeServer) agentproc.NewServerFunc{
		"factory": func(*fakeServer) agentproc.NewServerFunc {
			return func(agentproc.ServerOptions) (agentproc.Server, error) { return nil, errors.New("boom factory") }
		},
		"serve": func(f *fakeServer) agentproc.NewServerFunc {
			f.serveErr = errors.New("boom serve")
			return factory(f)
		},
	} {
		t.Run(name, func(t *testing.T) {
			paths := testPaths(t)
			r := readyPipe(t)
			done, _ := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: mk(newFake())})
			err := agentproc.ReadReady(r)
			if err == nil || !strings.Contains(err.Error(), "boom") {
				t.Fatalf("starter error %v", err)
			}
			if err := waitDone(t, done); err == nil {
				t.Fatal("RunDaemon returned nil")
			}
		})
	}
}

func TestReadReadyEarlyClose(t *testing.T) {
	r, w, _ := os.Pipe()
	w.Close()
	if err := agentproc.ReadReady(r); err == nil || !strings.Contains(err.Error(), "ended before") {
		t.Fatalf("got %v", err)
	}
	r2, w2, _ := os.Pipe()
	w2.Write([]byte{7})
	w2.Close()
	if err := agentproc.ReadReady(r2); err == nil {
		t.Fatal("unknown byte accepted")
	}
}

func TestForegroundIgnoresReadyFD(t *testing.T) {
	paths := testPaths(t)
	r := readyPipe(t)
	f := newFake()
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, Foreground: true, NewServer: factory(f)})
	<-f.ready
	cancel()
	waitDone(t, done)
	r.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _ := r.Read(make([]byte, 1)); n != 0 {
		t.Fatal("foreground daemon wrote to the pipe")
	}
}

func TestSecondDaemonExits23(t *testing.T) {
	paths := testPaths(t)
	f := newFake()
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f)})
	<-f.ready
	second := newFake()
	done2, _ := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(second)})
	err := waitDone(t, done2)
	var ee *agentproc.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != agentproc.ExitAlreadyRunning || !errors.Is(err, agentproc.ErrAlreadyRunning) {
		t.Fatalf("second daemon error %v", err)
	}
	if agentproc.ExitAlreadyRunning != 23 {
		t.Fatal("exit code is not 23")
	}
	cancel()
	waitDone(t, done)
	if _, err := os.Lstat(paths.PIDFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pidfile not removed: %v", err)
	}
}

func TestStalePidfileReused(t *testing.T) {
	paths := testPaths(t)
	if err := dirs.EnsurePrivateDir(paths.Runtime); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.PIDFile(), []byte("999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := newFake()
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f)})
	<-f.ready
	b, _ := os.ReadFile(paths.PIDFile())
	if strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("pidfile content %q", b)
	}
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestPidfileSymlinkRefused(t *testing.T) {
	paths := testPaths(t)
	if err := dirs.EnsurePrivateDir(paths.Runtime); err != nil {
		t.Fatal(err)
	}
	target := paths.Runtime + "/victim"
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, paths.PIDFile()); err != nil {
		t.Fatal(err)
	}
	done, _ := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(newFake())})
	err := waitDone(t, done)
	if !errors.Is(err, dirs.ErrSymlink) {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("target changed: %q", b)
	}
}

func TestRuntimeDirNotPrivateRefused(t *testing.T) {
	paths := testPaths(t)
	if err := dirs.EnsurePrivateDir(paths.Runtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Runtime, 0o750); err != nil {
		t.Fatal(err)
	}
	done, _ := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(newFake())})
	err := waitDone(t, done)
	if err == nil || !strings.Contains(err.Error(), paths.Runtime) || !errors.Is(err, dirs.ErrNotPrivate) {
		t.Fatalf("got %v", err)
	}
	if fi, _ := os.Stat(paths.Runtime); fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode was repaired to %v", fi.Mode().Perm())
	}
}

func TestSignalsStopTheDaemon(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			paths := testPaths(t)
			f := newFake()
			done, _ := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f)})
			<-f.ready
			if err := syscall.Kill(os.Getpid(), sig); err != nil {
				t.Fatal(err)
			}
			if err := waitDone(t, done); err != nil {
				t.Fatalf("exit error %v", err)
			}
			select {
			case <-f.shutdown:
			default:
				t.Fatal("shutdown did not run")
			}
		})
	}
}

func TestSecondSignalExitsAtOnce(t *testing.T) {
	paths := testPaths(t)
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	code := make(chan int, 1)
	old := *agentproc.ExitNow
	*agentproc.ExitNow = func(c int) { code <- c }
	t.Cleanup(func() { *agentproc.ExitNow = old })
	ready := make(chan struct{})
	close(ready)
	srv := &stuckServer{ready: ready, stuck: stuck}
	startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths,
		NewServer: func(agentproc.ServerOptions) (agentproc.Server, error) { return srv, nil }})
	time.Sleep(200 * time.Millisecond)
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	time.Sleep(100 * time.Millisecond)
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case c := <-code:
		if c != 1 {
			t.Fatalf("exit code %d", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second signal did not exit")
	}
}

type stuckServer struct {
	ready <-chan struct{}
	stuck chan struct{}
}

func (s *stuckServer) Ready() <-chan struct{}      { return s.ready }
func (s *stuckServer) Serve(context.Context) error { <-s.stuck; return nil }

func TestDaemonSetsUmask(t *testing.T) {
	paths := testPaths(t)
	f := newFake()
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f)})
	<-f.ready
	old := unix.Umask(0o022)
	unix.Umask(old)
	if old != 0o077 {
		t.Fatalf("umask %04o", old)
	}
	cancel()
	waitDone(t, done)
}

func TestHardenFailureIsWarning(t *testing.T) {
	paths := testPaths(t)
	f := newFake()
	var logged strings.Builder
	done, cancel := startDaemon(t, agentproc.DaemonOptions{Profile: testProfile, Paths: paths, NewServer: factory(f),
		Harden: func() error { return errors.New("no hardening") },
		Log:    func(format string, a ...any) { logged.WriteString(format) }})
	<-f.ready
	cancel()
	if err := waitDone(t, done); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "hardening") {
		t.Fatalf("no warning: %q", logged.String())
	}
}

func TestCleanEnv(t *testing.T) {
	in := []string{
		"HOME=/h", "PATH=/bin", "LANG=C", "LC_ALL=C", "XDG_RUNTIME_DIR=/r", "GBW_PROFILE=x", "TZ=UTC",
		"DISPLAY=:0", "WAYLAND_DISPLAY=w", "XAUTHORITY=/x", "DBUS_SESSION_BUS_ADDRESS=u", "TERM=xterm",
		"GNUPGHOME=/g", "GPG_TTY=/dev/pts/0", "HTTPS_PROXY=p", "https_proxy=p", "NO_PROXY=n", "SSL_CERT_FILE=/c", "SSL_CERT_DIR=/d",
		"LD_PRELOAD=/evil.so", "LD_LIBRARY_PATH=/l", "LD_AUDIT=a", "DYLD_INSERT_LIBRARIES=d", "GODEBUG=x=1",
		"GOTRACEBACK=all", "SSH_AUTH_SOCK=/s", "SECRET=1", "BADENTRY", "=novalue", "LCX=1", "XDG=1",
	}
	want := []string{
		"HOME=/h", "PATH=/bin", "LANG=C", "LC_ALL=C", "XDG_RUNTIME_DIR=/r", "GBW_PROFILE=x", "TZ=UTC",
		"DISPLAY=:0", "WAYLAND_DISPLAY=w", "XAUTHORITY=/x", "DBUS_SESSION_BUS_ADDRESS=u", "TERM=xterm",
		"GNUPGHOME=/g", "GPG_TTY=/dev/pts/0", "HTTPS_PROXY=p", "https_proxy=p", "NO_PROXY=n", "SSL_CERT_FILE=/c", "SSL_CERT_DIR=/d",
	}
	got := agentproc.CleanEnv(in)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %v", got)
	}
}
