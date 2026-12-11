package agentproc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/sanitize"
)

// EnsureOptions are the inputs of Ensure.
type EnsureOptions struct {
	Profile string
	Paths   dirs.Paths
	// Version is the protocol version string of this client.
	Version string
	// Executable is the program that runs as the agent. The default is the
	// current executable. There is no environment override.
	Executable string
	// Stderr receives the restart notice. The default is os.Stderr.
	Stderr io.Writer
}

var (
	startTimeout = 10 * time.Second
	// restartLockWait bounds the wait for the restart lock, so that a process that holds it cannot block the CLI.
	restartLockWait = 30 * time.Second
)

const maxVersionRunes = 40

// versionText makes a version string of the agent safe for a message: the agent is not trusted.
func versionText(v string) string {
	n := 0
	for i := range v {
		if n == maxVersionRunes {
			return sanitize.Row(v[:i]) + "..."
		}
		n++
	}
	return sanitize.Row(v)
}

// Ensure makes sure that an agent of the same version listens for the
// profile. It starts a detached agent when none runs. When the running agent
// has another version, Ensure restarts it once and prints a notice line on
// o.Stderr. If the new agent still has another version, Ensure stops it and
// returns an error.
func Ensure(ctx context.Context, o EnsureOptions) error {
	v, err := agentVersion(ctx, o.Paths.Socket())
	switch {
	case err == nil:
		if v == o.Version {
			return nil
		}
		return restartAgent(ctx, o, v)
	case errors.Is(err, ipc.ErrNotRunning):
	case errors.Is(err, ipc.ErrUntrustedPeer), ctx.Err() != nil:
		return err
	default:
		// The agent answers badly. As rbw does, ask it to quit, then start a new one.
		_ = Stop(ctx, o.Paths)
	}
	if err := startAgent(ctx, o); err != nil {
		return err
	}
	v, err = waitVersion(ctx, o.Paths.Socket())
	if err != nil {
		return err
	}
	return checkVersion(ctx, o, v)
}

func checkVersion(ctx context.Context, o EnsureOptions, agentV string) error {
	if agentV == o.Version {
		return nil
	}
	_ = Stop(ctx, o.Paths)
	return fmt.Errorf("client protocol version is %s but agent protocol version is %s", o.Version, versionText(agentV))
}

// restartAgent replaces an agent of another version. The restart lock makes
// two CLI processes restart one after the other: the second one finds the
// new agent and does not stop it.
func restartAgent(ctx context.Context, o EnsureOptions, oldV string) error {
	if err := dirs.EnsurePrivateDir(o.Paths.Runtime); err != nil {
		return err
	}
	unlock, err := lockRestart(ctx, filepath.Join(o.Paths.Runtime, "restart.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	v, err := agentVersion(ctx, o.Paths.Socket())
	switch {
	case err == nil && v == o.Version:
		return nil
	case err == nil:
		oldV = v
		if err := Stop(ctx, o.Paths); err != nil {
			return fmt.Errorf("stop the agent of version %s: %w", versionText(oldV), err)
		}
	case errors.Is(err, ipc.ErrNotRunning):
	case errors.Is(err, ipc.ErrUntrustedPeer), ctx.Err() != nil:
		return err
	default:
		_ = Stop(ctx, o.Paths)
	}
	if waitFor(ctx, func() bool { return !Running(o.Paths) }, stopQuitWait) {
		return ctx.Err()
	}
	if err := startAgent(ctx, o); err != nil {
		return err
	}
	newV, err := waitVersion(ctx, o.Paths.Socket())
	if err != nil {
		return err
	}
	if err := checkVersion(ctx, o, newV); err != nil {
		return err
	}
	w := o.Stderr
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, "gbw: the agent had version %s; started a new agent with version %s\n", versionText(oldV), versionText(newV))
	return nil
}

// lockRestart takes an exclusive lock on the restart lock file. It waits until ctx ends or restartLockWait passes.
func lockRestart(ctx context.Context, path string) (func(), error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", dirs.ErrSymlink, path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	limit := time.Now().Add(restartLockWait)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { unix.Close(fd) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			unix.Close(fd)
			return nil, &fs.PathError{Op: "flock", Path: path, Err: err}
		}
		if time.Now().After(limit) {
			unix.Close(fd)
			return nil, fmt.Errorf("another gbw process holds the agent restart lock %s for more than %s", path, restartLockWait)
		}
		select {
		case <-ctx.Done():
			unix.Close(fd)
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// waitVersion polls the version: an agent that lost a start race may answer
// a little after the loser exited with code 23.
func waitVersion(ctx context.Context, socket string) (string, error) {
	deadline := time.Now().Add(startTimeout)
	for {
		v, err := agentVersion(ctx, socket)
		if err == nil || !errors.Is(err, ipc.ErrNotRunning) || time.Now().After(deadline) {
			return v, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// resolveExecutable returns the absolute path of the agent program without symbolic links.
func resolveExecutable(given string) (string, error) {
	exe := given
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return "", fmt.Errorf("cannot find the gbw executable: %w", err)
		}
	}
	exe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("cannot resolve the gbw executable: %w", err)
	}
	if !filepath.IsAbs(exe) {
		return "", fmt.Errorf("gbw executable path %q is not absolute", exe)
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return "", fmt.Errorf("cannot resolve the gbw executable: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("gbw executable %q is not a regular file", exe)
	}
	return exe, nil
}

func openLog(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", dirs.ErrSymlink, path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%w: %s", dirs.ErrNotRegular, path)
	}
	return f, nil
}

func daemonEnv(environ []string) []string {
	var env []string
	for _, kv := range CleanEnv(environ) {
		if !strings.HasPrefix(kv, EnvReadyFD+"=") {
			env = append(env, kv)
		}
	}
	return append(env, "GOTRACEBACK=none", EnvReadyFD+"=3")
}

// startAgent starts `gbw agent` detached and waits until it is ready. An
// agent that exits with code 23 lost a start race: that is a success.
func startAgent(ctx context.Context, o EnsureOptions) error {
	exe, err := resolveExecutable(o.Executable)
	if err != nil {
		return err
	}
	if err := dirs.EnsurePrivateDir(o.Paths.Data); err != nil {
		return err
	}
	outf, err := openLog(o.Paths.AgentStdout())
	if err != nil {
		return err
	}
	defer outf.Close()
	errf, err := openLog(o.Paths.AgentStderr())
	if err != nil {
		return err
	}
	defer errf.Close()
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()

	cmd := exec.Command(exe, "--profile", o.Profile, "agent")
	cmd.Dir = "/"
	cmd.Env = daemonEnv(os.Environ())
	cmd.Stdout, cmd.Stderr = outf, errf
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		w.Close()
		return fmt.Errorf("start agent: %w", err)
	}
	w.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	msg := make(chan error, 1)
	go func() { msg <- readReady(r) }()

	timer := time.NewTimer(startTimeout)
	defer timer.Stop()
	select {
	case err := <-msg:
		if errors.Is(err, errNoReadyMessage) {
			return exitResult(<-waitOrTimeout(exited), o)
		}
		return err
	case werr := <-exited:
		// The message, if any, is already in the closed pipe.
		if err := <-msg; err != nil && !errors.Is(err, errNoReadyMessage) {
			return err
		}
		return exitResult(werr, o)
	case <-timer.C:
		_ = cmd.Process.Kill()
		return fmt.Errorf("agent was not ready after %s; see %s", startTimeout, o.Paths.AgentStderr())
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return ctx.Err()
	}
}

func waitOrTimeout(exited <-chan error) <-chan error {
	out := make(chan error, 1)
	go func() {
		select {
		case e := <-exited:
			out <- e
		case <-time.After(5 * time.Second):
			out <- errors.New("agent closed the startup pipe but did not exit")
		}
	}()
	return out
}

func exitResult(werr error, o EnsureOptions) error {
	var ee *exec.ExitError
	if errors.As(werr, &ee) && ee.ExitCode() == ExitAlreadyRunning {
		return nil
	}
	if werr == nil {
		return nil
	}
	return fmt.Errorf("failed to run the agent: %v; see %s", werr, o.Paths.AgentStderr())
}
