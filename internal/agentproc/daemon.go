package agentproc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/locked"
)

// DaemonOptions are the inputs of RunDaemon. Nil seams use the real function.
type DaemonOptions struct {
	Profile string
	Paths   dirs.Paths
	Version string
	// Foreground keeps the agent in the foreground (`gbw agent --no-daemonize`):
	// no readiness pipe is used.
	Foreground bool
	NewServer  NewServerFunc
	// Log defaults to a timestamped logger on stderr.
	Log func(format string, args ...any)

	Harden func() error
}

// exitNow ends the process at once. A test replaces it.
var exitNow = os.Exit

// RunDaemon runs the agent in the current process until the server ends or
// SIGTERM, SIGINT, or SIGHUP arrives. It returns an *ExitError with code
// ExitAlreadyRunning when another agent holds the pidfile.
func RunDaemon(ctx context.Context, o DaemonOptions) (err error) {
	logf := o.Log
	if logf == nil {
		logf = log.New(os.Stderr, "gbw-agent: ", log.LstdFlags).Printf
	}
	debug.SetTraceback("none")
	var rw *readyWriter
	if !o.Foreground {
		rw = openReadyWriter()
	}
	defer func() {
		if err != nil && !errors.Is(err, ErrAlreadyRunning) {
			rw.fail(err)
		}
		rw.close()
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)
	signal.Ignore(syscall.SIGPIPE)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case s := <-sigs:
			logf("signal %v: shutting down", s)
			cancel()
		case <-finished:
			return
		}
		select {
		case <-sigs:
			logf("second signal: exiting now")
			exitNow(1)
		case <-finished:
		}
	}()

	harden := o.Harden
	if harden == nil {
		harden = locked.HardenProcess
	}
	if err := harden(); err != nil {
		logf("warning: process hardening failed: %v", err)
	}
	unix.Umask(0o077)

	for _, d := range []string{o.Paths.Cache, o.Paths.Data} {
		if err := dirs.EnsurePrivateDir(d); err != nil {
			return fmt.Errorf("prepare directory: %w", err)
		}
	}
	// EnsurePrivateDir repairs a bad mode: check an existing runtime directory first.
	if _, err := os.Lstat(o.Paths.Runtime); err == nil {
		if err := dirs.CheckPrivateDir(o.Paths.Runtime); err != nil {
			return fmt.Errorf("runtime directory is not private: %w", err)
		}
	}
	if err := dirs.EnsurePrivateDir(o.Paths.Runtime); err != nil {
		return fmt.Errorf("prepare directory: %w", err)
	}
	if err := dirs.CheckPrivateDir(o.Paths.Runtime); err != nil {
		return fmt.Errorf("runtime directory is not private: %w", err)
	}

	pf, err := lockPIDFile(o.Paths.PIDFile())
	if err != nil {
		if errors.Is(err, ErrAlreadyRunning) {
			return &ExitError{Code: ExitAlreadyRunning, Err: err}
		}
		return fmt.Errorf("pidfile: %w", err)
	}
	defer pf.close()

	srv, err := o.NewServer(ServerOptions{Profile: o.Profile, Paths: o.Paths, Version: o.Version, Log: logf})
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	select {
	case <-srv.Ready():
		rw.ready()
	case err := <-done:
		return endOfServe(ctx, err)
	case <-ctx.Done():
	}
	return endOfServe(ctx, <-done)
}

// endOfServe maps the result of Serve: a stop request is not an error.
func endOfServe(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
