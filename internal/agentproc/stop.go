package agentproc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
)

var (
	stopQuitWait = 10 * time.Second
	stopTermWait = 5 * time.Second
)

const stopPoll = 10 * time.Millisecond

// Stop asks the agent to quit and waits until it is gone. It succeeds when
// no agent runs. When the agent ignores the request for 10 s, Stop sends
// SIGTERM, but only to the process that holds the pidfile lock.
func Stop(ctx context.Context, paths dirs.Paths) error {
	held, pid, err := pidLocked(paths.PIDFile())
	if err != nil {
		return err
	}
	resp, err := roundTrip(ctx, paths.Socket(), ipc.Action{Type: ipc.ActionQuit})
	if errors.Is(err, ipc.ErrNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := resp.Err(); err != nil {
		return err
	}
	gone := func() bool {
		if held {
			h, _, _ := pidLocked(paths.PIDFile())
			return !h
		}
		return !Running(paths)
	}
	if waitFor(ctx, gone, stopQuitWait) {
		return ctx.Err()
	}
	if gone() {
		return nil
	}
	if !held || pid <= 1 {
		return errors.New("agent did not stop after the quit request")
	}
	// Re-read the pidfile: the pid must still belong to the lock holder.
	h, pid2, err := pidLocked(paths.PIDFile())
	if err != nil {
		return err
	}
	if !h {
		return nil
	}
	if pid2 != pid || !ownedByUs(pid) {
		return fmt.Errorf("agent did not stop and pid %d is not verified as the agent", pid)
	}
	if err := unix.Kill(pid, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("signal agent: %w", err)
	}
	waitFor(ctx, gone, stopTermWait)
	if gone() {
		return nil
	}
	return fmt.Errorf("agent (pid %d) did not stop after SIGTERM", pid)
}

// waitFor polls cond until it is true, ctx ends, or the timeout passes.
// It returns true when ctx ended.
func waitFor(ctx context.Context, cond func() bool, timeout time.Duration) (ctxDone bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(stopPoll)
	defer tick.Stop()
	for !cond() {
		select {
		case <-ctx.Done():
			return true
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
	return false
}
