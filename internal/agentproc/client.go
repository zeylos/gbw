package agentproc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
)

const requestTimeout = 10 * time.Second

// roundTrip sends one action on a new connection and closes the connection.
// A cancelled ctx or the timeout closes the connection to abort the call.
func roundTrip(ctx context.Context, socket string, a ipc.Action) (ipc.Response, error) {
	c, err := ipc.Dial(socket)
	if err != nil {
		return ipc.Response{}, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	resp, err := c.Do(ipc.NewRequest(a))
	if err != nil && ctx.Err() != nil {
		return ipc.Response{}, ctx.Err()
	}
	return resp, err
}

func agentVersion(ctx context.Context, socket string) (string, error) {
	resp, err := roundTrip(ctx, socket, ipc.Action{Type: ipc.ActionVersion})
	if err != nil {
		return "", err
	}
	if err := resp.Err(); err != nil {
		return "", err
	}
	if resp.Type != ipc.RespVersion {
		return "", fmt.Errorf("unexpected agent response %q to version", resp.Type)
	}
	return resp.Version, nil
}

// Running reports whether an agent accepts connections on the socket of paths.
func Running(paths dirs.Paths) bool {
	c, err := ipc.Dial(paths.Socket())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Status asks the running agent for its status. It never starts an agent:
// when none runs, it returns the zero StatusInfo and a nil error.
func Status(ctx context.Context, paths dirs.Paths) (ipc.StatusInfo, error) {
	resp, err := roundTrip(ctx, paths.Socket(), ipc.Action{Type: ipc.ActionStatus})
	if errors.Is(err, ipc.ErrNotRunning) {
		return ipc.StatusInfo{}, nil
	}
	if err != nil {
		return ipc.StatusInfo{}, err
	}
	if err := resp.Err(); err != nil {
		return ipc.StatusInfo{}, err
	}
	if resp.Type != ipc.RespStatus {
		return ipc.StatusInfo{}, fmt.Errorf("unexpected agent response %q to status", resp.Type)
	}
	return resp.Status, nil
}
