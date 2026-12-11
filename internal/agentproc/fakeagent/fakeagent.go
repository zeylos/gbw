// Package fakeagent is a minimal agent for tests of the process management.
// It answers the version, status, and quit actions on the profile socket.
package fakeagent

import (
	"context"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/ipc"
)

type server struct {
	opts  agentproc.ServerOptions
	ready chan struct{}
}

// New is an agentproc.NewServerFunc.
func New(o agentproc.ServerOptions) (agentproc.Server, error) {
	return &server{opts: o, ready: make(chan struct{})}, nil
}

func (s *server) Ready() <-chan struct{} { return s.ready }

func (s *server) Serve(ctx context.Context) error {
	l, err := ipc.Listen(s.opts.Paths.Socket())
	if err != nil {
		return err
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	close(s.ready)
	return l.Serve(ctx, ipc.HandlerFunc(func(_ context.Context, _ *ipc.Conn, r ipc.Request) ipc.Response {
		switch r.Action.Type {
		case ipc.ActionVersion:
			return ipc.Response{Type: ipc.RespVersion, Version: s.opts.Version}
		case ipc.ActionStatus:
			return ipc.Response{Type: ipc.RespStatus, Status: ipc.StatusInfo{Profile: s.opts.Profile}}
		case ipc.ActionQuit:
			cancel()
			return ipc.Ack()
		}
		return ipc.Errorf("unsupported action")
	}))
}
