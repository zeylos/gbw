// Package agentproc starts, finds, and stops the background agent of gbw.
// The CLI starts the agent as a detached child process of the same
// executable (`gbw agent`). The daemon side lives in RunDaemon.
package agentproc

import (
	"context"
	"errors"

	"github.com/zeylos/gbw/internal/dirs"
)

// ExitAlreadyRunning is the exit code of an agent that finds the pidfile
// locked by another agent. It is the rbw code.
const ExitAlreadyRunning = 23

// EnvReadyFD names the variable that gives the number of the readiness pipe.
const EnvReadyFD = "GBW_AGENT_READY_FD"

// Server is the agent core as the daemon sees it.
type Server interface {
	// Serve returns nil after a quit action or the end of ctx. It wipes the keys before it returns.
	Serve(ctx context.Context) error
	// Ready is closed when the socket accepts connections.
	Ready() <-chan struct{}
}

// ServerOptions are the inputs of a Server factory.
type ServerOptions struct {
	Profile string
	Paths   dirs.Paths
	Version string
	Log     func(format string, args ...any)
}

// NewServerFunc creates the agent core.
type NewServerFunc func(ServerOptions) (Server, error)

// ErrAlreadyRunning means that another agent holds the pidfile lock.
var ErrAlreadyRunning = errors.New("agent is already running")

// ExitError is a daemon error that asks for a specific process exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode returns the process exit code for an error of RunDaemon.
func (e *ExitError) ExitCode() int { return e.Code }
