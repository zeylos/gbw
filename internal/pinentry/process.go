package pinentry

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
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/assuan"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/sanitize"
)

// gracePeriod is how long a pinentry may take to exit after BYE. A test changes it.
var gracePeriod = 2 * time.Second

// MaxStderrBytes is the most stderr output of one run that the package logs.
const MaxStderrBytes = 4096

type runner struct {
	program string
	logf    func(format string, args ...any)
}

// DefaultProgram is the program that an empty config value selects.
const DefaultProgram = "pinentry"

// ErrProgramPath means that the program value has a slash and is not an absolute path.
var ErrProgramPath = errors.New("pinentry program must be a name or an absolute path")

// resolveProgram applies the rule for the config key "pinentry": empty is the default, a name without a slash
// is looked up in PATH (exec.ErrDot stops a match in the current directory), and a path must be absolute.
func resolveProgram(program string) (string, error) {
	switch {
	case program == "":
		return DefaultProgram, nil
	case strings.Contains(program, "/") && !filepath.IsAbs(program):
		return "", fmt.Errorf("pinentry: %w: config key \"pinentry\" is %q", ErrProgramPath, program)
	}
	return program, nil
}

// New returns the Runner that starts program for each dialogue.
// program is one path: the package does not split it and does not use a shell.
func New(program string) Runner {
	return &runner{program: program}
}

// NewWithLog works as New. The program stderr goes to logf line by line with the prefix "pinentry: ", sanitised,
// at most MaxStderrBytes for each run. Without logf the package drops the stderr output.
func NewWithLog(program string, logf func(format string, args ...any)) Runner {
	return &runner{program: program, logf: logf}
}

type session struct {
	cmd   *exec.Cmd
	sink  *stderrSink
	stdin io.WriteCloser
	d     *dialogue

	mu     sync.Mutex
	reaped bool
	once   sync.Once
	err    error
}

func (r *runner) start(ctx context.Context, req Request) (*session, error) {
	program, err := resolveProgram(r.program)
	if err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, program, req.args()...)
	cmd.Env = childEnv(os.Environ(), req.Env)
	sink := &stderrSink{logf: r.logf, budget: MaxStderrBytes}
	cmd.Stderr = sink
	cmd.WaitDelay = time.Second
	prepare(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("pinentry: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("pinentry: %w", err)
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("pinentry: program %q not found: check the config key \"pinentry\": %w", r.program, err)
		}
		return nil, fmt.Errorf("pinentry: cannot start %q (config key \"pinentry\"): %w", r.program, err)
	}
	return &session{
		cmd:   cmd,
		sink:  sink,
		stdin: stdin,
		d:     &dialogue{w: stdin, rd: assuan.NewReader(stdout)},
	}, nil
}

func (s *session) kill() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.reaped {
		_ = killGroup(s.cmd.Process.Pid)
	}
}

// finish ends the process and reaps it. It is safe to call from several goroutines.
func (s *session) finish(graceful bool) error {
	s.once.Do(func() {
		_ = s.stdin.Close()
		if !graceful {
			s.kill()
		}
		done := make(chan error, 1)
		go func() { done <- s.cmd.Wait() }()
		if graceful {
			timer := time.NewTimer(gracePeriod)
			select {
			case s.err = <-done:
			case <-timer.C:
				s.kill()
				s.err = <-done
			}
			timer.Stop()
		} else {
			s.err = <-done
		}
		s.sink.flush()
		s.mu.Lock()
		s.reaped = true
		s.mu.Unlock()
	})
	return s.err
}

// fail kills the process, reaps it, and maps the error: a context error wins, and ErrExited gets the exit status.
func (s *session) fail(ctx context.Context, err error) error {
	werr := s.finish(false)
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("pinentry: %w", cerr)
	}
	if errors.Is(err, ErrExited) {
		var ee *exec.ExitError
		if errors.As(werr, &ee) && ee.ProcessState.Exited() {
			return fmt.Errorf("%w (%s)", err, ee.ProcessState)
		}
	}
	return err
}

func (r *runner) GetPin(ctx context.Context, req Request) (*locked.Buffer, error) {
	s, err := r.start(ctx, req)
	if err != nil {
		return nil, err
	}
	pin, err := s.d.getPin(req)
	if err != nil {
		if errors.Is(err, ErrCancelled) || errors.Is(err, ErrEmpty) {
			s.d.bye()
			_ = s.finish(true)
			return nil, err
		}
		return nil, s.fail(ctx, err)
	}
	s.d.bye()
	_ = s.finish(true)
	return pin, nil
}

func (r *runner) Confirm(ctx context.Context, req Request) (bool, error) {
	s, err := r.start(ctx, req)
	if err != nil {
		return false, err
	}
	ok, err := s.d.confirm(req)
	if err != nil {
		return false, s.fail(ctx, err)
	}
	s.d.bye()
	_ = s.finish(true)
	return ok, nil
}

func (r *runner) ShowMessage(ctx context.Context, req Request) (func(), <-chan struct{}, error) {
	s, err := r.start(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if err := s.d.setup(req); err != nil {
		return nil, nil, s.fail(ctx, err)
	}
	// MESSAGE has no Cancel button, so the notice uses CONFIRM.
	if err := s.d.send("CONFIRM", ""); err != nil {
		return nil, nil, s.fail(ctx, err)
	}
	done := make(chan struct{})
	cancelled := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := s.d.next()
		switch {
		case err != nil:
			// The process was killed (dismiss, ctx) or it failed: the user made no choice.
			_ = s.finish(false)
		case resp.Kind == assuan.KindOK:
			s.d.bye()
			_ = s.finish(true)
		case resp.Kind == assuan.KindErr && (resp.Code == CodeCancelled || resp.Code == CodeNotConfirmed):
			close(cancelled)
			s.d.bye()
			_ = s.finish(true)
		default:
			_ = s.finish(false)
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.kill()
			<-done
		})
	}, cancelled, nil
}

// stderrSink turns the stderr of the child into log lines. It reads through a pipe, so a noisy child cannot reach
// the agent log without the sanitiser and the size limit.
type stderrSink struct {
	logf   func(format string, args ...any)
	mu     sync.Mutex
	budget int
	line   []byte
}

func (w *stderrSink) Write(p []byte) (int, error) {
	n := len(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) > w.budget {
		p = p[:w.budget]
	}
	w.budget -= len(p)
	for _, c := range p {
		if c == '\n' {
			w.emit()
			continue
		}
		w.line = append(w.line, c)
	}
	return n, nil
}

func (w *stderrSink) emit() {
	if len(w.line) > 0 && w.logf != nil {
		w.logf("pinentry: %s", sanitize.Message(string(w.line)))
	}
	w.line = w.line[:0]
}

func (w *stderrSink) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.emit()
}
