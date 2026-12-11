package clipboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

const toolTimeout = 5 * time.Second

type toolBackend struct {
	name      string
	path      string
	pastePath string
	spec      toolSpec
	env       []string
	timeout   time.Duration
}

func (b *toolBackend) Name() string { return b.name }

// Paths returns the resolved paths of the copy tool and the paste tool.
func (b *toolBackend) Paths() []string {
	if b.pastePath == "" || b.pastePath == b.path {
		return []string{b.path}
	}
	return []string{b.path, b.pastePath}
}

func (b *toolBackend) Copy(ctx context.Context, text []byte) error {
	if len(text) > MaxText {
		return ErrTooLarge
	}
	return b.run(ctx, b.path, b.spec.copyArgs, text, nil)
}

func (b *toolBackend) Clear(ctx context.Context) error {
	if b.spec.clearArgs == nil {
		return b.run(ctx, b.path, b.spec.copyArgs, nil, nil)
	}
	return b.run(ctx, b.path, b.spec.clearArgs, nil, nil)
}

func (b *toolBackend) Paste(ctx context.Context) ([]byte, error) {
	if b.pastePath == "" {
		return nil, ErrNoPaste
	}
	// Fixed capacity: a growing buffer would leave unwiped copies.
	out := &fixedWriter{buf: make([]byte, 0, MaxText)}
	if err := b.run(ctx, b.pastePath, b.spec.pasteArgs, nil, out); err != nil {
		wipe(out.buf)
		return nil, err
	}
	return out.buf, nil
}

func (b *toolBackend) run(ctx context.Context, path string, args []string, stdin []byte, stdout *fixedWriter) error {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = b.env
	cmd.Stdin = bytes.NewReader(stdin)
	if stdout != nil {
		cmd.Stdout = stdout
	}
	// A nil Stdout and Stderr go to /dev/null: a forked tool (xclip,
	// wl-copy) must not keep a pipe of ours open.
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	switch {
	case err == nil:
		return nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%s: %w", b.name, ErrTimeout)
	case ctx.Err() != nil:
		return fmt.Errorf("%s: %w", b.name, ctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("%s: %s", b.name, exit.ProcessState)
	}
	return fmt.Errorf("%s: failed to run", b.name)
}

type fixedWriter struct{ buf []byte }

func (w *fixedWriter) Write(p []byte) (int, error) {
	if len(w.buf)+len(p) > cap(w.buf) {
		return 0, ErrTooLarge
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func wipe(b []byte) { clear(b) }
