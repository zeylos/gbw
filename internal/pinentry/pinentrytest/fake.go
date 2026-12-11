// Package pinentrytest has a scripted pinentry.Runner for the tests of other packages.
package pinentrytest

import (
	"context"
	"errors"
	"sync"

	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/pinentry"
)

// ErrNoAnswer is the error of a call when the script has no answer left.
var ErrNoAnswer = errors.New("pinentrytest: no scripted answer left")

type answer struct {
	pin     string
	confirm bool
	err     error
}

// Fake is a pinentry.Runner. Each call takes the next scripted answer of its kind and records the request.
// A Fake is safe for concurrent use.
type Fake struct {
	mu        sync.Mutex
	pins      []answer
	confirms  []answer
	pinCalls  []pinentry.Request
	confCalls []pinentry.Request
	msgCalls  []pinentry.Request
	msgErr    error
	msgCancel bool
	msgChans  []chan struct{}
	dismissed int
}

var _ pinentry.Runner = (*Fake)(nil)

// Pin queues secrets for GetPin. An empty string gives pinentry.ErrEmpty.
func (f *Fake) Pin(pins ...string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range pins {
		f.pins = append(f.pins, answer{pin: p})
	}
	return f
}

// PinError queues an error for GetPin.
func (f *Fake) PinError(err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pins = append(f.pins, answer{err: err})
	return f
}

// Cancel queues a cancel for GetPin.
func (f *Fake) Cancel() *Fake { return f.PinError(pinentry.ErrCancelled) }

// Confirms queues answers for Confirm.
func (f *Fake) Confirms(answers ...bool) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range answers {
		f.confirms = append(f.confirms, answer{confirm: a})
	}
	return f
}

// ConfirmError queues an error for Confirm.
func (f *Fake) ConfirmError(err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirms = append(f.confirms, answer{err: err})
	return f
}

// MessageError sets the error of every ShowMessage call.
func (f *Fake) MessageError(err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgErr = err
	return f
}

func copyRequest(r pinentry.Request) pinentry.Request {
	env := make(map[string]string, len(r.Env))
	for k, v := range r.Env {
		env[k] = v
	}
	r.Env = env
	return r
}

func (f *Fake) GetPin(ctx context.Context, req pinentry.Request) (*locked.Buffer, error) {
	f.mu.Lock()
	f.pinCalls = append(f.pinCalls, copyRequest(req))
	if len(f.pins) == 0 {
		f.mu.Unlock()
		return nil, ErrNoAnswer
	}
	a := f.pins[0]
	f.pins = f.pins[1:]
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.err != nil {
		return nil, a.err
	}
	if a.pin == "" {
		return nil, pinentry.ErrEmpty
	}
	return locked.FromBytes([]byte(a.pin))
}

func (f *Fake) Confirm(ctx context.Context, req pinentry.Request) (bool, error) {
	f.mu.Lock()
	f.confCalls = append(f.confCalls, copyRequest(req))
	if len(f.confirms) == 0 {
		f.mu.Unlock()
		return false, ErrNoAnswer
	}
	a := f.confirms[0]
	f.confirms = f.confirms[1:]
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return a.confirm, a.err
}

func (f *Fake) ShowMessage(ctx context.Context, req pinentry.Request) (func(), <-chan struct{}, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgCalls = append(f.msgCalls, copyRequest(req))
	if f.msgErr != nil {
		return nil, nil, f.msgErr
	}
	ch := make(chan struct{})
	if f.msgCancel {
		close(ch)
	}
	f.msgChans = append(f.msgChans, ch)
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.dismissed++
	}, ch, nil
}

// MessageCancelled makes every later ShowMessage call report a cancel by the user at once.
func (f *Fake) MessageCancelled() *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgCancel = true
	return f
}

// CancelMessage reports a cancel by the user for the n-th ShowMessage call (from 0). It does nothing when the
// call does not exist or the cancel already happened.
func (f *Fake) CancelMessage(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n < 0 || n >= len(f.msgChans) {
		return
	}
	select {
	case <-f.msgChans[n]:
	default:
		close(f.msgChans[n])
	}
}

// PinRequests returns the requests of the GetPin calls.
func (f *Fake) PinRequests() []pinentry.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pinentry.Request(nil), f.pinCalls...)
}

// ConfirmRequests returns the requests of the Confirm calls.
func (f *Fake) ConfirmRequests() []pinentry.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pinentry.Request(nil), f.confCalls...)
}

// MessageRequests returns the requests of the ShowMessage calls.
func (f *Fake) MessageRequests() []pinentry.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pinentry.Request(nil), f.msgCalls...)
}

// Dismissed returns how many times a dismiss function ran.
func (f *Fake) Dismissed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dismissed
}
