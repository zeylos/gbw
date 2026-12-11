// Package locked keeps secret bytes in memory that the Go heap and the
// garbage collector do not manage.
package locked

import (
	"errors"
	"runtime"
	"sync"
)

// MaxSize is the largest size of a Buffer in bytes.
const MaxSize = 1 << 20

// ErrSize means that the requested size is out of range.
var ErrSize = errors.New("locked: size out of range (1..MaxSize)")

// ErrUnsupported means that the platform has no protected memory.
var ErrUnsupported = errors.New("locked: platform not supported")

// OnLockFailure is called once when mlock fails. Set it before the first
// Buffer is created. The default does nothing.
var OnLockFailure func(error)

var lockFailureOnce sync.Once

func reportLockFailure(err error) {
	lockFailureOnce.Do(func() {
		if f := OnLockFailure; f != nil {
			f(err)
		}
	})
}

// ErrDestroyed means that the buffer is nil or already destroyed.
var ErrDestroyed = errors.New("locked: buffer destroyed")

// Buffer holds secret bytes outside the Go heap. The data ends at a guard
// page, so a write past the end faults at once.
//
// The only way to reach the bytes is With. Destroy waits for running With
// calls, so a use after release is not possible through this API.
type Buffer struct {
	mu     sync.RWMutex
	region []byte
	data   []byte
	locked bool
}

// New returns a zero-filled Buffer of size bytes. The size must be in
// the range 1 to MaxSize.
func New(size int) (*Buffer, error) {
	if size < 1 || size > MaxSize {
		return nil, ErrSize
	}
	region, data, locked, err := alloc(size)
	if err != nil {
		return nil, err
	}
	b := &Buffer{region: region, data: data, locked: locked}
	runtime.SetFinalizer(b, (*Buffer).Destroy)
	return b, nil
}

// NewFrom creates a Buffer of size bytes and calls fill with its memory.
// If fill fails, NewFrom destroys the buffer and returns the error. The
// same rules as for With apply to fill.
func NewFrom(size int, fill func(p []byte) error) (*Buffer, error) {
	b, err := New(size)
	if err != nil {
		return nil, err
	}
	if err := b.With(fill); err != nil {
		b.Destroy()
		return nil, err
	}
	return b, nil
}

// FromBytes copies src into a new Buffer and wipes src on every path.
func FromBytes(src []byte) (*Buffer, error) {
	defer Wipe(src)
	return NewFrom(len(src), func(p []byte) error {
		copy(p, src)
		return nil
	})
}

// With calls fn with the live slice, which fn can read and write. The
// buffer cannot be destroyed until fn returns. fn must not keep the slice
// and must not call a method of the same Buffer, because Destroy can wait
// for the lock between two read locks.
func (b *Buffer) With(fn func(p []byte) error) error {
	if b == nil {
		return ErrDestroyed
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	defer runtime.KeepAlive(b)
	if b.data == nil {
		return ErrDestroyed
	}
	return fn(b.data)
}

// Len returns the size in bytes. It returns 0 after Destroy.
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.data)
}

// Locked reports whether mlock succeeded for the buffer.
func (b *Buffer) Locked() bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.data != nil && b.locked
}

// Clone returns an independent copy of the buffer.
func (b *Buffer) Clone() (*Buffer, error) {
	if b == nil {
		return nil, ErrDestroyed
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.data == nil {
		return nil, ErrDestroyed
	}
	return NewFrom(len(b.data), func(p []byte) error {
		copy(p, b.data)
		return nil
	})
}

// Destroy wipes and releases the memory. It waits for running With
// calls. It is idempotent and safe on nil.
func (b *Buffer) Destroy() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.region == nil {
		return
	}
	Wipe(b.data)
	free(b.region, b.data, b.locked)
	b.region, b.data, b.locked = nil, nil, false
	runtime.SetFinalizer(b, nil)
}

// Wipe overwrites p with zeros.
func Wipe(p []byte) {
	clear(p)
	runtime.KeepAlive(p)
}
