package clipboard

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/sanitize"
)

// Manager copies a secret and clears it when the clipboard still holds it.
// It keeps an HMAC-SHA256 of the text under a random key of the process, never the text. An unsalted hash would let
// a reader of the memory recover a short secret by brute force.
type Manager struct {
	clock   Clock
	timeout time.Duration
	detect  func(env map[string]string) (Backend, error)

	// OnError receives errors of the timer. Set it before the first Store.
	OnError func(error)
	// OnInfo receives one line the first time the manager uses a tool path. Set it before the first Store.
	OnInfo func(string)

	mu      sync.Mutex
	backend Backend
	sum     [sha256.Size]byte
	macKey  *locked.Buffer
	seen    map[string]bool
	pending bool
	gen     uint64
	timer   Timer
}

// NewManager makes a Manager. A timeout of 0 disables the automatic clear.
func NewManager(clock Clock, timeout time.Duration) *Manager {
	return &Manager{
		clock:   clock,
		timeout: timeout,
		detect: func(env map[string]string) (Backend, error) {
			return Detect(env, exec.LookPath)
		},
	}
}

// NewManagerWithDetect works as NewManager, but detect selects the backend. It is for tests of the agent.
func NewManagerWithDetect(clock Clock, timeout time.Duration, detect func(env map[string]string) (Backend, error)) *Manager {
	m := NewManager(clock, timeout)
	m.detect = detect
	return m
}

// SetTimeout changes the clear delay of later Store calls. 0 disables the automatic clear.
func (m *Manager) SetTimeout(timeout time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.timeout = timeout
}

// Store copies text and arms the clear timer. The caller owns text and must
// wipe it.
func (m *Manager) Store(ctx context.Context, env map[string]string, text []byte) error {
	if len(text) > MaxText {
		return ErrTooLarge
	}
	b, err := m.detect(env)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.noteTool(b)
	sum, err := m.mac(text)
	if err != nil {
		return err
	}
	if err := b.Copy(ctx, text); err != nil {
		return err
	}
	m.stopTimer()
	m.gen++
	m.backend = b
	m.sum = sum
	m.pending = true
	if m.timeout > 0 {
		gen := m.gen
		m.timer = m.clock.AfterFunc(m.timeout, func() { m.expire(gen) })
	}
	return nil
}

// ClearNow clears the clipboard when it still holds the stored text. It does
// nothing when no text is stored.
func (m *Manager) ClearNow(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopTimer()
	return m.clearLocked(ctx)
}

func (m *Manager) expire(gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen != m.gen {
		return
	}
	m.timer = nil
	if err := m.clearLocked(context.Background()); err != nil && m.OnError != nil {
		m.OnError(fmt.Errorf("clipboard clear: %w", err))
	}
}

func (m *Manager) stopTimer() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

// clearLocked fails closed: when the tool cannot read the clipboard, it clears.
func (m *Manager) clearLocked(ctx context.Context) error {
	if !m.pending {
		return nil
	}
	if data, err := m.backend.Paste(ctx); err == nil {
		sum, merr := m.mac(data)
		wipe(data)
		if merr == nil && subtle.ConstantTimeCompare(sum[:], m.sum[:]) != 1 {
			m.forget()
			return nil
		}
	}
	if err := m.backend.Clear(ctx); err != nil {
		return err
	}
	m.forget()
	return nil
}

func (m *Manager) forget() {
	m.pending = false
	m.sum = [sha256.Size]byte{}
	m.backend = nil
	m.gen++
}

// mac needs m.mu. The key stays in locked memory; the HMAC state that the standard library builds from it does not.
func (m *Manager) mac(text []byte) (sum [sha256.Size]byte, err error) {
	if m.macKey == nil {
		k, err := locked.NewFrom(sha256.Size, func(p []byte) error {
			_, err := rand.Read(p)
			return err
		})
		if err != nil {
			return sum, fmt.Errorf("clipboard: cannot make the hash key: %w", err)
		}
		m.macKey = k
	}
	err = m.macKey.With(func(k []byte) error {
		h := hmac.New(sha256.New, k)
		h.Write(text)
		h.Sum(sum[:0])
		return nil
	})
	return sum, err
}

type pathed interface{ Paths() []string }

// noteTool logs the resolved path of each tool once: the path comes from the PATH of the process that started the agent.
func (m *Manager) noteTool(b Backend) {
	p, ok := b.(pathed)
	if !ok || m.OnInfo == nil {
		return
	}
	for _, path := range p.Paths() {
		if m.seen[path] {
			continue
		}
		if m.seen == nil {
			m.seen = map[string]bool{}
		}
		m.seen[path] = true
		m.OnInfo(fmt.Sprintf("clipboard tool %s: %s", b.Name(), sanitize.Message(path)))
	}
}
