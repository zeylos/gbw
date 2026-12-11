package agent

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeylos/gbw/internal/clipboard"
)

const (
	backoffFailures = 3
	backoffWindow   = 10 * time.Second
	backoffPause    = 30 * time.Second
)

type backoffError struct {
	secs int
	key  bool
}

func (e *backoffError) Error() string {
	if e.key {
		return fmt.Sprintf("too many cancelled or failed security key prompts; try again in %d seconds", e.secs)
	}
	return fmt.Sprintf("too many cancelled or failed master password prompts; try again in %d seconds", e.secs)
}

// repromptGuard counts the cancelled and failed reprompt dialogues of all connections. Login and unlock dialogues do not use it.
type repromptGuard struct {
	clock clipboard.Clock
	mu    sync.Mutex
	fails []time.Time
	until time.Time
	// key is true when the dialogues use the security key. It only selects the text of the refusal.
	key atomic.Bool
}

func (g *repromptGuard) remaining(now time.Time) error {
	if now.Before(g.until) {
		return &backoffError{secs: int((g.until.Sub(now) + time.Second - 1) / time.Second), key: g.key.Load()}
	}
	return nil
}

func (g *repromptGuard) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.remaining(g.clock.Now())
}

// fail records one failed dialogue. It returns the refusal error when this failure starts the pause.
func (g *repromptGuard) fail() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	kept := g.fails[:0]
	for _, t := range g.fails {
		if now.Sub(t) < backoffWindow {
			kept = append(kept, t)
		}
	}
	g.fails = append(kept, now)
	if len(g.fails) < backoffFailures {
		return nil
	}
	g.fails = nil
	g.until = now.Add(backoffPause)
	return g.remaining(now)
}

func (g *repromptGuard) succeed() {
	g.mu.Lock()
	g.fails = nil
	g.mu.Unlock()
}
