package agent

import (
	"errors"
	"os"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/session"
)

const (
	sessionTickMax      = 60 * time.Second
	sessionWriteMin     = time.Second
	sessionWriteMax     = 60 * time.Second
	sessionWriteDivisor = 20
)

// sessionState is the memory copy of the state file. Its mutex is a leaf: no code takes another lock while it holds it.
type sessionState struct {
	mu     sync.Mutex
	st     session.State
	have   bool
	closed bool
	// failed is true while a logout could not remove every db file. Each request tries the logout again.
	failed bool
	tick   clipboard.Timer
	gen    uint64
}

// logoutTimeout returns logout_timeout from the config as it is now. ok is false when the config does not load.
func (a *Agent) logoutTimeout() (t time.Duration, ok bool) {
	cfg, err := a.loadConfig()
	if err != nil {
		return 0, false
	}
	return timerDuration(cfg.LogoutTimeout), true
}

func sessionWriteInterval(t time.Duration) time.Duration {
	return min(max(t/sessionWriteDivisor, sessionWriteMin), sessionWriteMax)
}

func secs(d time.Duration) int64 { return int64(d / time.Second) }

// startSession runs once in Serve, after the agent owns its sockets. A db without a valid deadline is removed.
func (a *Agent) startSession() {
	t, ok := a.logoutTimeout()
	if !ok {
		return
	}
	cache := a.o.Paths.Cache
	if t == 0 {
		a.sessionRemoveFile()
		return
	}
	exists, err := session.DBExists(cache)
	if err != nil {
		a.logf("session: cannot read the cache directory: %v", err)
		return
	}
	if !exists {
		a.sessionRemoveFile()
		return
	}
	st, err := session.Load(cache)
	switch {
	case err != nil:
		a.logf("the session file is missing or damaged, logging out: %v", err)
	case st.Expired(a.clock.Now(), t):
		a.logf("logout timeout reached while the agent was stopped, logging out")
	default:
		a.sess.mu.Lock()
		a.sess.st, a.sess.have = st, true
		a.sess.mu.Unlock()
		a.armTick()
		return
	}
	a.logout()
}

func (a *Agent) sessionRemoveFile() {
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	a.sessionResetLocked()
	if err := session.Remove(a.o.Paths.Cache); err != nil {
		a.logf("session: cannot remove the session file: %v", err)
	}
}

func (a *Agent) sessionResetLocked() {
	a.sess.have = false
	a.sess.st = session.State{}
	a.sess.gen++
	if a.sess.tick != nil {
		a.sess.tick.Stop()
		a.sess.tick = nil
	}
}

// enforceSession logs out when the session ended. It reports whether it did.
func (a *Agent) enforceSession() bool {
	a.sess.mu.Lock()
	failed := a.sess.failed
	a.sess.mu.Unlock()
	if failed {
		a.logout()
		return true
	}
	t, ok := a.logoutTimeout()
	if !ok {
		return false
	}
	if t == 0 {
		a.sess.mu.Lock()
		had := a.sess.have
		a.sess.mu.Unlock()
		if had {
			a.sessionRemoveFile()
		}
		return false
	}
	now := a.clock.Now()
	a.sess.mu.Lock()
	st, have := a.sess.st, a.sess.have
	a.sess.mu.Unlock()
	switch {
	case have && st.Expired(now, t):
		a.logf("logout timeout reached, logging out")
	case !have:
		exists, err := session.DBExists(a.o.Paths.Cache)
		if err != nil || !exists {
			return false
		}
		a.logf("the local db has no session deadline, logging out")
	default:
		return false
	}
	a.logout()
	return true
}

// sessionGate runs enforceSession and refuses the request while a logout is incomplete.
func (a *Agent) sessionGate() error {
	a.enforceSession()
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	if a.sess.failed {
		return errors.New(textLogoutFailed)
	}
	return nil
}

// touchSession moves the deadline to now + logout_timeout. It writes the file only when the stored time is old, so
// that a busy client does not cause a write for each request. A file that is a little old gives an earlier deadline.
// A locked agent is not in use: a request without a secret must not keep the db.
func (a *Agent) touchSession() {
	t, ok := a.logoutTimeout()
	if !ok || t == 0 || !a.unlocked() {
		return
	}
	now := a.clock.Now()
	n := now.Unix()
	a.sess.mu.Lock()
	if !a.sess.have || a.sess.closed || a.sess.st.Expired(now, t) {
		a.sess.mu.Unlock()
		return
	}
	st := &a.sess.st
	st.LastUseUnix, st.DeadlineUnix = n, n+secs(t)
	if n-st.WrittenUnix >= secs(sessionWriteInterval(t)) {
		st.WrittenUnix = n
		if err := session.Save(a.o.Paths.Cache, *st); err != nil {
			a.logf("session: cannot write the session file: %v", err)
		}
	}
	armed := a.sess.tick != nil
	a.sess.mu.Unlock()
	if !armed {
		a.armTick()
	}
}

// beginSession writes the state of a new login. It must run before the db is saved, so that no db exists without a deadline.
func (a *Agent) beginSession(cfg config.Config) error {
	t := timerDuration(cfg.LogoutTimeout)
	if t == 0 {
		return nil
	}
	n := a.clock.Now().Unix()
	st := session.State{Version: session.Version, LastUseUnix: n, DeadlineUnix: n + secs(t), WrittenUnix: n}
	a.sess.mu.Lock()
	if a.sess.closed {
		a.sess.mu.Unlock()
		return errors.New(textLockedDuring)
	}
	if err := session.Save(a.o.Paths.Cache, st); err != nil {
		a.sess.mu.Unlock()
		return wrap("failed to save the session state", err)
	}
	a.sess.st, a.sess.have = st, true
	a.sess.mu.Unlock()
	a.armTick()
	return nil
}

// sessionLive is false when a logout removed the session after beginSession.
func (a *Agent) sessionLive(cfg config.Config) bool {
	if cfg.LogoutTimeout == 0 {
		return true
	}
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	return a.sess.have
}

func (a *Agent) armTick() {
	t, ok := a.logoutTimeout()
	if !ok || t == 0 {
		return
	}
	now := a.clock.Now().Unix()
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	if a.sess.tick != nil {
		a.sess.tick.Stop()
		a.sess.tick = nil
	}
	a.sess.gen++
	if !a.sess.have || a.sess.closed {
		return
	}
	d := min(time.Duration(a.sess.st.EffectiveDeadline(t)-now)*time.Second, sessionTickMax)
	d = max(d, time.Second)
	gen := a.sess.gen
	a.sess.tick = a.clock.AfterFunc(d, func() { a.tickFired(gen) })
}

// tickFired compares the wall clock. A suspended machine does not advance the timers, so the wall clock is the only
// proof of the time that passed.
func (a *Agent) tickFired(gen uint64) {
	a.sess.mu.Lock()
	if gen != a.sess.gen {
		a.sess.mu.Unlock()
		return
	}
	a.sess.tick = nil
	a.sess.mu.Unlock()
	if a.enforceSession() {
		return
	}
	a.armTick()
}

// sessionShutdown writes the exact state at an agent stop. A stop only locks: the next start decides.
func (a *Agent) sessionShutdown() {
	t, ok := a.logoutTimeout()
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	a.sess.closed = true
	a.sess.gen++
	if a.sess.tick != nil {
		a.sess.tick.Stop()
		a.sess.tick = nil
	}
	if !ok || t == 0 || !a.sess.have {
		return
	}
	a.sess.st.WrittenUnix = max(a.clock.Now().Unix(), a.sess.st.WrittenUnix)
	if err := session.Save(a.o.Paths.Cache, a.sess.st); err != nil {
		a.logf("session: cannot write the session file: %v", err)
	}
}

// logout locks the agent and removes the local db files and the session file. The config and the device id stay.
func (a *Agent) logout() {
	a.lock()
	a.stopNotifications()
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if cfg, err := a.loadConfig(); err == nil {
		if unlock, err := db.Lock(a.dbPath(cfg)); err == nil {
			defer unlock()
		} else {
			a.logf("logout: cannot lock the db: %v", err)
		}
	}
	files, err := session.DBFiles(a.o.Paths.Cache)
	failed := err != nil
	if err != nil {
		a.logf("logout: cannot list the db files: %v", err)
	}
	for _, f := range files {
		if err := a.removeFile(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = true
			a.logf("logout: cannot remove %s: %v", f, err)
		}
	}
	a.sess.mu.Lock()
	a.sess.failed = failed
	if !failed {
		a.sessionResetLocked()
		if err := session.Remove(a.o.Paths.Cache); err != nil {
			a.logf("logout: cannot remove the session file: %v", err)
		}
	}
	a.sess.mu.Unlock()
	a.mu.Lock()
	a.digest, a.haveDigest, a.lastSync = [32]byte{}, false, time.Time{}
	a.mu.Unlock()
}

func (a *Agent) removeFile(path string) error {
	if f := a.testRemove.Load(); f != nil {
		return (*f)(path)
	}
	return os.Remove(path)
}

// syncQuiet reports whether a failed sync needs no log line: the session ended, so no db exists.
func (a *Agent) syncQuiet() bool {
	t, ok := a.logoutTimeout()
	if !ok || t == 0 {
		return false
	}
	exists, err := session.DBExists(a.o.Paths.Cache)
	return err == nil && !exists
}
