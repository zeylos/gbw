package agent

import (
	"time"

	"github.com/zeylos/gbw/internal/keys"
)

// VaultForTest returns the live vault, or nil when the agent is locked.
func (a *Agent) VaultForTest() *keys.Vault {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vault
}

// SetNotifyTimingForTest shortens the sync gap and the reconnect backoff. A zero value keeps the default.
func (a *Agent) SetNotifyTimingForTest(syncGap, backoffMin, backoffMax, stable time.Duration) {
	a.notif.mu.Lock()
	a.notif.timing = notifyTiming{syncGap, backoffMin, backoffMax, stable}
	a.notif.mu.Unlock()
}

// SetPasskeyPlatform replaces the platform check of the passkey mode. The result restores the old value.
func SetPasskeyPlatform(supported bool) func() {
	old := passkeyPlatform
	passkeyPlatform = supported
	return func() { passkeyPlatform = old }
}

// NotifySyncForTest runs the sync that a hub notification starts.
func (a *Agent) NotifySyncForTest() { a.notifySync() }

// SetRemoveForTest replaces the file removal of the logout. Nil restores os.Remove.
func (a *Agent) SetRemoveForTest(f func(string) error) {
	if f == nil {
		a.testRemove.Store(nil)
		return
	}
	a.testRemove.Store(&f)
}

// SyncRunsForTest counts the background syncs that ended, with or without an error.
func (a *Agent) SyncRunsForTest() int64 { return a.syncRuns.Load() }

// SessionTickArmedForTest is true while the timer of the automatic logout waits on the clock.
func (a *Agent) SessionTickArmedForTest() bool {
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	return a.sess.tick != nil
}

// SyncLockHeldForTest is true while a sync or a logout holds the sync mutex, for example while it waits for the db lock.
func (a *Agent) SyncLockHeldForTest() bool {
	if a.syncMu.TryLock() {
		a.syncMu.Unlock()
		return false
	}
	return true
}
