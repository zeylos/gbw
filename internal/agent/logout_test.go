package agent_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/session"
)

// skewClock models a suspend: the wall clock jumps and the timers do not.
type skewClock struct {
	*clipboard.FakeClock
	skew atomic.Int64
}

func (c *skewClock) Now() time.Time {
	return c.FakeClock.Now().Add(time.Duration(c.skew.Load()))
}

func (c *skewClock) suspend(d time.Duration) { c.skew.Add(int64(d)) }

func logoutEnv(t testing.TB, timeout uint64, edit ...func(*config.Config)) *env {
	t.Helper()
	return newEnv(t, envOpt{cfgEdit: func(c *config.Config) {
		c.LogoutTimeout = timeout
		c.ClipboardTimeout = 0
		for _, f := range edit {
			f(c)
		}
	}})
}

func (e *env) withSkewClock() *skewClock {
	e.t.Helper()
	sk := &skewClock{FakeClock: e.clk}
	e.opts.Clock = sk
	e.restart()
	return sk
}

func (e *env) setLogoutTimeout(n uint64) {
	e.t.Helper()
	e.cfg.LogoutTimeout = n
	e.saveConfig()
}

func (e *env) hasDB() bool {
	e.t.Helper()
	ok, err := session.DBExists(e.paths.Cache)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func (e *env) cacheFiles() []string {
	e.t.Helper()
	ents, err := os.ReadDir(e.paths.Cache)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, en := range ents {
		out = append(out, en.Name())
	}
	return out
}

func (e *env) state() (session.State, error) { return session.Load(e.paths.Cache) }

func (e *env) loggedInStatus() bool {
	return e.do(ipc.Action{Type: ipc.ActionStatus}).Status.LoggedIn
}

func (e *env) touch() { ok(e.t, e.do(ipc.Action{Type: ipc.ActionUnlock})) }

func (e *env) wantLoggedOut() {
	e.t.Helper()
	if e.hasDB() {
		e.t.Fatalf("the db still exists: %v", e.cacheFiles())
	}
	if _, err := e.state(); !errors.Is(err, session.ErrNotFound) {
		e.t.Fatalf("the session file still exists: %v", err)
	}
	if !e.locked() {
		e.t.Fatal("the agent is unlocked")
	}
}

func TestLogoutExpiryWhileRunning(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	st, err := e.state()
	n := e.clk.Now().Unix()
	if err != nil || st.LastUseUnix != n || st.DeadlineUnix != n+600 || st.WrittenUnix != n {
		t.Fatalf("%+v %v", st, err)
	}
	e.clk.Advance(599 * time.Second)
	if !e.hasDB() || e.locked() {
		t.Fatal("logged out too early")
	}
	e.clk.Advance(time.Second)
	e.wantLoggedOut()
	if e.loggedInStatus() {
		t.Fatal("status says logged in")
	}
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	if !e.hasDB() || e.locked() {
		t.Fatal("a new login does not work")
	}
}

func TestLogoutUseExtendsDeadline(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(500 * time.Second)
	e.touch()
	e.clk.Advance(500 * time.Second)
	if !e.hasDB() || e.locked() {
		t.Fatal("logged out although the agent was used")
	}
	e.clk.Advance(100 * time.Second)
	e.wantLoggedOut()
}

func TestLogoutExpiryAtRequestWithoutTick(t *testing.T) {
	e := logoutEnv(t, 600)
	sk := e.withSkewClock()
	e.login()
	sk.suspend(601 * time.Second)
	if e.loggedInStatus() {
		t.Fatal("status says logged in")
	}
	e.wantLoggedOut()
}

func TestLogoutTickAfterSuspend(t *testing.T) {
	e := logoutEnv(t, 600)
	sk := e.withSkewClock()
	e.start()
	e.login()
	sk.suspend(2 * time.Hour)
	if !e.hasDB() {
		t.Fatal("nothing runs during a suspend")
	}
	e.clk.Advance(60 * time.Second)
	e.wantLoggedOut()
}

func TestLogoutTickIsAtMostSixtySeconds(t *testing.T) {
	e := logoutEnv(t, 7200)
	sk := e.withSkewClock()
	e.start()
	e.login()
	sk.suspend(7201 * time.Second)
	e.clk.Advance(59 * time.Second)
	if !e.hasDB() {
		t.Fatal("the tick ran before 60 s")
	}
	e.clk.Advance(time.Second)
	e.wantLoggedOut()
}

func TestLogoutAbsentStateFileWithDB(t *testing.T) {
	e := logoutEnv(t, 0)
	e.login()
	e.setLogoutTimeout(600)
	e.restart()
	e.start()
	e.wantLoggedOut()
	if !strings.Contains(e.logs.text(), "logging out") {
		t.Fatal(e.logs.text())
	}
}

func TestLogoutStateFileRemovedWhileStopped(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.stop()
	if _, err := e.state(); err != nil {
		t.Fatal(err)
	}
	if err := session.Remove(e.paths.Cache); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.start()
	e.wantLoggedOut()
}

func TestLogoutStopKeepsSessionAndWritesExactValue(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(10 * time.Second)
	e.touch()
	e.stop()
	st, err := e.state()
	n := e.clk.Now().Unix()
	if err != nil || st.DeadlineUnix != n+600 || st.LastUseUnix != n || st.WrittenUnix != n {
		t.Fatalf("%+v %v", st, err)
	}
	if !e.hasDB() {
		t.Fatal("a stop removed the db")
	}
	e.restart()
	e.start()
	e.clk.Advance(100 * time.Second)
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if !e.hasDB() || e.locked() {
		t.Fatal("the session did not survive the restart")
	}
}

func TestLogoutDamagedStateFile(t *testing.T) {
	for name, content := range map[string]string{
		"garbage":       "not json",
		"empty":         "",
		"wrong version": `{"version":9,"last_use_unix":1,"deadline_unix":2,"written_unix":1}`,
		"unknown key":   `{"version":1,"last_use_unix":1,"deadline_unix":2,"written_unix":1,"x":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := logoutEnv(t, 600)
			e.start()
			e.login()
			e.stop()
			if err := os.WriteFile(session.Path(e.paths.Cache), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			e.restart()
			e.start()
			e.wantLoggedOut()
		})
	}
}

func TestLogoutClockSetBack(t *testing.T) {
	for _, tc := range []struct {
		back    time.Duration
		expired bool
	}{{100 * time.Second, false}, {121 * time.Second, true}} {
		e := logoutEnv(t, 6000)
		sk := e.withSkewClock()
		e.start()
		e.login()
		e.stop()
		sk.suspend(-tc.back)
		e.restart()
		e.start()
		if tc.expired {
			e.wantLoggedOut()
		} else if !e.hasDB() {
			t.Fatalf("a small clock change at %v logged out", tc.back)
		}
	}
}

func TestLogoutClockSetBackWhileRunning(t *testing.T) {
	e := logoutEnv(t, 6000)
	sk := e.withSkewClock()
	e.start()
	e.login()
	sk.suspend(-200 * time.Second)
	if e.loggedInStatus() {
		t.Fatal("the session lived after the clock went back")
	}
	e.wantLoggedOut()
}

func TestLogoutLowerTimeoutAfterRestart(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(100 * time.Second)
	e.stop()
	e.setLogoutTimeout(60)
	e.restart()
	e.start()
	e.wantLoggedOut()
}

func TestLogoutLowerTimeoutStillInside(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(100 * time.Second)
	e.stop()
	e.setLogoutTimeout(300)
	e.restart()
	e.start()
	if !e.hasDB() {
		t.Fatal("logged out too early")
	}
	e.clk.Advance(201 * time.Second)
	e.wantLoggedOut()
}

func TestLogoutHigherTimeoutCannotReviveExpiredSession(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(100 * time.Second)
	e.stop()
	e.setLogoutTimeout(6000)
	e.clk.Advance(600 * time.Second)
	e.restart()
	e.start()
	e.wantLoggedOut()
}

func TestLogoutHigherTimeoutDoesNotExtendInsideDeadline(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.stop()
	e.setLogoutTimeout(6000)
	e.restart()
	e.start()
	e.clk.Advance(599 * time.Second)
	if !e.hasDB() {
		t.Fatal("logged out too early")
	}
	e.clk.Advance(time.Second)
	e.wantLoggedOut()
}

func TestLogoutChangedTimeoutAppliesAtNextCall(t *testing.T) {
	e := logoutEnv(t, 6000)
	e.start()
	e.login()
	e.clk.Advance(100 * time.Second)
	e.setLogoutTimeout(50)
	if e.loggedInStatus() {
		t.Fatal("the lower timeout did not apply")
	}
	e.wantLoggedOut()
}

func TestLogoutOrphanDB(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	if err := db.New().Save(e.dbPath()); err != nil {
		t.Fatal(err)
	}
	if !e.hasDB() {
		t.Fatal("test setup")
	}
	e.do(ipc.Action{Type: ipc.ActionStatus})
	e.wantLoggedOut()
}

func TestLogoutRemovesEveryDBFileButNotTheConfig(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	other := e.paths.DBFile("https://old.example", "old@example.com")
	if err := db.New().Save(other); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(600 * time.Second)
	e.wantLoggedOut()
	for _, f := range e.cacheFiles() {
		if !strings.HasSuffix(f, ".lock") {
			t.Fatalf("a file stays: %v", e.cacheFiles())
		}
	}
	if _, err := os.Stat(e.dbPath() + ".lock"); err != nil {
		t.Fatalf("the lock file is gone: %v", err)
	}
	if _, _, err := config.Load(e.paths); err != nil {
		t.Fatalf("the config is gone: %v", err)
	}
	if _, err := os.Stat(e.paths.DeviceIDFile()); err != nil {
		t.Fatalf("the device id is gone: %v", err)
	}
}

func TestLogoutSecondAgentThatCannotBindKeepsTheDB(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	if err := session.Remove(e.paths.Cache); err != nil {
		t.Fatal(err)
	}
	second, err := agent.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Serve(context.Background()); !errors.Is(err, agent.ErrAlreadyRunning) {
		t.Fatalf("got %v", err)
	}
	if !e.hasDB() {
		t.Fatal("a second agent that could not bind removed the db")
	}
}

func TestLogoutDuringLoginLeavesNoDB(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	unlockDB, err := db.Lock(e.dbPath())
	if err != nil {
		t.Fatal(err)
	}
	e.pin.Pin(testPassword)
	res := make(chan ipc.Response, 1)
	go func() { res <- e.do(ipc.Action{Type: ipc.ActionLogin}) }()
	waitFor(t, func() bool { _, err := e.state(); return err == nil })
	// The agent saves the state before it arms the timer. A clock that advances in between fires nothing.
	waitFor(t, e.a.SessionTickArmedForTest)
	adv := make(chan struct{})
	go func() { e.clk.Advance(600 * time.Second); close(adv) }()
	waitFor(t, e.a.SyncLockHeldForTest)
	unlockDB()
	select {
	case r := <-res:
		isErr(t, r, "the agent was locked while the request waited")
	case <-time.After(10 * time.Second):
		t.Fatal("the login did not end")
	}
	select {
	case <-adv:
	case <-time.After(10 * time.Second):
		t.Fatal("the logout did not end")
	}
	e.wantLoggedOut()
}

func TestLogoutWriteRateLimit(t *testing.T) {
	for _, tc := range []struct {
		timeout  uint64
		interval time.Duration
	}{{20, time.Second}, {600, 30 * time.Second}, {2000, 60 * time.Second}, {100000, 60 * time.Second}} {
		e := logoutEnv(t, tc.timeout)
		e.login()
		first, err := e.state()
		if err != nil {
			t.Fatal(err)
		}
		e.clk.Advance(tc.interval - time.Second)
		e.touch()
		st, _ := e.state()
		if st.WrittenUnix != first.WrittenUnix {
			t.Fatalf("T=%d: a write before the interval", tc.timeout)
		}
		e.clk.Advance(time.Second)
		e.touch()
		st, _ = e.state()
		now := e.clk.Now().Unix()
		if st.WrittenUnix != now || st.LastUseUnix != now || st.DeadlineUnix != now+int64(tc.timeout) {
			t.Fatalf("T=%d: %+v at %d", tc.timeout, st, now)
		}
		e.touch()
		st2, _ := e.state()
		if st2 != st {
			t.Fatalf("T=%d: a second write in the same second", tc.timeout)
		}
	}
}

func TestLogoutDeadlineInMemoryIsExactBetweenWrites(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(10 * time.Second)
	e.touch()
	e.clk.Advance(599 * time.Second)
	if !e.hasDB() {
		t.Fatal("logged out too early")
	}
	e.clk.Advance(time.Second)
	e.wantLoggedOut()
}

func TestLogoutSSHLoginOnDemand(t *testing.T) {
	e := logoutEnv(t, 600)
	s := addSSH(t, e, 0)
	e.start()
	cl, _ := e.sshClient()
	e.pin.Pin(testPassword)
	ks, err := cl.List()
	if err != nil || len(ks) != 2 {
		t.Fatalf("%d keys: %v", len(ks), err)
	}
	if !e.hasDB() || e.locked() {
		t.Fatal("no login happened")
	}
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(601 * time.Second)
	e.wantLoggedOut()
	e.pin.Pin(testPassword)
	if _, err := cl.List(); err != nil {
		t.Fatalf("a second login on demand: %v", err)
	}
	if !e.hasDB() {
		t.Fatal("no login happened")
	}
}

func TestLogoutDisabledSSHKeepsTodaysBehaviour(t *testing.T) {
	e := logoutEnv(t, 0)
	addSSH(t, e, 0)
	e.start()
	cl, _ := e.sshClient()
	e.pin.Pin(testPassword)
	if _, err := cl.List(); err == nil {
		t.Fatal("an SSH request logged in although logout_timeout is 0")
	}
	if e.hasDB() {
		t.Fatal("a db exists")
	}
}

func TestLogoutLockTimeoutNotBelowLogoutTimeout(t *testing.T) {
	for _, lock := range []uint64{100, 200} {
		e := logoutEnv(t, 100, func(c *config.Config) { c.LockTimeout = lock })
		e.start()
		e.login()
		e.clk.Advance(100 * time.Second)
		e.wantLoggedOut()
		e.clk.Advance(200 * time.Second)
		e.wantLoggedOut()
	}
}

func TestLogoutDisabledLeavesNoFile(t *testing.T) {
	e := logoutEnv(t, 0)
	e.start()
	e.login()
	e.clk.Advance(30 * time.Second)
	e.touch()
	e.lockAndUnlock()
	e.stop()
	if _, err := e.state(); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("a session file exists: %v", err)
	}
	for _, f := range e.cacheFiles() {
		if f == session.FileName {
			t.Fatal(f)
		}
	}
	if !e.hasDB() {
		t.Fatal("the db is gone")
	}
}

func TestLogoutDisabledRemovesOldStateFile(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.stop()
	e.setLogoutTimeout(0)
	e.restart()
	e.start()
	if _, err := e.state(); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("the session file stays: %v", err)
	}
	if !e.hasDB() {
		t.Fatal("the db was removed")
	}
	e.clk.Advance(100000 * time.Second)
	if !e.hasDB() {
		t.Fatal("the db was removed")
	}
}

func TestLogoutClearsClipboard(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "clip-secret"}))
	if e.clip.get() != "clip-secret" {
		t.Fatal("test setup")
	}
	e.clk.Advance(600 * time.Second)
	e.wantLoggedOut()
	if e.clip.get() != "" {
		t.Fatal("the clipboard was not cleared")
	}
}

func TestLogoutSyncIsSilentWhenLoggedOut(t *testing.T) {
	e := logoutEnv(t, 600, func(c *config.Config) { c.SyncInterval = 60 })
	e.start()
	e.login()
	e.clk.Advance(600 * time.Second)
	e.wantLoggedOut()
	runs := e.a.SyncRunsForTest()
	e.clk.Advance(5 * time.Minute)
	waitFor(t, func() bool { return e.a.SyncRunsForTest() > runs })
	if strings.Contains(e.logs.text(), "failed to sync") {
		t.Fatalf("the sync timer logs an error after a logout:\n%s", e.logs.text())
	}
}

func TestLogoutNoStateWrittenWithoutLogin(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.do(ipc.Action{Type: ipc.ActionStatus})
	e.do(ipc.Action{Type: ipc.ActionUnlock})
	if _, err := e.state(); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("a session file exists without a login: %v", err)
	}
}

func TestLogoutNotificationSyncIsSilentWhenLoggedOut(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	e.clk.Advance(600 * time.Second)
	e.wantLoggedOut()
	runs := e.a.SyncRunsForTest()
	e.a.NotifySyncForTest()
	waitFor(t, func() bool { return e.a.SyncRunsForTest() > runs })
	if strings.Contains(e.logs.text(), "failed to sync") {
		t.Fatalf("the notification sync logs an error after a logout:\n%s", e.logs.text())
	}
}

func TestLogoutRequestsToLockedAgentDoNotKeepTheDB(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	cl, _ := e.sshClient()
	e.clk.Advance(500 * time.Second)
	e.pin.Cancel()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	if r := e.do(ipc.Action{Type: ipc.ActionUnlock}); r.Type != ipc.RespError {
		t.Fatalf("the cancelled unlock gave %+v", r)
	}
	if _, err := cl.List(); err == nil {
		t.Fatal("the SSH list worked on a locked agent with a cancelled dialogue")
	}
	e.clk.Advance(500 * time.Second)
	e.wantLoggedOut()
}

func TestLogoutUnlockOfLockedAgentCountsAsUse(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.clk.Advance(500 * time.Second)
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.clk.Advance(500 * time.Second)
	if !e.hasDB() {
		t.Fatal("logged out although the user unlocked the agent")
	}
	e.clk.Advance(100 * time.Second)
	e.wantLoggedOut()
}

func TestLogoutFailedRemovalRefusesRequestsUntilItWorks(t *testing.T) {
	e := logoutEnv(t, 600)
	e.start()
	e.login()
	var calls atomic.Int64
	var fail atomic.Bool
	fail.Store(true)
	e.a.SetRemoveForTest(func(p string) error {
		calls.Add(1)
		if fail.Load() {
			return errors.New("injected failure")
		}
		return os.Remove(p)
	})
	e.clk.Advance(600 * time.Second)
	waitFor(t, func() bool { return calls.Load() > 0 })
	waitFor(t, e.locked)
	if !e.hasDB() {
		t.Fatal("test setup: the removal did not fail")
	}
	cl, _ := e.sshClient()
	e.pin.Pin(testPassword, testPassword, testPassword, testPassword)
	const want = "the logout is not complete"
	before, dialogues := calls.Load(), len(e.pin.PinRequests())
	isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), want)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), want)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: "2.AAAA|AAAA|AAAA"}), want)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x"}), want)
	if _, err := cl.List(); err == nil {
		t.Fatal("the SSH list worked after a failed logout")
	}
	if calls.Load() <= before {
		t.Fatal("a request did not try the logout again")
	}
	if n := len(e.pin.PinRequests()); n != dialogues {
		t.Fatalf("%d password dialogues opened after a failed logout", n-dialogues)
	}
	fail.Store(false)
	e.do(ipc.Action{Type: ipc.ActionStatus})
	e.wantLoggedOut()
	e.login()
	if !e.hasDB() || e.locked() {
		t.Fatal("a new login does not work after the logout succeeded")
	}
}
