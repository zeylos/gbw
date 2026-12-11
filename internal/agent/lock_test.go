package agent_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/pinentry"
)

// blockRunner is a pinentry that waits for an answer, and counts the dialogues that run at the same time.
type blockRunner struct {
	answers chan string
	started chan struct{}
	cur     atomic.Int32
	max     atomic.Int32
	calls   atomic.Int32
	ctxDone atomic.Int32
}

func newBlockRunner() *blockRunner {
	return &blockRunner{answers: make(chan string, 8), started: make(chan struct{}, 8)}
}

func (b *blockRunner) GetPin(ctx context.Context, req pinentry.Request) (*locked.Buffer, error) {
	n := b.cur.Add(1)
	for {
		m := b.max.Load()
		if n <= m || b.max.CompareAndSwap(m, n) {
			break
		}
	}
	b.calls.Add(1)
	b.started <- struct{}{}
	defer b.cur.Add(-1)
	select {
	case <-ctx.Done():
		b.ctxDone.Add(1)
		return nil, ctx.Err()
	case a := <-b.answers:
		return locked.FromBytes([]byte(a))
	}
}

func (b *blockRunner) Confirm(context.Context, pinentry.Request) (bool, error) { return false, nil }
func (b *blockRunner) ShowMessage(context.Context, pinentry.Request) (func(), <-chan struct{}, error) {
	return func() {}, nil, nil
}

func blockEnv(t testing.TB) (*env, *blockRunner) {
	br := newBlockRunner()
	e := newEnv(t, envOpt{pinentry: func(string) pinentry.Runner { return br }})
	br.answers <- testPassword
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	<-br.started
	return e, br
}

func waitStarted(t testing.TB, br *blockRunner) {
	t.Helper()
	select {
	case <-br.started:
	case <-time.After(10 * time.Second):
		t.Fatal("no prompt started")
	}
}

func TestLockDestroysKeys(t *testing.T) {
	e := newEnv(t).loggedIn()
	v := e.a.VaultForTest()
	if v == nil {
		t.Fatal("no vault")
	}
	en := e.entry("github")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if e.a.VaultForTest() != nil {
		t.Fatal("vault kept")
	}
	if _, err := v.Decrypt(*en.Login.Username, nil, ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("the old vault still works: %v", err)
	}
	isErr(t, e.decrypt(*en.Login.Username), "failed to find decryption keys")
}

func TestLockDuringManyDecrypts(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("github")
	var wg sync.WaitGroup
	var plain, lockedN atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 5; j++ {
				r := e.decrypt(*en.Login.Username)
				switch {
				case r.Type == ipc.RespDecrypt && r.Plaintext == "octo":
					plain.Add(1)
				case r.Type == ipc.RespError && strings.Contains(r.Error, "failed to find decryption keys"):
					lockedN.Add(1)
				default:
					t.Errorf("unexpected %+v", r)
					return
				}
			}
		}()
	}
	close(start)
	time.Sleep(5 * time.Millisecond)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	wg.Wait()
	if plain.Load()+lockedN.Load() != 1000 {
		t.Fatalf("%d + %d", plain.Load(), lockedN.Load())
	}
	isErr(t, e.decrypt(*en.Login.Username), "failed to find decryption keys")
}

func TestLockCancelsPendingUnlock(t *testing.T) {
	e, br := blockEnv(t)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	res := make(chan ipc.Response, 1)
	go func() { res <- e.do(ipc.Action{Type: ipc.ActionUnlock}) }()
	waitStarted(t, br)
	// cheap requests are not blocked by the pending prompt
	if r := e.do(ipc.Action{Type: ipc.ActionVersion}); r.Type != ipc.RespVersion {
		t.Fatalf("%+v", r)
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
	if !e.do(ipc.Action{Type: ipc.ActionStatus}).Status.Locked {
		t.Fatal("status")
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	select {
	case r := <-res:
		isErr(t, r, "the agent was locked while the request waited")
	case <-time.After(10 * time.Second):
		t.Fatal("unlock did not end")
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
	// the answer that arrives late does not unlock the agent
	br.answers <- testPassword
	time.Sleep(20 * time.Millisecond)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
}

func TestLockCancelsPendingReprompt(t *testing.T) {
	e, br := blockEnv(t)
	en := e.entry("careful")
	res := make(chan ipc.Response, 1)
	go func() { res <- e.decrypt(*en.Login.Password) }()
	waitStarted(t, br)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	select {
	case r := <-res:
		if r.Type != ipc.RespError {
			t.Fatalf("a locked agent returned %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("decrypt did not end")
	}
}

func TestOnePromptAtATime(t *testing.T) {
	e, br := blockEnv(t)
	careful, careful2 := e.entry("careful"), e.entry("careful2")
	var wg sync.WaitGroup
	results := make(chan ipc.Response, 2)
	for _, cs := range []string{*careful.Login.Password, *careful2.Login.Password} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- e.decrypt(cs) }()
	}
	waitStarted(t, br)
	time.Sleep(50 * time.Millisecond)
	if br.max.Load() != 1 {
		t.Fatalf("%d dialogues at the same time", br.max.Load())
	}
	br.answers <- testPassword
	waitStarted(t, br)
	br.answers <- testPassword
	wg.Wait()
	for i := 0; i < 2; i++ {
		if r := <-results; r.Type != ipc.RespDecrypt {
			t.Fatalf("%+v", r)
		}
	}
	if br.max.Load() != 1 {
		t.Fatalf("%d dialogues at the same time", br.max.Load())
	}
}

func TestClientDisconnectCancelsPrompt(t *testing.T) {
	e, br := blockEnv(t)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.start()
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionUnlock}))
	}()
	waitStarted(t, br)
	c.Close()
	<-done
	deadline := time.Now().Add(10 * time.Second)
	for br.ctxDone.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the pinentry kept running after the client left")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// the flow slot is free again
	br.answers <- testPassword
	c2, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	r, err := c2.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionUnlock}))
	if err != nil || r.Type != ipc.RespAck {
		t.Fatalf("%+v %v", r, err)
	}
}

// ---- timers ----

func lockEnv(t testing.TB, lockTimeout, syncInterval uint64) *env {
	return newEnv(t, envOpt{cfgEdit: func(c *config.Config) { c.LockTimeout, c.SyncInterval = lockTimeout, syncInterval }})
}

func (e *env) locked() bool { return e.do(ipc.Action{Type: ipc.ActionStatus}).Status.Locked }

func TestLockTimeoutFires(t *testing.T) {
	e := lockEnv(t, 100, 0).loggedIn()
	e.clk.Advance(99 * time.Second)
	if e.locked() {
		t.Fatal("locked early")
	}
	e.clk.Advance(2 * time.Second)
	if !e.locked() {
		t.Fatal("not locked after lock_timeout")
	}
	isErr(t, e.decrypt("2.x|y|z"), "failed to find decryption keys")
}

func TestLockTimeoutResetRules(t *testing.T) {
	e := lockEnv(t, 100, 0).loggedIn()
	en := e.entry("github")
	actions := []struct {
		name  string
		act   func()
		reset bool
	}{
		{"decrypt", func() { ok2(t, e.decrypt(*en.Login.Username).Type == ipc.RespDecrypt) }, true},
		{"encrypt", func() { ok2(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x"}).Type == ipc.RespEncrypt) }, true},
		{"clipboard_store", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "x"})) }, true},
		{"unlock (already unlocked)", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock})) }, true},
		{"login (no-op)", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionLogin})) }, true},
		{"register (no-op)", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionRegister})) }, true},
		{"check_lock", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock})) }, false},
		{"sync", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionSync})) }, false},
		{"version", func() { e.do(ipc.Action{Type: ipc.ActionVersion}) }, false},
		{"status", func() { e.do(ipc.Action{Type: ipc.ActionStatus}) }, false},
		{"clipboard_clear", func() { ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardClear})) }, false},
	}
	for _, a := range actions {
		e.lockAndUnlock() // timer starts at 100 s
		e.clk.Advance(60 * time.Second)
		a.act()
		e.clk.Advance(60 * time.Second) // 120 s since unlock, 60 s since the action
		if got := !e.locked(); got != a.reset {
			t.Errorf("%s: unlocked after 120 s = %v, want %v", a.name, got, a.reset)
		}
	}
}

func ok2(t testing.TB, v bool) {
	t.Helper()
	if !v {
		t.Fatal("action failed")
	}
}

func TestFailedActionDoesNotResetTimer(t *testing.T) {
	e := lockEnv(t, 100, 0).loggedIn()
	e.clk.Advance(60 * time.Second)
	isErr(t, e.decrypt("2.x|y|z"), "does not know")
	e.clk.Advance(60 * time.Second)
	if !e.locked() {
		t.Fatal("a failed decrypt reset the timer")
	}
}

func TestLockTimeoutIsReadFromConfig(t *testing.T) {
	e := lockEnv(t, 1000, 0).loggedIn()
	e.cfg.LockTimeout = 30
	e.saveConfig()
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	en := e.entry("github")
	e.decrypt(*en.Login.Username) // reset with the new value
	e.clk.Advance(31 * time.Second)
	if !e.locked() {
		t.Fatal("the new lock_timeout was not used")
	}
}

func TestLockClearsClipboardAndTimer(t *testing.T) {
	e := lockEnv(t, 100, 0).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "secret-clip"}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if e.clip.get() != "" {
		t.Fatal("lock did not clear the clipboard")
	}
	// the timer of the old session must not lock a new session early
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.clk.Advance(99 * time.Second)
	if e.locked() {
		t.Fatal("stale timer")
	}
}

func TestSyncTimer(t *testing.T) {
	e := lockEnv(t, 3600, 60).loggedIn()
	e.start()
	syncs := func() int { return len(e.srv.RequestsTo("GET", "/api/sync")) }
	base := syncs()
	e.clk.Advance(59 * time.Second)
	time.Sleep(50 * time.Millisecond)
	if syncs() != base {
		t.Fatal("synced early")
	}
	e.clk.Advance(2 * time.Second)
	waitFor(t, func() bool { return syncs() == base+1 })
	e.clk.Advance(60 * time.Second)
	waitFor(t, func() bool { return syncs() == base+2 })
	// sync timer does not reset the lock timer and works while locked
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.clk.Advance(60 * time.Second)
	waitFor(t, func() bool { return syncs() == base+3 })
	waitFor(t, func() bool { return e.loadDB().MAC == "" })
}

func TestSyncIntervalZeroDisablesTimer(t *testing.T) {
	e := lockEnv(t, 3600, 0).loggedIn()
	e.start()
	base := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.clk.Advance(10 * 24 * time.Hour)
	time.Sleep(100 * time.Millisecond)
	if n := len(e.srv.RequestsTo("GET", "/api/sync")); n != base {
		t.Fatalf("synced %d times", n-base)
	}
}

func TestSyncTimerErrorsAreLoggedOnly(t *testing.T) {
	e := lockEnv(t, 3600, 60)
	e.start() // not logged in: every sync fails
	e.clk.Advance(61 * time.Second)
	waitFor(t, func() bool { return strings.Contains(e.logs.text(), "failed to sync") })
	if len(e.pin.PinRequests()) != 0 {
		t.Fatal("the sync timer prompted")
	}
}

func waitFor(t testing.TB, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
