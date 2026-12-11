package agent_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
	"github.com/zeylos/gbw/internal/notifications"
)

func (e *env) syncs() int { return len(e.srv.RequestsTo("GET", "/api/sync")) }

func (e *env) hubUp() { waitFor(e.t, func() bool { return e.srv.HubConnections(e.acct) == 1 }) }

func startedEnv(t *testing.T, o ...envOpt) *env {
	e := newEnv(t, o...)
	e.start()
	e.login()
	return e
}

func TestNotificationsSubscribeAfterLogin(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	time.Sleep(100 * time.Millisecond)
	if n := e.srv.HubConnections(e.acct); n != 1 {
		t.Fatalf("%d connections", n)
	}
	if h := e.srv.HubHandshakes(); len(h) != 1 {
		t.Fatalf("%d handshakes", len(h))
	}
	reqs := e.srv.RequestsTo("GET", "/notifications/hub")
	if len(reqs) != 1 {
		t.Fatalf("%d hub requests", len(reqs))
	}
	if reqs[0].Header.Get("Bitwarden-Client-Name") != "cli" || !strings.HasPrefix(reqs[0].Header.Get("User-Agent"), "gbw/") {
		t.Fatalf("headers %v", reqs[0].Header)
	}
}

func TestNotificationSyncsOnce(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	base := e.syncs()
	e.srv.Notify(e.acct, 0)
	waitFor(t, func() bool { return e.syncs() == base+1 })
	time.Sleep(300 * time.Millisecond)
	if n := e.syncs(); n != base+1 {
		t.Fatalf("%d syncs for one notification", n-base)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
}

func TestNotificationSyncWorksWhileLocked(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	base := e.syncs()
	e.srv.Notify(e.acct, 5)
	waitFor(t, func() bool { return e.syncs() == base+1 })
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "locked")
}

func TestNotificationSyncResetsTimer(t *testing.T) {
	e := startedEnv(t, envOpt{cfgEdit: func(c *config.Config) { c.SyncInterval = 100 }})
	e.hubUp()
	base := e.syncs()
	e.clk.Advance(90 * time.Second)
	e.srv.Notify(e.acct, 5)
	waitFor(t, func() bool { return e.syncs() == base+1 })
	// The timer restarted at the notification: 90 s later it has not fired.
	time.Sleep(100 * time.Millisecond)
	e.clk.Advance(90 * time.Second)
	time.Sleep(200 * time.Millisecond)
	if n := e.syncs(); n != base+1 {
		t.Fatalf("timer fired early: %d syncs", n-base)
	}
	e.clk.Advance(20 * time.Second)
	waitFor(t, func() bool { return e.syncs() == base+2 })
}

func TestNotificationLogoutLocks(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	e.srv.Notify(e.acct, 11)
	waitFor(t, func() bool { return e.do(ipc.Action{Type: ipc.ActionCheckLock}).Type == ipc.RespError })
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "locked")
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}); !st.Status.Locked {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(e.logs.text(), "asked for a logout") {
		t.Fatal(e.logs.text())
	}
}

func TestNotificationHubDown(t *testing.T) {
	const marker = "TOKENMARKER"
	dead := "http://127.0.0.1:19259/notifications"
	e := startedEnv(t, envOpt{cfgEdit: func(c *config.Config) { c.NotificationsRaw = &dead }})
	for i := 0; i < 3; i++ {
		ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
		time.Sleep(150 * time.Millisecond)
	}
	waitFor(t, func() bool { return strings.Contains(e.logs.text(), "failed to subscribe to notifications") })
	time.Sleep(200 * time.Millisecond)
	if n := strings.Count(e.logs.text(), "failed to subscribe to notifications"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, e.logs.text())
	}
	tok := *e.loadDB().AccessToken
	if strings.Contains(e.logs.text(), tok) || strings.Contains(e.logs.text(), "access_token") || strings.Contains(e.logs.text(), marker) {
		t.Fatalf("log leaks the hub URL:\n%s", e.logs.text())
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
}

func TestNotificationReconnectAtNextSync(t *testing.T) {
	e := startedEnv(t)
	e.a.SetNotifyTimingForTest(0, 700*time.Millisecond, 0, 0)
	e.hubUp()
	e.srv.HubDrop(e.acct)
	waitFor(t, func() bool { return strings.Contains(e.logs.text(), "notifications connection ended") })
	if e.srv.HubConnections(e.acct) != 0 {
		t.Fatal("connection still open")
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(e.srv.RequestsTo("GET", "/notifications/hub")); n != 1 {
		t.Fatalf("%d hub requests: a tight reconnect loop", n)
	}
	// A sync inside the backoff does not reconnect.
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	time.Sleep(300 * time.Millisecond)
	if n := len(e.srv.RequestsTo("GET", "/notifications/hub")); n != 1 {
		t.Fatalf("%d hub requests inside the backoff", n)
	}
	time.Sleep(500 * time.Millisecond)
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.hubUp()
}

func TestNotificationBurstBoundsSyncs(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	base := e.syncs()
	for i := 0; i < 1000; i++ {
		e.srv.Notify(e.acct, i%11)
	}
	time.Sleep(700 * time.Millisecond)
	if n := e.syncs() - base; n < 1 || n > 2 {
		t.Fatalf("%d syncs in the first 700 ms", n)
	}
}

func TestNotificationHostileFramesDoNothing(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	base := e.syncs()
	for _, f := range [][]byte{{0x00}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x03, 0x91, 0x06, 0x00}, make([]byte, 5000),
		mockserverBomb(), mockserverWrongType()} {
		e.srv.NotifyRaw(e.acct, f)
	}
	e.srv.NotifyText(e.acct, []byte("{\"type\":1}\x1e"))
	time.Sleep(300 * time.Millisecond)
	if n := e.syncs(); n != base {
		t.Fatalf("%d syncs from hostile frames", n-base)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	if e.srv.HubConnections(e.acct) != 1 {
		t.Fatal("connection lost")
	}
}

func mockserverBomb() []byte {
	return mockserver.HubLengthPrefixed(append(repeatByte(0x91, 4000), 0xc0))
}

func mockserverWrongType() []byte {
	return mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str("ReceiveMessage"),
		mt.Arr(mt.Map(mt.Str("Type"), mt.Str("11"))))))
}

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestNotificationShutdownClosesConnection(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	e.stop()
	waitFor(t, func() bool { return e.srv.HubConnections(e.acct) == 0 })
}

type stubHub struct {
	handle  func(notifications.Event)
	started chan struct{}
	closed  atomic.Bool
}

func (h *stubHub) Run(ctx context.Context, handle func(notifications.Event)) error {
	h.handle = handle
	close(h.started)
	<-ctx.Done()
	return ctx.Err()
}

func (h *stubHub) Close() { h.closed.Store(true) }

func TestNotificationInjectedDial(t *testing.T) {
	var mu sync.Mutex
	var dials int
	var hub *stubHub
	e := newEnv(t)
	e.opts.DialNotifications = func(_ context.Context, o notifications.Options) (agent.HubConn, error) {
		mu.Lock()
		defer mu.Unlock()
		dials++
		if !strings.HasPrefix(o.HubURL, "ws://127.0.0.1:") || !strings.Contains(o.HubURL, "/notifications/hub?access_token=") {
			t.Errorf("hub url shape: %d bytes", len(o.HubURL))
		}
		hub = &stubHub{started: make(chan struct{})}
		return hub, nil
	}
	a, err := agent.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	e.start()
	e.login()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return hub != nil })
	<-hub.started
	for i := 0; i < 3; i++ {
		ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	}
	mu.Lock()
	if dials != 1 {
		t.Fatalf("%d dials while a connection is alive", dials)
	}
	mu.Unlock()
	base := e.syncs()
	hub.handle(notifications.EventSync)
	hub.handle(notifications.EventSync)
	waitFor(t, func() bool { return e.syncs() >= base+1 })
	hub.handle(notifications.EventLogout)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "locked")
	e.stop()
	waitFor(t, func() bool { return hub.closed.Load() })
}

func TestNotificationReconnectStormIsBounded(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	reply := append([]byte("{}\x1e"), mockserver.HubFrame(e.acct.ID(), 0)...)
	reply = append(reply, 0x02, 0x91, 0x07)
	e.srv.SetHub(mockserver.HubOptions{HandshakeReply: reply})
	base := e.syncs()
	hubBase := len(e.srv.RequestsTo("GET", "/notifications/hub"))
	e.srv.HubClose(e.acct)
	time.Sleep(200 * time.Millisecond)
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	time.Sleep(4 * time.Second)
	syncs := e.syncs() - base
	dials := len(e.srv.RequestsTo("GET", "/notifications/hub")) - hubBase
	if syncs > 4 {
		t.Fatalf("sync storm: %d syncs in 4 s", syncs)
	}
	if dials > 2 {
		t.Fatalf("reconnect storm: %d dials in 4 s", dials)
	}
}

func TestNotificationTrailingSyncAcrossReconnects(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	base := e.syncs()
	e.srv.Notify(e.acct, 0)
	waitFor(t, func() bool { return e.syncs() == base+1 })
	e.srv.Notify(e.acct, 0)
	e.srv.Notify(e.acct, 0)
	// The agent delays the second sync to 2 s after the first one, and does not lose it.
	time.Sleep(500 * time.Millisecond)
	if n := e.syncs() - base; n != 1 {
		t.Fatalf("%d syncs inside the minimum interval", n)
	}
	waitFor(t, func() bool { return e.syncs() == base+2 })
}

func TestNotificationLogoutIsNeverDelayed(t *testing.T) {
	e := startedEnv(t)
	e.hubUp()
	e.srv.Notify(e.acct, 0)
	e.srv.Notify(e.acct, 0)
	e.srv.Notify(e.acct, 11)
	waitFor(t, func() bool { return e.do(ipc.Action{Type: ipc.ActionCheckLock}).Type == ipc.RespError })
}
