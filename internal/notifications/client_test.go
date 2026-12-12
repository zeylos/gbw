package notifications_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/msgpack"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
	"github.com/zeylos/gbw/internal/notifications"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

const marker = "MARKERTOKEN0123456789abcdef"

type env struct {
	t    *testing.T
	srv  *mockserver.Server
	acct *mockserver.Account
	hc   *http.Client
	tok  string
	mu   sync.Mutex
	logs []string
	opts notifications.Options
}

func newEnv(t *testing.T, tls bool) *env {
	t.Helper()
	srv := mockserver.New(t, mockserver.Options{TLS: tls})
	a := srv.AddAccount(mockserver.AccountConfig{Email: "n@example.com", Password: "pw", KDF: seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}})
	e := &env{t: t, srv: srv, acct: a, tok: srv.HubToken(a)}
	hc, err := tlspolicy.NewClient(tlspolicy.Options{RootCAs: srv.CertPool()})
	if err != nil {
		t.Fatal(err)
	}
	e.hc = hc
	e.opts = notifications.Options{HTTPClient: hc, Logf: e.logf}
	return e
}

func (e *env) logf(f string, a ...any) {
	e.mu.Lock()
	e.logs = append(e.logs, fmt.Sprintf(f, a...))
	e.mu.Unlock()
}

func (e *env) logLines() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.logs...)
}

func (e *env) hubURL(tok string) string {
	u, err := api.NotificationsHubURL(e.srv.URL()+"/notifications", tok)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) dial() (*notifications.Client, error) {
	o := e.opts
	o.HubURL = e.hubURL(e.tok)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// A loopback connection can hang: the timeout ends the dial.
	c, err := notifications.Dial(ctx, o)
	return c, err
}

type runner struct {
	mu     sync.Mutex
	events []notifications.Event
	done   chan error
	cancel context.CancelFunc
	c      *notifications.Client
}

func (e *env) start() *runner {
	e.t.Helper()
	c, err := e.dial()
	if err != nil {
		e.t.Fatal(err)
	}
	return e.run(c)
}

func (e *env) run(c *notifications.Client) *runner {
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{done: make(chan error, 1), cancel: cancel, c: c}
	go func() {
		r.done <- c.Run(ctx, func(ev notifications.Event) {
			r.mu.Lock()
			r.events = append(r.events, ev)
			r.mu.Unlock()
		})
	}()
	e.t.Cleanup(func() { cancel(); c.Close() })
	return r
}

func (r *runner) list() []notifications.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]notifications.Event(nil), r.events...)
}

func (r *runner) waitFor(t *testing.T, n int) []notifications.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l := r.list(); len(l) >= n {
			return l
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("waited for %d events, got %v", n, r.list())
	return nil
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func TestSyncAndLogoutEvents(t *testing.T) {
	for _, tls := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", tls), func(t *testing.T) {
			e := newEnv(t, tls)
			r := e.start()
			if n := e.srv.HubConnections(e.acct); n != 1 {
				t.Fatalf("%d connections", n)
			}
			if h := e.srv.HubHandshakes(); len(h) != 1 || h[0] != `{"protocol":"messagepack","version":1}` {
				t.Fatalf("handshake %q", h)
			}
			e.srv.Notify(e.acct, 5)
			if got := r.waitFor(t, 1); got[0] != notifications.EventSync {
				t.Fatal(got)
			}
			e.srv.Notify(e.acct, 11)
			if got := r.waitFor(t, 2); got[1] != notifications.EventLogout {
				t.Fatal(got)
			}
		})
	}
}

func TestBurstIsCoalesced(t *testing.T) {
	e := newEnv(t, false)
	e.opts.MinSyncInterval = 400 * time.Millisecond
	r := e.start()
	for i := 0; i < 1000; i++ {
		e.srv.Notify(e.acct, i%11)
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(r.list()); n != 1 {
		t.Fatalf("%d callbacks inside the interval, want 1", n)
	}
	r.waitFor(t, 2)
	time.Sleep(700 * time.Millisecond)
	if n := len(r.list()); n != 2 {
		t.Fatalf("%d callbacks after the burst, want 2 (leading and trailing)", n)
	}
}

func TestLogoutNeverDropped(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	e.srv.Notify(e.acct, 0)
	for i := 0; i < 20; i++ {
		e.srv.Notify(e.acct, 11)
		e.srv.Notify(e.acct, 0)
	}
	waitUntil(t, "20 logouts", func() bool {
		n := 0
		for _, ev := range r.list() {
			if ev == notifications.EventLogout {
				n++
			}
		}
		return n == 20
	})
}

func TestManyMessagesInOneFrame(t *testing.T) {
	e := newEnv(t, false)
	e.opts.MinSyncInterval = time.Hour
	r := e.start()
	frame := append(mockserver.HubFrame("u", 4), mockserver.HubFrame("u", 11)...)
	e.srv.NotifyRaw(e.acct, frame)
	got := r.waitFor(t, 2)
	if got[0] != notifications.EventSync || got[1] != notifications.EventLogout {
		t.Fatal(got)
	}
}

func TestPingAnswered(t *testing.T) {
	e := newEnv(t, false)
	e.start()
	e.srv.HubPing(e.acct)
	waitUntil(t, "pong", func() bool { return e.srv.HubPingsReceived(e.acct) == 1 })
}

func TestPingFloodAnsweredAtMostOften(t *testing.T) {
	e := newEnv(t, false)
	e.start()
	for i := 0; i < 200; i++ {
		e.srv.HubPing(e.acct)
	}
	time.Sleep(200 * time.Millisecond)
	if n := e.srv.HubPingsReceived(e.acct); n < 1 || n > 3 {
		t.Fatalf("%d pings answered", n)
	}
}

func TestServerPingInterval(t *testing.T) {
	e := newEnv(t, false)
	e.srv.SetHub(mockserver.HubOptions{PingInterval: 50 * time.Millisecond})
	e.start()
	waitUntil(t, "pings", func() bool { return e.srv.HubPingsReceived(e.acct) >= 2 })
}

func TestServerCloseEndsRun(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	e.srv.HubClose(e.acct)
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatalf("normal close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}

func TestServerDropEndsRunWithError(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	e.srv.HubDrop(e.acct)
	select {
	case err := <-r.done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	waitUntil(t, "connection gone", func() bool { return e.srv.HubConnections(e.acct) == 0 })
}

func TestSignalRCloseMessage(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	msg := mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(7), mt.Str("going\nown\x1b[2J"))))
	e.srv.NotifyRaw(e.acct, msg)
	var err error
	select {
	case err = <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if err == nil || !strings.Contains(err.Error(), "going") || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Fatalf("%v", err)
	}
}

func TestContextEndsRun(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	r.cancel()
	if err := <-r.done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.c.Close()
	r.c.Close()
	waitUntil(t, "connection gone", func() bool { return e.srv.HubConnections(e.acct) == 0 })
}

func TestHandshakeErrors(t *testing.T) {
	old := notifications.SetHandshakeTimeout(300 * time.Millisecond)
	defer notifications.SetHandshakeTimeout(old)
	for name, opt := range map[string]mockserver.HubOptions{
		"error reply":   {HandshakeReply: []byte("{\"error\":\"Requested protocol 'x' is not available.\"}\x1e")},
		"no separator":  {HandshakeReply: []byte("{}")},
		"not json":      {HandshakeReply: []byte("hello\x1e")},
		"silent server": {NoHandshakeReply: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, false)
			e.srv.SetHub(opt)
			_, err := e.dial()
			if !errors.Is(err, notifications.ErrHandshake) {
				t.Fatalf("%v", err)
			}
			if strings.Contains(err.Error(), e.tok) {
				t.Fatal("token in error")
			}
			waitUntil(t, "connection closed", func() bool { return e.srv.HubConnections(e.acct) == 0 })
		})
	}
}

func TestHandshakeReplyCarriesMessage(t *testing.T) {
	e := newEnv(t, false)
	reply := append([]byte("{}\x1e"), mockserver.HubFrame("u", 11)...)
	e.srv.SetHub(mockserver.HubOptions{HandshakeReply: reply})
	r := e.start()
	if got := r.waitFor(t, 1); got[0] != notifications.EventLogout {
		t.Fatal(got)
	}
}

func TestBadToken(t *testing.T) {
	e := newEnv(t, false)
	e.tok = marker
	_, err := e.dial()
	var de *notifications.DialError
	if !errors.As(err, &de) || de.Status != http.StatusUnauthorized {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("token in error")
	}
}

func TestExpiredToken(t *testing.T) {
	e := newEnv(t, false)
	e.srv.ExpireAccessTokens()
	_, err := e.dial()
	var de *notifications.DialError
	if !errors.As(err, &de) || de.Status != http.StatusUnauthorized {
		t.Fatalf("%v", err)
	}
}

func TestLogHygiene(t *testing.T) {
	e := newEnv(t, false)
	// A closed port: the dial error of the HTTP client holds the URL.
	o := e.opts
	o.HubURL = "ws://127.0.0.1:19259/notifications/hub?access_token=" + marker
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := notifications.Dial(ctx, o)
	if err == nil {
		t.Fatal("dial worked")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "access_token") {
		t.Fatalf("leak: %v", err)
	}
	// The policy refuses plain http to a host that is not loopback.
	o.HubURL = "ws://203.0.113.1:19259/notifications/hub?access_token=" + marker
	_, err = notifications.Dial(ctx, o)
	if !errors.Is(err, tlspolicy.ErrInsecureHTTP) {
		t.Fatalf("want ErrInsecureHTTP: %v", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("leak: %v", err)
	}
	// Errors that the server causes, and the logs of a hostile session.
	e.tok = marker
	e.srv.SetHub(mockserver.HubOptions{})
	e.tok = e.srv.HubToken(e.acct)
	r := e.start()
	e.srv.NotifyRaw(e.acct, []byte{0xff, 0xff})
	e.srv.NotifyRaw(e.acct, mockserver.HubLengthPrefixed([]byte("access_token="+marker)))
	e.srv.Notify(e.acct, 11)
	r.waitFor(t, 1)
	for _, l := range e.logLines() {
		if strings.Contains(l, marker) || strings.Contains(l, e.tok) {
			t.Fatalf("leak in log: %q", l)
		}
	}
}

func TestRedirectIsRefused(t *testing.T) {
	e := newEnv(t, false)
	e.srv.HandleNotifications(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:19259/elsewhere?access_token="+marker, http.StatusFound)
	}))
	_, err := e.dial()
	var de *notifications.DialError
	if !errors.As(err, &de) || de.Status != http.StatusFound {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("leak")
	}
}

func TestHostileFramesOnTheWire(t *testing.T) {
	e := newEnv(t, false)
	e.opts.MinSyncInterval = time.Hour
	r := e.start()
	bad := [][]byte{
		{}, {0x00}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x05, 0x91},
		mockserver.HubLengthPrefixed(append(make([]byte, 0), 0xdd, 0xff, 0xff, 0xff, 0xff)),
		mockserver.HubLengthPrefixed(append(make([]byte, 0, 6000), append(repeat(0x91, 5000), 0xc0)...)),
		mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str("ReceiveMessage"), mt.Arr(mt.Map(mt.Str("Type"), mt.Str("x")))))),
		mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Int(1), mt.Nil()))),
	}
	for i := 0; i < 5; i++ {
		for _, f := range bad {
			e.srv.NotifyRaw(e.acct, f)
		}
	}
	e.srv.NotifyText(e.acct, []byte(`{"type":6}`+"\x1e"))
	e.srv.NotifyRaw(e.acct, make([]byte, 900000))
	time.Sleep(200 * time.Millisecond)
	if got := r.list(); len(got) != 0 {
		t.Fatalf("events from hostile frames: %v", got)
	}
	e.srv.Notify(e.acct, 11)
	if got := r.waitFor(t, 1); got[0] != notifications.EventLogout {
		t.Fatal(got)
	}
	if n := len(e.logLines()); n != 1 {
		t.Fatalf("%d log lines, want 1 (rate limit): %q", n, e.logLines())
	}
}

func TestOversizedFrameEndsConnection(t *testing.T) {
	e := newEnv(t, false)
	r := e.start()
	e.srv.NotifyRaw(e.acct, make([]byte, 1<<20+10))
	select {
	case err := <-r.done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

var _ = msgpack.Nil
