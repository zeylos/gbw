package agent_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/pinentry/pinentrytest"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

const (
	testEmail    = "alice@example.com"
	testPassword = "correct horse battery staple"
	testSecret   = "pw-secret-MARKER-7731"
	testTOTP     = "JBSWY3DPEHPK3PXP"
)

var fakePinentryBin string

func TestMain(m *testing.M) {
	// Some hosts let two processes bind one loopback port, so each test process (also each fuzz worker) gets its own slice.
	lo := 19500 + (os.Getpid()%37)*8
	mockserver.SetPortRange(lo, lo+7)
	dir, err := os.MkdirTemp("", "agent-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakePinentryBin = filepath.Join(dir, "fakepinentry")
	build := exec.Command("go", "build", "-o", fakePinentryBin, "github.com/zeylos/gbw/internal/testutil/fakepinentry/cmd/fakepinentry")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build fakepinentry: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) log(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type memBackend struct {
	mu      sync.Mutex
	content []byte
	clears  int
	copies  int
}

func (m *memBackend) Name() string { return "mem" }
func (m *memBackend) Copy(_ context.Context, t []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.content = bytes.Clone(t)
	m.copies++
	return nil
}
func (m *memBackend) Paste(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.content), nil
}
func (m *memBackend) Clear(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clears++
	m.content = nil
	return nil
}
func (m *memBackend) get() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.content)
}

// flakyDoer retries a request when no response header arrives within 5 s (a loopback connection can hang).
type flakyDoer struct{ hc *http.Client }

var errHang = errors.New("no response header")

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b *cancelBody) Close() error { err := b.ReadCloser.Close(); b.cancel(nil); return err }

func (d flakyDoer) Do(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithCancelCause(req.Context())
		timer := time.AfterFunc(5*time.Second, func() { cancel(errHang) })
		r := req.Clone(ctx)
		if req.GetBody != nil {
			r.Body, _ = req.GetBody()
		}
		resp, err := d.hc.Do(r)
		timer.Stop()
		if err == nil {
			resp.Body = &cancelBody{resp.Body, cancel}
			return resp, nil
		}
		hung := errors.Is(context.Cause(ctx), errHang) && req.Context().Err() == nil
		cancel(nil)
		if !hung || attempt >= 3 {
			return nil, err
		}
		d.hc.CloseIdleConnections()
	}
}

type env struct {
	t     testing.TB
	srv   *mockserver.Server
	acct  *mockserver.Account
	paths dirs.Paths
	cfg   config.Config
	pin   *pinentrytest.Fake
	clk   *clipboard.FakeClock
	logs  *logSink
	clip  *memBackend
	a     *agent.Agent
	opts  agent.Options

	cancel context.CancelFunc
	done   chan error

	ids map[string]string // entry name -> id on the server
	org *mockserver.Org
}

type envOpt struct {
	profile  string
	noClip   bool
	cfgEdit  func(*config.Config)
	srvOpt   mockserver.Options
	noSeed   bool
	tf       mockserver.TwoFactor
	share    *env // use the server and the account of another env
	pinentry func(string) pinentry.Runner
}

func newEnv(t testing.TB, o ...envOpt) *env {
	t.Helper()
	var opt envOpt
	if len(o) > 0 {
		opt = o[0]
	}
	root, err := os.MkdirTemp("", "gbwa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	e := &env{t: t, pin: &pinentrytest.Fake{}, clk: clipboard.NewFakeClock(), logs: &logSink{}, clip: &memBackend{}, ids: map[string]string{}}
	e.paths = dirs.Paths{
		Config: filepath.Join(root, "c"), Cache: filepath.Join(root, "k"),
		Data: filepath.Join(root, "d"), Runtime: filepath.Join(root, "r"),
	}
	for _, p := range []string{e.paths.Config, e.paths.Cache, e.paths.Data, e.paths.Runtime} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if opt.share != nil {
		e.srv, e.acct = opt.share.srv, opt.share.acct
		opt.noSeed = true
	} else {
		e.srv = mockserver.New(t, opt.srvOpt)
	}
	if opt.share == nil {
		e.acct = e.srv.AddAccount(mockserver.AccountConfig{Email: testEmail, Password: testPassword, KDF: seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000},
			TwoFactor: opt.tf})
	}
	if !opt.noSeed {
		e.seed()
	}
	e.cfg = config.Default()
	em, base := testEmail, e.srv.URL()
	e.cfg.Email, e.cfg.BaseURLRaw = &em, &base
	pe := "pinentry-fake"
	e.cfg.Pinentry = pe
	if opt.cfgEdit != nil {
		opt.cfgEdit(&e.cfg)
	}
	e.saveConfig()
	e.opts = agent.Options{
		Profile: opt.profile, Paths: e.paths, Version: "test-1.0", Log: e.logs.log,
		NewPinentry: func(p string) pinentry.Runner {
			if opt.pinentry != nil {
				return opt.pinentry(p)
			}
			return e.pin
		},
		NewAPI: func(cfg config.Config, id string) (*api.Client, error) {
			hc, err := tlspolicy.NewClient(tlspolicy.Options{})
			if err != nil {
				return nil, err
			}
			return api.New(api.Options{HTTP: flakyDoer{hc}, BaseURL: cfg.BaseURL(), IdentityURL: cfg.IdentityURL(),
				NotificationsURL: cfg.NotificationsURL(), UIURL: cfg.UIURL(), DeviceID: id, Version: "test"})
		},
		Clock: e.clk,
	}
	if !opt.noClip {
		e.opts.Clipboard = func(map[string]string) (clipboard.Backend, error) { return e.clip, nil }
	}
	e.a, err = agent.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// restart replaces the agent by a new one on the same files: a new process has no memory of the earlier saves.
func (e *env) restart() {
	e.t.Helper()
	a, err := agent.New(e.opts)
	if err != nil {
		e.t.Fatal(err)
	}
	e.a = a
}

func (e *env) saveConfig() {
	e.t.Helper()
	if err := config.Save(e.paths, e.cfg); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) seed() {
	e.acct.AddFolder("empty-folder")
	e.ids["github"] = e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: "github", Folder: "work", Notes: "github notes",
		Login:   &seed.Login{Username: "octo", Password: testSecret, TOTP: testTOTP, URIs: []seed.URI{{URI: "https://github.com"}}},
		Fields:  []seed.Field{{Type: 0, Name: "plain-field", Value: "plain-value"}, {Type: 1, Name: "hidden-field", Value: "hidden-value"}},
		History: []seed.Password{{Password: "old-secret", LastUsedDate: "2025-01-01T00:00:00.000Z"}}})
	e.ids["careful"] = e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: "careful", Reprompt: 1, Notes: "careful notes",
		Login:   &seed.Login{Username: "careful-user", Password: "careful-pw", TOTP: testTOTP, URIs: []seed.URI{{URI: "https://careful.example"}}},
		Fields:  []seed.Field{{Type: 0, Name: "cf-name", Value: "cf-value"}, {Type: 1, Name: "cf-hidden", Value: "cf-hidden-value"}},
		History: []seed.Password{{Password: "careful-old", LastUsedDate: "2025-01-01T00:00:00.000Z"}}})
	e.ids["careful2"] = e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: "careful2", Reprompt: 1,
		Login: &seed.Login{Username: "c2", Password: "careful2-pw"}})
	e.ids["keyed"] = e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: "keyed", ItemKey: true, Reprompt: 1,
		Login: &seed.Login{Username: "keyed-user", Password: "keyed-pw"}})
	e.ids["note"] = e.acct.AddItem(seed.Item{Type: seed.TypeSecureNote, Name: "note", Notes: "plain note"})
	e.ids["card"] = e.acct.AddItem(seed.Item{Type: seed.TypeCard, Name: "card", Reprompt: 1,
		Card: &seed.Card{CardholderName: "A B", Brand: "Visa", Number: "4111111111111111", ExpMonth: "01", ExpYear: "2030", Code: "123"}})
	e.ids["ident"] = e.acct.AddItem(seed.Item{Type: seed.TypeIdentity, Name: "ident", Reprompt: 1,
		Identity: &seed.Identity{FirstName: "Ann", LastName: "Lee", Email: "ann@example.com"}})
	e.org = e.acct.AddOrg("acme")
	e.org.AddLogin("org-item", "org-user", "org-pw")
}

func (e *env) start() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.done = make(chan error, 1)
	go func() { e.done <- e.a.Serve(ctx) }()
	select {
	case <-e.a.Ready():
	case err := <-e.done:
		e.t.Fatalf("serve ended early: %v", err)
	case <-time.After(10 * time.Second):
		e.t.Fatal("agent not ready")
	}
	e.t.Cleanup(e.stop)
}

func (e *env) stop() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(10 * time.Second):
		e.t.Error("serve did not end")
	}
	e.cancel = nil
}

func req(a ipc.Action) ipc.Request {
	return ipc.Request{Env: map[string]string{}, Action: a}
}

// do calls Handle directly on a fresh connection.
func (e *env) do(a ipc.Action) ipc.Response {
	return plain(e.a.Handle(context.Background(), &ipc.Conn{}, req(a)))
}

func (e *env) doOn(c *ipc.Conn, a ipc.Action) ipc.Response {
	return plain(e.a.Handle(context.Background(), c, req(a)))
}

// plain moves a byte plaintext into the string field, as the ipc server does for the client.
func plain(r ipc.Response) ipc.Response {
	if r.PlaintextBytes != nil {
		r.Plaintext = string(r.PlaintextBytes)
		clear(r.PlaintextBytes)
		r.PlaintextBytes = nil
	}
	return r
}

func ok(t testing.TB, r ipc.Response) {
	t.Helper()
	if r.Type != ipc.RespAck {
		t.Fatalf("want ack, got %+v", r)
	}
}

func isErr(t testing.TB, r ipc.Response, want string) {
	t.Helper()
	if r.Type != ipc.RespError || !strings.Contains(r.Error, want) {
		t.Fatalf("want error %q, got %+v", want, r)
	}
}

func (e *env) login() {
	e.t.Helper()
	e.pin.Pin(testPassword)
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionLogin}))
}

func (e *env) lockAndUnlock() {
	e.t.Helper()
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Pin(testPassword)
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
}

func (e *env) dbPath() string { return e.paths.DBFile(e.cfg.ServerName(), testEmail) }

func (e *env) loadDB() *db.DB {
	e.t.Helper()
	d, err := db.Load(e.dbPath())
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *env) saveDB(d *db.DB) {
	e.t.Helper()
	if err := d.Save(e.dbPath()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) decryptOn(c *ipc.Conn, cs string, hint ...string) ipc.Response {
	a := ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs}
	if len(hint) > 0 {
		a.EntryKey = hint[0]
	}
	if len(hint) > 1 {
		a.OrgID = hint[1]
	}
	return e.doOn(c, a)
}

func (e *env) decrypt(cs string) ipc.Response { return e.decryptOn(&ipc.Conn{}, cs) }

// entry finds a db entry by its plaintext name.
func (e *env) entry(name string) db.Entry {
	e.t.Helper()
	for _, en := range e.loadDB().Entries {
		hint := []string{}
		if en.Key != nil {
			hint = append(hint, *en.Key)
			if en.OrgID != nil {
				hint = append(hint, *en.OrgID)
			}
		} else if en.OrgID != nil {
			hint = append(hint, "", *en.OrgID)
		}
		if r := e.decryptOn(&ipc.Conn{}, en.Name, hint...); r.Type == ipc.RespDecrypt && r.Plaintext == name {
			return en
		}
	}
	e.t.Fatalf("entry %q not found", name)
	return db.Entry{}
}

func hintOf(en db.Entry) []string {
	var h []string
	if en.Key != nil {
		h = append(h, *en.Key)
	} else {
		h = append(h, "")
	}
	if en.OrgID != nil {
		h = append(h, *en.OrgID)
	}
	return h
}

var counter atomic.Int64

type clipboardBackend = clipboard.Backend

var errNoTool = clipboard.ErrNoTool

func newAgent(o agent.Options) (*agent.Agent, error) { return agent.New(o) }

func removeFile(p string) error { return os.Remove(p) }

func contextBackground() context.Context { return context.Background() }
