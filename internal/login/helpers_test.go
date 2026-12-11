package login_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/sso"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/tlspolicy"
	"github.com/zeylos/gbw/internal/twofactor"
)

func TestMain(m *testing.M) {
	mockserver.SetPortRange(19200, 19499)
	os.Exit(m.Run())
}

const (
	testEmail    = "alice@example.com"
	testPassword = "correct horse battery staple"
)

var fastKDF = seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}

type promptCall struct {
	Provider              api.TwoFactorProvider
	Header, Message, Last string
}

type fakePrompter struct {
	mu       sync.Mutex
	codes    func(c promptCall, n int) ([]byte, error)
	calls    []promptCall
	warns    []string
	touches  []string
	touchErr error
	dismiss  int
	// skip makes the touch prompt report a skip by the user at once.
	skip bool
}

func (p *fakePrompter) TwoFactorCode(_ context.Context, prov api.TwoFactorProvider, header, message, last string) ([]byte, error) {
	p.mu.Lock()
	c := promptCall{prov, header, message, last}
	p.calls = append(p.calls, c)
	n := len(p.calls)
	f := p.codes
	p.mu.Unlock()
	if f == nil {
		return nil, login.ErrCancelled
	}
	return f(c, n)
}

func (p *fakePrompter) TouchPrompt(_ context.Context, rpID string) (func(), <-chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.touches = append(p.touches, rpID)
	if p.touchErr != nil {
		return nil, nil, p.touchErr
	}
	ch := make(chan struct{})
	if p.skip {
		close(ch)
	}
	return func() { p.mu.Lock(); p.dismiss++; p.mu.Unlock() }, ch, nil
}

func (p *fakePrompter) Warn(msg string) {
	p.mu.Lock()
	p.warns = append(p.warns, msg)
	p.mu.Unlock()
}

func (p *fakePrompter) snapshot() (calls []promptCall, warns []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]promptCall(nil), p.calls...), append([]string(nil), p.warns...)
}

func fixedCode(s string) func(promptCall, int) ([]byte, error) {
	return func(promptCall, int) ([]byte, error) { return []byte(s), nil }
}

type fakeAsserter struct {
	present bool
	calls   atomic.Int32
	fn      func(ctx context.Context, req twofactor.WebAuthnRequest, cd []byte) (twofactor.Assertion, error)
}

func (a *fakeAsserter) Present() bool { return a.present }

func (a *fakeAsserter) Assert(ctx context.Context, req twofactor.WebAuthnRequest, cd []byte) (twofactor.Assertion, error) {
	a.calls.Add(1)
	if a.fn != nil {
		return a.fn(ctx, req, cd)
	}
	return goodAssertion(req, cd), nil
}

func goodAssertion(req twofactor.WebAuthnRequest, cd []byte) twofactor.Assertion {
	h := sha256.Sum256([]byte(req.RPID))
	ad := append(h[:], 0x01, 0, 0, 0, 1)
	id := []byte("credential-1")
	if len(req.AllowCredentials) > 0 {
		id = req.AllowCredentials[0]
	}
	return twofactor.Assertion{CredentialID: id, AuthenticatorData: ad, Signature: []byte("signature"), ClientDataJSON: cd}
}

type env struct {
	t        *testing.T
	srv      *mockserver.Server
	acct     *mockserver.Account
	client   *api.Client
	cfg      config.Config
	prompt   *fakePrompter
	asserter *fakeAsserter
	deps     login.Deps
	ssoFn    func(ctx context.Context, o sso.Options) (sso.Result, error)
}

func newEnv(t *testing.T, opt mockserver.Options, cfg mockserver.AccountConfig) *env {
	t.Helper()
	if cfg.Email == "" {
		cfg.Email = testEmail
	}
	if cfg.Password == "" {
		cfg.Password = testPassword
	}
	if cfg.KDF == (seed.KDF{}) {
		cfg.KDF = fastKDF
	}
	srv := mockserver.New(t, opt)
	acct := srv.AddAccount(cfg)
	hc, err := tlspolicy.NewClient(tlspolicy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := api.New(api.Options{
		HTTP: flakyDoer{hc}, BaseURL: srv.URL() + "/api", IdentityURL: srv.URL() + "/identity",
		DeviceID: "00000000-0000-4000-8000-000000000001", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := config.Default()
	_, origin := srv.WebAuthnOrigin()
	c.WebAuthnOriginRaw = &origin
	e := &env{t: t, srv: srv, acct: acct, client: client, cfg: c, prompt: &fakePrompter{}, asserter: &fakeAsserter{present: true}}
	e.refresh()
	return e
}

// flakyDoer retries a request when no response header arrives within 5 s. A new
// loopback connection can hang and the server never sees the request, so a retry is safe.
type flakyDoer struct{ hc *http.Client }

var (
	errHang   = errors.New("no response header")
	hangCount atomic.Int32
)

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
		hangCount.Add(1)
		d.hc.CloseIdleConnections()
	}
}

func (e *env) refresh() {
	e.deps = login.Deps{API: e.client, Config: e.cfg, DeviceID: "dev", Prompter: e.prompt, Asserter: e.asserter, SSO: e.ssoFn}
}

func (e *env) login(password string) (*login.Session, error) {
	e.t.Helper()
	e.refresh()
	return login.Login(context.Background(), e.deps, testEmail, pw(e.t, password))
}

func pw(t testing.TB, s string) *locked.Buffer {
	t.Helper()
	b, err := locked.FromBytes([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	return b
}

// tokenRequests counts the requests that carry a password hash.
func tokenRequests(srv *mockserver.Server) int {
	return len(srv.RequestsTo("POST", "/identity/connect/token"))
}

func mustAs[T error](t *testing.T, err error) T {
	t.Helper()
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("error %v is not %T", err, target)
	}
	return target
}

func seedDB(t *testing.T, e *env) (*db.DB, *login.Session) {
	t.Helper()
	s, err := e.login(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	return login.NewDBFromSession(s), s
}
