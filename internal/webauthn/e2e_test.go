package webauthn_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/tlspolicy"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

const (
	e2eEmail    = "alice@example.com"
	e2ePassword = "correct horse battery staple"
	totpSecret  = "JBSWY3DPEHPK3PXP"
)

func TestMain(m *testing.M) {
	lo := 19400 + (os.Getpid()%12)*8
	mockserver.SetPortRange(lo, lo+7)
	os.Exit(m.Run())
}

type prompter struct {
	mu      sync.Mutex
	touches []string
	dismiss int
	codes   int
	warns   []string
	code    func() string
}

func (p *prompter) TwoFactorCode(context.Context, api.TwoFactorProvider, string, string, string) ([]byte, error) {
	p.mu.Lock()
	p.codes++
	f := p.code
	p.mu.Unlock()
	if f == nil {
		return nil, login.ErrCancelled
	}
	return []byte(f()), nil
}

func (p *prompter) TouchPrompt(_ context.Context, rpID string) (func(), <-chan struct{}, error) {
	p.mu.Lock()
	p.touches = append(p.touches, rpID)
	p.mu.Unlock()
	return func() { p.mu.Lock(); p.dismiss++; p.mu.Unlock() }, nil, nil
}

func (p *prompter) Warn(m string) { p.mu.Lock(); p.warns = append(p.warns, m); p.mu.Unlock() }

type flakyDoer struct{ hc *http.Client }

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b *cancelBody) Close() error { err := b.ReadCloser.Close(); b.cancel(nil); return err }

var errHang = errors.New("no response header")
var hangs atomic.Int32

// Retry when a loopback connection hangs.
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
		hangs.Add(1)
		d.hc.CloseIdleConnections()
	}
}

type e2e struct {
	t      *testing.T
	srv    *mockserver.Server
	client *api.Client
	cfg    config.Config
	prompt *prompter
	rpID   string
	origin string
	appID  string
}

// newE2E starts a mock server. build gets the relying party values and returns the second factor of the account.
func newE2E(t *testing.T, build func(rpID, origin, appID string) mockserver.TwoFactor) *e2e {
	t.Helper()
	srv := mockserver.New(t, mockserver.Options{})
	rp, origin := srv.WebAuthnOrigin()
	e := &e2e{t: t, srv: srv, rpID: rp, origin: origin, appID: origin + "/app-id.json", prompt: &prompter{}}
	srv.AddAccount(mockserver.AccountConfig{Email: e2eEmail, Password: e2ePassword, KDF: seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000},
		TwoFactor: build(rp, origin, e.appID)})
	hc, err := tlspolicy.NewClient(tlspolicy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.client, err = api.New(api.Options{HTTP: flakyDoer{hc}, BaseURL: srv.URL() + "/api", IdentityURL: srv.URL() + "/identity",
		DeviceID: "00000000-0000-4000-8000-000000000001", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = config.Default()
	e.cfg.WebAuthnOriginRaw = &origin
	return e
}

func (e *e2e) login(asserter twofactor.Asserter) (*login.Session, error) {
	pw, err := locked.FromBytes([]byte(e2ePassword))
	if err != nil {
		e.t.Fatal(err)
	}
	defer pw.Destroy()
	return login.Login(context.Background(), login.Deps{API: e.client, Config: e.cfg, DeviceID: "dev", Prompter: e.prompt, Asserter: asserter}, e2eEmail, pw)
}

func realAsserter(keys ...*softauthn.Key) *webauthn.Asserter {
	return webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(keys...), Poll: 10 * time.Millisecond})
}

func webauthnFactor(rpID string, keys []*softauthn.Key, extra ...func(*mockserver.TwoFactor)) mockserver.TwoFactor {
	f := &mockserver.WebAuthnFactor{VerifySignature: softauthn.VerifyFunc(keys...)}
	for _, k := range keys {
		for _, c := range k.Credentials() {
			f.CredentialIDs = append(f.CredentialIDs, c.ID)
		}
	}
	tf := mockserver.TwoFactor{WebAuthn: f}
	for _, x := range extra {
		x(&tf)
	}
	return tf
}

func withTOTP(tf *mockserver.TwoFactor) { tf.TOTPSecret = totpSecret }

func TestE2EWebAuthnOnly(t *testing.T) {
	for _, alg := range []int{softauthn.RS256, softauthn.ES256} {
		k := softauthn.New(softauthn.Config{Algorithms: []int{alg}, TouchDelay: 20 * time.Millisecond})
		var c *softauthn.Credential
		e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
			c = k.AddCredential(rp, 0)
			return webauthnFactor(rp, []*softauthn.Key{k})
		})
		if _, err := e.login(realAsserter(k)); err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if len(e.prompt.touches) != 1 || e.prompt.touches[0] != e.rpID || e.prompt.dismiss != 1 || e.prompt.codes != 0 {
			t.Fatalf("prompt %+v", e.prompt)
		}
		if k.OpenHandles() != 0 || c == nil {
			t.Fatal("handles")
		}
	}
}

func TestE2EWithTOTPDevicePresentAndAbsent(t *testing.T) {
	k := softauthn.New(softauthn.Config{})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		return webauthnFactor(rp, []*softauthn.Key{k}, withTOTP)
	})
	if _, err := e.login(realAsserter(k)); err != nil || e.prompt.codes != 0 || len(e.prompt.touches) != 1 {
		t.Fatalf("present: %v codes %d touches %v", err, e.prompt.codes, e.prompt.touches)
	}
	e.prompt = &prompter{code: func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }}
	if _, err := e.login(realAsserter()); err != nil || e.prompt.codes != 1 || len(e.prompt.touches) != 0 {
		t.Fatalf("absent: %v codes %d touches %v", err, e.prompt.codes, e.prompt.touches)
	}
}

func TestE2EPINDeviceFallsBackToTOTP(t *testing.T) {
	k := softauthn.New(softauthn.Config{AlwaysUv: true})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		return webauthnFactor(rp, []*softauthn.Key{k}, withTOTP)
	})
	e.prompt.code = func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }
	if _, err := e.login(realAsserter(k)); err != nil {
		t.Fatal(err)
	}
	if e.prompt.codes != 1 || len(e.prompt.warns) != 1 || !strings.Contains(e.prompt.warns[0], "PIN") {
		t.Fatalf("codes %d warns %v", e.prompt.codes, e.prompt.warns)
	}
	if e.prompt.dismiss != len(e.prompt.touches) {
		t.Fatal("touch prompt not dismissed")
	}
}

func TestE2EForeignRPIDAbortsAndNeverOpensDevice(t *testing.T) {
	k := softauthn.New(softauthn.Config{})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		tf := webauthnFactor(rp, []*softauthn.Key{k}, withTOTP)
		tf.WebAuthn.RPID = "accounts.google.com"
		return tf
	})
	e.prompt.code = func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }
	if _, err := e.login(realAsserter(k)); !errors.Is(err, twofactor.ErrRPIDMismatch) {
		t.Fatalf("a foreign rpId must abort the login: %v", err)
	}
	if e.prompt.codes != 0 {
		t.Fatal("the login went on to the code prompt")
	}
	if k.Opens() != 0 || len(k.Requests()) != 0 || len(e.prompt.touches) != 0 {
		t.Fatalf("device used: opens %d requests %d", k.Opens(), len(k.Requests()))
	}
}

func TestE2EWrongConfiguredOrigin(t *testing.T) {
	k := softauthn.New(softauthn.Config{})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		return webauthnFactor(rp, []*softauthn.Key{k})
	})
	other := "https://vault.example.org"
	e.cfg.WebAuthnOriginRaw = &other
	if _, err := e.login(realAsserter(k)); !errors.Is(err, twofactor.ErrRPIDMismatch) {
		t.Fatal(err)
	}
	if k.Opens() != 0 {
		t.Fatal("device opened")
	}
}

func TestE2EAppID(t *testing.T) {
	t.Run("U2F-only key", func(t *testing.T) {
		k := softauthn.New(softauthn.Config{U2FOnly: true, TouchDelay: 20 * time.Millisecond})
		e := newE2E(t, func(rp, origin, appID string) mockserver.TwoFactor {
			k.AddLegacyU2F(appID)
			return webauthnFactor(rp, []*softauthn.Key{k})
		})
		if _, err := e.login(realAsserter(k)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("FIDO2 key with a migrated credential", func(t *testing.T) {
		k := softauthn.New(softauthn.Config{})
		e := newE2E(t, func(rp, origin, appID string) mockserver.TwoFactor {
			k.AddCredential(appID, softauthn.ES256)
			return webauthnFactor(rp, []*softauthn.Key{k})
		})
		if _, err := e.login(realAsserter(k)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestE2ETwoFactorOrderConfig(t *testing.T) {
	k := softauthn.New(softauthn.Config{})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		return webauthnFactor(rp, []*softauthn.Key{k}, withTOTP)
	})
	e.cfg.TwoFactorOrder = []string{"authenticator", "webauthn"}
	e.prompt.code = func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }
	if _, err := e.login(realAsserter(k)); err != nil {
		t.Fatal(err)
	}
	if e.prompt.codes != 1 || k.Opens() != 0 {
		t.Fatalf("codes %d opens %d", e.prompt.codes, k.Opens())
	}
}

func TestE2ETwoDevices(t *testing.T) {
	other := softauthn.New(softauthn.Config{Name: "other"})
	mine := softauthn.New(softauthn.Config{Name: "mine", TouchDelay: 20 * time.Millisecond})
	e := newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		mine.AddCredential(rp, 0)
		return webauthnFactor(rp, []*softauthn.Key{mine})
	})
	if _, err := e.login(realAsserter(other, mine)); err != nil {
		t.Fatal(err)
	}
}
