package login_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/sso"
)

var ssoPort atomic.Int32

// ssoHarness replaces the browser: it registers a code with the mock for the challenge in the URL, then calls
// the callback of the real sso.Obtain.
type ssoHarness struct {
	e         *env
	rounds    atomic.Int32
	tamper    func(challenge string) string
	lastState string
	opts      []sso.Options
}

func (h *ssoHarness) obtain(ctx context.Context, o sso.Options) (sso.Result, error) {
	port := 19390 + int(ssoPort.Add(1)-1)%10
	o.Ports = []int{port}
	o.Timeout = 20 * time.Second
	h.opts = append(h.opts, o)
	o.OpenBrowser = func(u string) error {
		h.rounds.Add(1)
		_, frag, _ := strings.Cut(u, "#/sso?")
		q, err := url.ParseQuery(frag)
		if err != nil {
			return err
		}
		ch := q.Get("codeChallenge")
		if h.tamper != nil {
			ch = h.tamper(ch)
		}
		code := fmt.Sprintf("auth-code-%d", h.rounds.Load())
		h.e.srv.AddSSOCode(code, h.e.acct, ch)
		go func() {
			for i := 0; i < 3; i++ {
				req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/?code=%s&state=%s_identifier=org", port, code, q.Get("state")), nil)
				req.Host = fmt.Sprintf("localhost:%d", port)
				c := &http.Client{Timeout: 3 * time.Second}
				if resp, err := c.Do(req); err == nil {
					resp.Body.Close()
					return
				}
			}
		}()
		return nil
	}
	return sso.Obtain(ctx, o)
}

func newSSOEnv(t *testing.T, cfg mockserver.AccountConfig) (*env, *ssoHarness) {
	t.Helper()
	e := newEnv(t, mockserver.Options{}, cfg)
	id := "my-org"
	e.cfg.SSOID = &id
	u := "https://vault.example.com"
	e.cfg.UIURLRaw = &u
	h := &ssoHarness{e: e}
	e.ssoFn = h.obtain
	return e, h
}

func TestSSOHappyPath(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{})
	sess, err := e.login(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if sess.AccessToken == "" || sess.ProtectedKey == "" || h.rounds.Load() != 1 {
		t.Fatalf("%+v rounds %d", sess, h.rounds.Load())
	}
	if h.opts[0].UIURL != "https://vault.example.com" || h.opts[0].SSOID != "my-org" {
		t.Fatalf("%+v", h.opts[0])
	}
	grants := e.srv.RequestsTo("POST", "/identity/connect/token")
	if len(grants) != 1 {
		t.Fatalf("%d token requests", len(grants))
	}
	body := string(grants[0].Body)
	if !strings.Contains(body, "grant_type=authorization_code") || strings.Contains(body, "password") {
		t.Fatalf("grant body: %s", body)
	}
	if !strings.Contains(body, "redirect_uri=http%3A%2F%2Flocalhost%3A") {
		t.Fatalf("redirect uri: %s", body)
	}
}

func TestSSOWrongVerifierRejected(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{})
	h.tamper = func(string) string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
	sess, err := e.login(testPassword)
	if err == nil || sess != nil {
		t.Fatalf("login with a wrong PKCE verifier must fail: %v", err)
	}
	if strings.ContainsAny(err.Error(), "\n\x1b") {
		t.Fatalf("%q", err)
	}
}

func TestSSOWithTOTPRunsTheBrowserTwice(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret}})
	e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	if h.rounds.Load() != 2 {
		t.Fatalf("browser rounds: %d, want 2 (rbw repeats the flow for the code)", h.rounds.Load())
	}
}

func TestSSOWithEmailSessionToken(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{EmailAddress: testEmail, SSOEmail2faSessionToken: "sso-session-token"}})
	e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(e.acct.EmailCode()), nil }
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	reqs := e.srv.RequestsTo("POST", "/api/two-factor/send-email-login")
	if len(reqs) != 1 || !strings.Contains(string(reqs[0].Body), "sso-session-token") {
		t.Fatalf("send-email-login: %d", len(reqs))
	}
	if h.rounds.Load() != 2 {
		t.Fatalf("rounds %d", h.rounds.Load())
	}
}

func TestSSOHostileProtectedKey(t *testing.T) {
	e, _ := newSSOEnv(t, mockserver.AccountConfig{})
	// The catalogue faults match the password grant only.
	e.srv.Fault(mockserver.Fault{Method: "POST", Path: "/identity/connect/token",
		Match: func(r *mockserver.Request) bool {
			return strings.Contains(string(r.Body), "grant_type=authorization_code")
		},
		Apply: func(c *mockserver.Call) {
			r := c.Real()
			var doc map[string]any
			if err := json.Unmarshal(r.Body, &doc); err != nil {
				t.Error(err)
				c.Send(r)
				return
			}
			k, _ := doc["Key"].(string)
			parts := strings.Split(k, "|")
			doc["Key"] = parts[0]
			b, _ := json.Marshal(doc)
			h := r.Header.Clone()
			h.Del("Content-Length")
			c.Send(&mockserver.Response{Status: r.Status, Header: h, Body: b})
		}})
	sess, err := e.login(testPassword)
	if sess != nil || err == nil || (!errors.Is(err, login.ErrProtectedKey) && !errors.Is(err, api.ErrBadResponse)) {
		t.Fatalf("%v", err)
	}
}

func TestSSOKDFRefusedBeforeBrowser(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{})
	e.srv.Fault(mockserver.KDFPBKDF2(1))
	if _, err := e.login(testPassword); !errors.Is(err, kdf.ErrWeakKDF) {
		t.Fatalf("%v", err)
	}
	if h.rounds.Load() != 0 || len(h.opts) != 0 || tokenRequests(e.srv) != 0 {
		t.Fatal("the browser or the token endpoint was reached before the KDF check")
	}
}

func TestSSOBrowserFailure(t *testing.T) {
	e, _ := newSSOEnv(t, mockserver.AccountConfig{})
	e.ssoFn = func(ctx context.Context, o sso.Options) (sso.Result, error) {
		o.Ports = []int{19399}
		o.OpenBrowser = func(string) error { return errors.New("no browser") }
		return sso.Obtain(ctx, o)
	}
	_, err := e.login(testPassword)
	if !errors.Is(err, sso.ErrBrowser) || tokenRequests(e.srv) != 0 {
		t.Fatalf("%v", err)
	}
}

func TestNoSSOWithoutSSOID(t *testing.T) {
	e, h := newSSOEnv(t, mockserver.AccountConfig{})
	e.cfg.SSOID = nil
	if _, err := e.login(testPassword); err != nil || h.rounds.Load() != 0 {
		t.Fatalf("%v", err)
	}
}
