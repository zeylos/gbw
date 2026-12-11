package login_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/twofactor"
)

const totpSecret = "JBSWY3DPEHPK3PXP"

func totpNow() string { return mockserver.TOTPCode(totpSecret, time.Now()) }

func TestTOTPWrongThenRight(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret}})
	e.prompt.codes = func(_ promptCall, n int) ([]byte, error) {
		if n == 1 {
			return []byte("000000"), nil
		}
		return []byte(totpNow()), nil
	}
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	calls, _ := e.prompt.snapshot()
	if len(calls) != 2 || calls[0].Last != "" || calls[0].Header != "Authenticator App" ||
		calls[0].Message != "Enter the 6 digit verification code from your authenticator app." {
		t.Fatalf("calls: %+v", calls)
	}
	if !strings.HasPrefix(calls[1].Last, "Invalid TOTP code! Server time: ") || !strings.HasSuffix(calls[1].Last, " (attempt 2/3)") {
		t.Fatalf("last error: %q", calls[1].Last)
	}
}

func TestThreeWrongCodes(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret}})
	e.prompt.codes = fixedCode("000000")
	_, err := e.login(testPassword)
	tfe := mustAs[*login.TwoFactorError](t, err)
	if tfe.Provider != api.Authenticator {
		t.Fatalf("%+v", tfe)
	}
	var ip *api.ErrIncorrectPassword
	if errors.As(err, &ip) {
		t.Fatal("a wrong code must not look like a wrong password: the agent would retry the password")
	}
	calls, _ := e.prompt.snapshot()
	if len(calls) != 3 || !strings.HasSuffix(calls[2].Last, " (attempt 3/3)") {
		t.Fatalf("calls: %+v", calls)
	}
}

func TestRepeatedTwoFactorRequiredMapsToNotANumber(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret}})
	e.prompt.codes = fixedCode("")
	_, err := e.login(testPassword)
	tfe := mustAs[*login.TwoFactorError](t, err)
	if tfe.Message != "TOTP code is not a number" {
		t.Fatalf("%q", tfe.Message)
	}
	calls, _ := e.prompt.snapshot()
	if len(calls) != 3 || calls[1].Last != "TOTP code is not a number (attempt 2/3)" {
		t.Fatalf("calls: %+v", calls)
	}
}

func TestCancel(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret}})
	_, err := e.login(testPassword)
	if !errors.Is(err, login.ErrCancelled) {
		t.Fatalf("got %v", err)
	}
}

func TestEmailWithAndWithoutSSOToken(t *testing.T) {
	for _, sso := range []string{"", "sso-session-token"} {
		t.Run("sso="+sso, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{Flavor: mockserver.Vaultwarden}, mockserver.AccountConfig{
				TwoFactor: mockserver.TwoFactor{EmailAddress: testEmail, SSOEmail2faSessionToken: sso}})
			e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(e.acct.EmailCode()), nil }
			// The Vaultwarden flavor sends no code with the challenge: the login without SSO token cannot get one.
			if sso == "" {
				e.prompt.codes = fixedCode("123456")
				_, err := e.login(testPassword)
				mustAs[*api.ErrRequestFailed](t, err) // as rbw: Vaultwarden does not name this error
				if n := len(e.srv.RequestsTo("POST", "/api/two-factor/send-email-login")); n != 0 {
					t.Fatalf("send-email-login called %d times without an SSO session token", n)
				}
				return
			}
			if _, err := e.login(testPassword); err != nil {
				t.Fatal(err)
			}
			reqs := e.srv.RequestsTo("POST", "/api/two-factor/send-email-login")
			if len(reqs) != 1 || !strings.Contains(string(reqs[0].Body), sso) {
				t.Fatalf("send-email-login: %+v", reqs)
			}
			calls, _ := e.prompt.snapshot()
			if calls[0].Header != "Email Code" || calls[0].Message != "Enter the PIN you received via email." {
				t.Fatalf("%+v", calls[0])
			}
		})
	}
	t.Run("official server sends the code itself", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{Flavor: mockserver.Official}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{EmailAddress: testEmail}})
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(e.acct.EmailCode()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		if n := len(e.srv.RequestsTo("POST", "/api/two-factor/send-email-login")); n != 0 {
			t.Fatalf("send-email-login called %d times", n)
		}
	})
}

func TestYubikey(t *testing.T) {
	otp := "ccccccbcdefgccccccbcdefgccccccbcdefgccccccbc"[:44]
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{YubiKeyOTP: otp}})
	e.prompt.codes = fixedCode(otp)
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	calls, _ := e.prompt.snapshot()
	if calls[0].Header != "Yubikey" || calls[0].Message != "Insert your Yubikey and push the button." {
		t.Fatalf("%+v", calls[0])
	}
}

func TestProviderListFaults(t *testing.T) {
	tests := []struct {
		name  string
		fault mockserver.Fault
		want  string
	}{
		{"unknown provider", mockserver.TwoFactorUnknownProvider(), "unsupported two factor methods: [Unknown(99)]"},
		{"empty list", mockserver.TwoFactorProvidersEmpty(), ""},
		{"non numeric", mockserver.TwoFactorProvidersNonNumeric(), ""},
		{"duo and u2f only", mockserver.TwoFactorProvidersRaw([]any{"2", "4", "6"}, map[string]any{"2": nil, "4": nil, "6": nil}),
			"unsupported two factor methods: [Duo, U2f, OrganizationDuo]"},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
			e.srv.Fault(c.fault)
			_, err := e.login(testPassword)
			if err == nil {
				t.Fatal("must fail")
			}
			if c.want != "" && err.Error() != c.want {
				t.Fatalf("got %q, want %q", err, c.want)
			}
			if calls, _ := e.prompt.snapshot(); len(calls) != 0 || e.asserter.calls.Load() != 0 {
				t.Fatal("nothing must be prompted")
			}
			if c.want == "" {
				var u *twofactor.UnsupportedError
				var rf *api.ErrRequestFailed
				if !errors.As(err, &u) && !errors.As(err, &rf) {
					t.Fatalf("unexpected: %v", err)
				}
			}
		})
	}
}

func TestOnlyUnsupportedProvidersText(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	e.srv.Fault(mockserver.TwoFactorProvidersAsNumbers().On("POST", "/identity/connect/token"))
	// Providers 0 and 1 are supported: the prompt runs and the user cancels.
	if _, err := e.login(testPassword); !errors.Is(err, login.ErrCancelled) {
		t.Fatalf("got %v", err)
	}
}

func TestOrderWithFidoAndAuthenticator(t *testing.T) {
	cred := []byte("credential-1")
	tf := mockserver.TwoFactor{TOTPSecret: totpSecret, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}
	t.Run("fido present: webauthn first", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		if e.asserter.calls.Load() != 1 {
			t.Fatal("asserter not used")
		}
		if calls, _ := e.prompt.snapshot(); len(calls) != 0 {
			t.Fatal("no code prompt expected")
		}
		if len(e.prompt.touches) != 1 || e.prompt.touches[0] != "localhost" || e.prompt.dismiss != 1 {
			t.Fatalf("touch prompt: %v dismiss %d", e.prompt.touches, e.prompt.dismiss)
		}
	})
	t.Run("no fido: authenticator, asserter untouched", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
		e.asserter.present = false
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		if e.asserter.calls.Load() != 0 {
			t.Fatal("asserter called")
		}
	})
	t.Run("config order authenticator first", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
		e.cfg.TwoFactorOrder = []string{"authenticator", "webauthn"}
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		if e.asserter.calls.Load() != 0 {
			t.Fatal("asserter called")
		}
	})
	t.Run("config order excludes the offered provider", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
		e.cfg.TwoFactorOrder = []string{"email"}
		_, err := e.login(testPassword)
		mustAs[*twofactor.UnsupportedError](t, err)
	})
	t.Run("authenticator fails 3 times, then webauthn by config order", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
		e.cfg.TwoFactorOrder = []string{"authenticator", "webauthn"}
		e.prompt.codes = fixedCode("000000")
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		if calls, warns := e.prompt.snapshot(); len(calls) != 3 || len(warns) != 1 || e.asserter.calls.Load() != 1 {
			t.Fatalf("calls %d warns %v asserts %d", len(calls), warns, e.asserter.calls.Load())
		}
	})
}

func TestWebAuthnFailuresFallBack(t *testing.T) {
	cred := []byte("credential-1")
	tf := mockserver.TwoFactor{TOTPSecret: totpSecret, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}
	tests := []struct {
		name string
		prep func(e *env)
	}{
		{"asserter error", func(e *env) {
			e.asserter.fn = func(context.Context, twofactor.WebAuthnRequest, []byte) (twofactor.Assertion, error) {
				return twofactor.Assertion{}, errors.New("device error")
			}
		}},
		{"asserter timeout", func(e *env) {
			rpID, _ := e.srv.WebAuthnOrigin()
			e.asserter.fn = func(ctx context.Context, _ twofactor.WebAuthnRequest, _ []byte) (twofactor.Assertion, error) {
				<-ctx.Done()
				return twofactor.Assertion{}, ctx.Err()
			}
			e.srv.Fault(mockserver.TwoFactorProvidersRaw([]any{"7", "0"}, map[string]any{"0": nil, "7": map[string]any{
				"challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "timeout": 50, "rpId": rpID,
				"allowCredentials": []any{}, "userVerification": "discouraged",
			}}).Once())
		}},
		{"assertion for a wrong challenge", func(e *env) {
			e.asserter.fn = func(_ context.Context, req twofactor.WebAuthnRequest, cd []byte) (twofactor.Assertion, error) {
				return goodAssertion(req, twofactor.BuildClientDataJSON([]byte("another challenge!!"), "http://127.0.0.1")), nil
			}
		}},
		{"touch prompt fails", func(e *env) { e.prompt.touchErr = errors.New("no prompt") }},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
			c.prep(e)
			e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
			if _, err := e.login(testPassword); err != nil {
				t.Fatal(err)
			}
			calls, warns := e.prompt.snapshot()
			if len(calls) != 1 || len(warns) != 1 {
				t.Fatalf("calls %d warns %v", len(calls), warns)
			}
		})
	}
	t.Run("webauthn only and no device", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}})
		e.asserter.present = false
		_, err := e.login(testPassword)
		if !errors.Is(err, twofactor.ErrNoSecurityKey) {
			t.Fatalf("got %v", err)
		}
		if e.asserter.calls.Load() != 0 {
			t.Fatal("asserter called")
		}
	})
	t.Run("nil asserter", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}})
		e.asserter = nil
		e.deps = login.Deps{API: e.client, Config: e.cfg, Prompter: e.prompt}
		_, err := login.Login(context.Background(), e.deps, testEmail, pw(t, testPassword))
		if !errors.Is(err, twofactor.ErrNoSecurityKey) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestWebAuthnHostileChallengesNeverReachTheKey(t *testing.T) {
	tests := []struct {
		name  string
		fault mockserver.Fault
		want  error
	}{
		{"foreign rpId", mockserver.TwoFactorWebAuthnForeignRPID("accounts.google.com"), twofactor.ErrRPIDMismatch},
		{"tld only", mockserver.TwoFactorWebAuthnForeignRPID("com"), twofactor.ErrRPIDMismatch},
		{"sibling domain", mockserver.TwoFactorWebAuthnForeignRPID("127.0.0.2"), twofactor.ErrRPIDMismatch},
		{"foreign appid", mockserver.TwoFactorWebAuthnForeignAppID("https://evil.example/app-id.json"), twofactor.ErrRPIDMismatch},
		{"appid other port", mockserver.TwoFactorWebAuthnForeignAppID("http://127.0.0.1:1/app-id.json"), twofactor.ErrRPIDMismatch},
		{"user verification required", mockserver.TwoFactorWebAuthn(func(o map[string]any) { o["userVerification"] = "required" }), twofactor.ErrUserVerificationRequired},
		{"missing challenge", mockserver.TwoFactorWebAuthnMissingFields("challenge"), twofactor.ErrInvalidRequest},
		{"missing rpId", mockserver.TwoFactorWebAuthnMissingFields("rpId"), twofactor.ErrInvalidRequest},
		{"oversized challenge", mockserver.TwoFactorWebAuthn(func(o map[string]any) { o["challenge"] = strings.Repeat("A", 4000) }), twofactor.ErrInvalidRequest},
		{"short challenge", mockserver.TwoFactorWebAuthn(func(o map[string]any) { o["challenge"] = "AAAA" }), twofactor.ErrInvalidRequest},
		{"10k allowCredentials", mockserver.TwoFactorWebAuthnHugeAllowCredentials(10000), twofactor.ErrInvalidRequest},
		{"challenge wrong type", mockserver.TwoFactorWebAuthn(func(o map[string]any) { o["challenge"] = []any{1, 2} }), twofactor.ErrInvalidRequest},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
			e.srv.Fault(c.fault)
			_, err := e.login(testPassword)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if n := e.asserter.calls.Load(); n != 0 || len(e.prompt.touches) != 0 {
				t.Fatalf("the security key was asked %d times", n)
			}
		})
	}
	t.Run("stops without a secret prompt", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret,
			WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{[]byte("c")}, RPID: "accounts.google.com"}}})
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		_, err := e.login(testPassword)
		if !errors.Is(err, twofactor.ErrRPIDMismatch) {
			t.Fatalf("got %v", err)
		}
		var tfe *login.TwoFactorError
		if errors.As(err, &tfe) {
			t.Fatal("the mismatch must not be a TwoFactorError")
		}
		msg := err.Error()
		for _, w := range []string{"accounts.google.com", "expected host", `"localhost"`, "webauthn_origin", "can be hostile"} {
			if !strings.Contains(msg, w) {
				t.Fatalf("the error lacks %q: %s", w, msg)
			}
		}
		if e.asserter.calls.Load() != 0 || len(e.prompt.touches) != 0 {
			t.Fatal("the security key was touched")
		}
		if calls, warns := e.prompt.snapshot(); len(calls) != 0 || len(warns) != 0 {
			t.Fatalf("no code prompt or warning is allowed: %+v %v", calls, warns)
		}
	})
	t.Run("origin from config is checked, not the server", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{[]byte("c")}}}})
		other := "https://vault.example.org"
		e.cfg.WebAuthnOriginRaw = &other
		_, err := e.login(testPassword)
		if !errors.Is(err, twofactor.ErrRPIDMismatch) || e.asserter.calls.Load() != 0 {
			t.Fatalf("got %v", err)
		}
	})
}

func TestWebAuthnAppIDAssertionEndToEnd(t *testing.T) {
	cred := []byte("credential-1")
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}})
	e.asserter.fn = func(_ context.Context, req twofactor.WebAuthnRequest, cd []byte) (twofactor.Assertion, error) {
		if req.AppID == "" {
			t.Error("the challenge has no appid")
		}
		h := sha256.Sum256([]byte(req.AppID))
		a := goodAssertion(req, cd)
		a.AuthenticatorData = append(h[:], 0x01, 0, 0, 0, 1)
		a.UsedAppID = true
		return a, nil
	}
	if _, err := e.login(testPassword); err != nil {
		t.Fatalf("an appid assertion must work: %v", err)
	}
	e = newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}})
	e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
	e.asserter.fn = func(_ context.Context, req twofactor.WebAuthnRequest, cd []byte) (twofactor.Assertion, error) {
		a := goodAssertion(req, cd)
		a.UsedAppID = true
		return a, nil
	}
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	if _, warns := e.prompt.snapshot(); len(warns) != 1 {
		t.Fatalf("an appid flag with the rpId hash must fail and fall back: %v", warns)
	}
}

func TestWebAuthnOriginWithZeroPaddedPort(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{[]byte("credential-1")}}}})
	_, origin := e.srv.WebAuthnOrigin()
	i := strings.LastIndex(origin, ":")
	padded := origin[:i+1] + "000" + origin[i+1:]
	e.cfg.WebAuthnOriginRaw = &padded
	if _, err := e.login(testPassword); err != nil {
		t.Fatalf("the origin %s must normalise: %v", padded, err)
	}
}

func TestWebAuthnWarningsReachTheUser(t *testing.T) {
	cred := []byte("credential-1")
	withTOTP := mockserver.TwoFactor{TOTPSecret: totpSecret, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}
	t.Run("mismatch is the login error", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{
			WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}, RPID: "accounts.google.com"}}})
		_, err := e.login(testPassword)
		if err == nil || !strings.Contains(err.Error(), "accounts.google.com") || !strings.Contains(err.Error(), "can be hostile") ||
			!errors.Is(err, twofactor.ErrRPIDMismatch) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the error names the rpId when the host text says appid", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{
			WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}, RPID: "appid.evil.test"}}})
		_, err := e.login(testPassword)
		if err == nil || !strings.Contains(err.Error(), `rpId "appid.evil.test"`) || strings.Contains(err.Error(), "for appid") ||
			errors.Is(err, twofactor.ErrAppIDMismatch) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the error names the appid when the appid failed", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
		e.srv.Fault(mockserver.TwoFactorWebAuthnForeignAppID("https://evil.example/app-id.json"))
		_, err := e.login(testPassword)
		if err == nil || !strings.Contains(err.Error(), `for appid "https://evil.example/app-id.json"`) ||
			!errors.Is(err, twofactor.ErrAppIDMismatch) || !errors.Is(err, twofactor.ErrRPIDMismatch) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("hostile text is sanitised and clipped", func(t *testing.T) {
		evil := strings.Repeat("a", 100) + ".example\x1b[31m"
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: totpSecret,
			WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}, RPID: evil}}})
		_, err := e.login(testPassword)
		if err == nil || strings.ContainsAny(err.Error(), "\x1b\n") || !strings.Contains(err.Error(), "can be hostile") ||
			len(err.Error()) > 400 || !errors.Is(err, twofactor.ErrRPIDMismatch) {
			t.Fatalf("%q", err)
		}
	})
	t.Run("pin needed", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: withTOTP})
		e.asserter.fn = func(context.Context, twofactor.WebAuthnRequest, []byte) (twofactor.Assertion, error) {
			return twofactor.Assertion{}, fmt.Errorf("a security key needs a PIN, which gbw does not support: %w", twofactor.ErrUserVerificationRequired)
		}
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		calls, _ := e.prompt.snapshot()
		if len(calls) != 1 || !strings.Contains(calls[0].Last, "needs a PIN") || !strings.Contains(calls[0].Last, "gbw does not support") {
			t.Fatalf("%+v", calls)
		}
	})
	t.Run("no key found", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: withTOTP})
		e.asserter.fn = func(context.Context, twofactor.WebAuthnRequest, []byte) (twofactor.Assertion, error) {
			return twofactor.Assertion{}, twofactor.ErrNoSecurityKey
		}
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		calls, _ := e.prompt.snapshot()
		if len(calls) != 1 || !strings.Contains(calls[0].Last, "no security key found") {
			t.Fatalf("%+v", calls)
		}
	})
	t.Run("key removed after the first check", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: withTOTP})
		e.asserter.present = false
		e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
		if _, err := e.login(testPassword); err != nil {
			t.Fatal(err)
		}
		calls, _ := e.prompt.snapshot()
		if len(calls) != 1 || calls[0].Last != "" {
			t.Fatalf("no WebAuthn attempt without a key: %+v", calls)
		}
	})
}

func TestWebAuthnSkippedByTheUser(t *testing.T) {
	cred := []byte("credential-1")
	tf := mockserver.TwoFactor{TOTPSecret: totpSecret, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}}
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: tf})
	e.prompt.skip = true
	var sawCancel atomic.Bool
	e.asserter.fn = func(ctx context.Context, _ twofactor.WebAuthnRequest, _ []byte) (twofactor.Assertion, error) {
		select {
		case <-ctx.Done():
			sawCancel.Store(true)
			return twofactor.Assertion{}, ctx.Err()
		case <-time.After(20 * time.Second):
			return twofactor.Assertion{}, errors.New("the wait was not cancelled")
		}
	}
	e.prompt.codes = func(promptCall, int) ([]byte, error) { return []byte(totpNow()), nil }
	start := time.Now()
	if _, err := e.login(testPassword); err != nil {
		t.Fatal(err)
	}
	if !sawCancel.Load() || time.Since(start) > 10*time.Second {
		t.Fatalf("the assertion context was not cancelled (%v)", time.Since(start))
	}
	calls, warns := e.prompt.snapshot()
	if len(calls) != 1 || calls[0].Provider != api.Authenticator || calls[0].Last != "" || len(warns) != 0 {
		t.Fatalf("a skip must go to the next method without a warning: %+v %v", calls, warns)
	}
	if e.prompt.dismiss != 1 {
		t.Fatalf("dismissed %d", e.prompt.dismiss)
	}
}

func TestWebAuthnSkipWithoutNextMethod(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{
		WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{[]byte("c")}}}})
	e.prompt.skip = true
	e.asserter.fn = func(ctx context.Context, _ twofactor.WebAuthnRequest, _ []byte) (twofactor.Assertion, error) {
		<-ctx.Done()
		return twofactor.Assertion{}, ctx.Err()
	}
	_, err := e.login(testPassword)
	var tfe *login.TwoFactorError
	if !errors.As(err, &tfe) || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("got %v", err)
	}
}
