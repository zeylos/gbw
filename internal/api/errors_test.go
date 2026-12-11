package api

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestClassifyLogin(t *testing.T) {
	type want struct {
		kind    string // password, twofactor, registration, apikey, failed
		message string
		provs   []TwoFactorProvider
		token   string
	}
	cases := []struct {
		name string
		body string
		w    want
	}{
		{"official wrong password", `{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Username or password is incorrect. Try again.","Object":"error"}}`, want{kind: "password", message: "Username or password is incorrect. Try again."}},
		{"camelCase wrong password", `{"error":"invalid_grant","error_description":"invalid_username_or_password","errorModel":{"message":"bad"}}`, want{kind: "password", message: "bad"}},
		{"wrong password without model", `{"error":"invalid_grant","error_description":"invalid_username_or_password"}`, want{kind: "failed"}},
		{"wrong password model without message", `{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{}}`, want{kind: "failed"}},
		{"official 2fa", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"a***@example.com"}},"SsoEmail2faSessionToken":"tok"}`, want{kind: "twofactor", provs: []TwoFactorProvider{0, 1}, token: "tok"}},
		{"camelCase 2fa numbers", `{"error":"invalid_grant","error_description":"Two factor required.","twoFactorProviders":[0,3],"ssoEmail2faSessionToken":"t2"}`, want{kind: "twofactor", provs: []TwoFactorProvider{0, 3}, token: "t2"}},
		{"vaultwarden 2fa", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":[0],"TwoFactorProviders2":{"0":null},"MasterPasswordPolicy":{"Object":"masterPasswordPolicy"}}`, want{kind: "twofactor", provs: []TwoFactorProvider{0}}},
		{"2fa unknown provider", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","99","x",null,{},7]}`, want{kind: "twofactor", provs: []TwoFactorProvider{0, 99, 7}}},
		{"2fa webauthn", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":[7],"TwoFactorProviders2":{"7":{"challenge":"abc","rpId":"example.com"}}}`, want{kind: "twofactor", provs: []TwoFactorProvider{7}}},
		{"2fa only providers2", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders2":{"7":{},"0":null,"zz":1}}`, want{kind: "twofactor", provs: []TwoFactorProvider{0, 7}}},
		{"2fa no providers", `{"error":"invalid_grant","error_description":"Two factor required."}`, want{kind: "failed"}},
		{"captcha", `{"error":"invalid_grant","error_description":"Captcha required."}`, want{kind: "registration"}},
		{"invalid client", `{"error":"invalid_client"}`, want{kind: "apikey"}},
		{"invalid client with text", `{"error":"invalid_client","error_description":"x"}`, want{kind: "apikey"}},
		{"vw wrong password", `{"error":"","error_description":"","ErrorModel":{"Message":"Username or password is incorrect. Try again","Object":"error"}}`, want{kind: "password", message: "Username or password is incorrect. Try again"}},
		{"vw wrong password no description", `{"error":"","ErrorModel":{"Message":"Username or password is incorrect. Try again"}}`, want{kind: "password", message: "Username or password is incorrect. Try again"}},
		{"vw totp not number", `{"error":"","error_description":"","ErrorModel":{"Message":"TOTP code is not a number"}}`, want{kind: "password", message: "TOTP code is not a number"}},
		{"vw totp invalid", `{"error":"","error_description":"","ErrorModel":{"Message":"Invalid TOTP code! Server time: 2026-12-10 01:02:03 UTC"}}`, want{kind: "password", message: "Invalid TOTP code! Server time: 2026-12-10 01:02:03 UTC"}},
		{"vw other message", `{"error":"","error_description":"","ErrorModel":{"Message":"Account is locked"}}`, want{kind: "failed"}},
		{"vw description set", `{"error":"","error_description":"x","ErrorModel":{"Message":"TOTP code is not a number"}}`, want{kind: "failed"}},
		{"unknown error", `{"error":"unauthorized_client"}`, want{kind: "failed"}},
		{"invalid grant other", `{"error":"invalid_grant","error_description":"invalid_grant"}`, want{kind: "failed"}},
		{"empty body", ``, want{kind: "failed"}},
		{"non json", `<html>Bad Gateway</html>`, want{kind: "failed"}},
		{"json array", `[]`, want{kind: "failed"}},
		{"json null", `null`, want{kind: "failed"}},
		{"error not string", `{"error":5}`, want{kind: "failed"}},
		{"no error key", `{"ErrorModel":{"Message":"TOTP code is not a number"}}`, want{kind: "failed"}},
		{"no description", `{"error":"","ErrorModel":{"Message":"TOTP code is not a number"}}`, want{kind: "password", message: "TOTP code is not a number"}},
		{"wrong types", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":"0","ErrorModel":3}`, want{kind: "failed"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := classifyLogin([]byte(c.body), 400)
			switch c.w.kind {
			case "password":
				var e *ErrIncorrectPassword
				if !errors.As(err, &e) || e.Message != c.w.message {
					t.Fatalf("got %#v", err)
				}
			case "twofactor":
				var e *ErrTwoFactorRequired
				if !errors.As(err, &e) {
					t.Fatalf("got %#v", err)
				}
				if !reflect.DeepEqual(e.Providers, c.w.provs) || e.SSOEmail2FASessionToken != c.w.token {
					t.Fatalf("providers %v token %q", e.Providers, e.SSOEmail2FASessionToken)
				}
			case "registration":
				var e *ErrRegistrationRequired
				if !errors.As(err, &e) {
					t.Fatalf("got %#v", err)
				}
			case "apikey":
				var e *ErrIncorrectAPIKey
				if !errors.As(err, &e) {
					t.Fatalf("got %#v", err)
				}
			case "failed":
				var e *ErrRequestFailed
				if !errors.As(err, &e) || e.Status != 400 {
					t.Fatalf("got %#v", err)
				}
			}
		})
	}
}

func TestTwoFactorKeepsRawProviders2(t *testing.T) {
	body := `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["7"],"TwoFactorProviders2":{"7":{"challenge":"Q0hBTA","rpId":"vault.example.com","allowCredentials":[{"type":"public-key","id":"aWQ"}],"userVerification":"discouraged","timeout":60000,"extensions":{"appid":"https://vault.example.com/app-id.json"}}}}`
	var e *ErrTwoFactorRequired
	if err := classifyLogin([]byte(body), 400); !errors.As(err, &e) {
		t.Fatal(err)
	}
	if !e.Has(WebAuthn) || e.Has(Email) || !strings.Contains(string(e.Providers2["7"]), `"rpId":"vault.example.com"`) {
		t.Fatalf("%v %s", e.Providers, e.Providers2["7"])
	}
	if e.Error() != "two-factor authentication required: webauthn" {
		t.Fatal(e.Error())
	}
}

func TestSanitizeInErrors(t *testing.T) {
	body := `{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"bad\u001b[31m red\r\nline2\u0000‮ evil"}}`
	var e *ErrIncorrectPassword
	if err := classifyLogin([]byte(body), 400); !errors.As(err, &e) {
		t.Fatal(err)
	}
	if strings.ContainsAny(e.Message, "\x1b\r\n\x00‮") {
		t.Fatalf("message %q", e.Message)
	}
	long := `{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"` + strings.Repeat("a", 5000) + `"}}`
	if err := classifyLogin([]byte(long), 400); !errors.As(err, &e) || len([]rune(e.Message)) > MaxMessageRunes+3 {
		t.Fatalf("long message %d", len(e.Message))
	}
}

func TestSanitizeMessage(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"  trim  ":        "trim",
		"a\nb\tc\rd":      "a b c d",
		"x\x00y\x1bz\x7f": "xyz",
		"bidi‮over​":      "bidiover",
		"line sep":        "line sep",
		"bad\xffutf8":     "bad�utf8",
		"é中":              "é中",
		"":                "",
		"\u0085next":      "next",
	} {
		if got := SanitizeMessage(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	got := SanitizeMessage(strings.Repeat("é", 1000))
	if len([]rune(got)) != MaxMessageRunes+3 || !strings.HasSuffix(got, "...") {
		t.Fatalf("limit: %d runes", len([]rune(got)))
	}
}

func TestProviderNames(t *testing.T) {
	want := map[TwoFactorProvider]string{Authenticator: "authenticator", Email: "email", Duo: "duo", Yubikey: "yubikey", U2f: "u2f", Remember: "remember", OrganizationDuo: "organization_duo", WebAuthn: "webauthn", 42: "unknown(42)"}
	for p, n := range want {
		if p.String() != n {
			t.Errorf("%d: %q", p, p.String())
		}
	}
	if !WebAuthn.Known() || TwoFactorProvider(8).Known() || TwoFactorProvider(-1).Known() {
		t.Fatal("Known")
	}
}
