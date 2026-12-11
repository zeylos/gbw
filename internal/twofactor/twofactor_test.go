package twofactor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
)

func TestOrder(t *testing.T) {
	A, E, Y, W := api.Authenticator, api.Email, api.Yubikey, api.WebAuthn
	tests := []struct {
		name    string
		cfg     []string
		offered []api.TwoFactorProvider
		fido    bool
		want    []api.TwoFactorProvider
	}{
		{"auto, fido", nil, []api.TwoFactorProvider{A, W}, true, []api.TwoFactorProvider{W, A}},
		{"auto, no fido", nil, []api.TwoFactorProvider{A, W}, false, []api.TwoFactorProvider{A}},
		{"auto, webauthn only, no fido", nil, []api.TwoFactorProvider{W}, false, []api.TwoFactorProvider{W}},
		{"rbw order", nil, []api.TwoFactorProvider{E, Y, A}, false, []api.TwoFactorProvider{A, Y, E}},
		{"config order", []string{"email", "webauthn", "authenticator"}, []api.TwoFactorProvider{A, W, E}, false, []api.TwoFactorProvider{E, W, A}},
		{"config filtered by offer", []string{"yubikey", "authenticator"}, []api.TwoFactorProvider{A}, true, []api.TwoFactorProvider{A}},
		{"config repeats and unknown names", []string{"email", "email", "x"}, []api.TwoFactorProvider{E}, true, []api.TwoFactorProvider{E}},
		{"unsupported only", nil, []api.TwoFactorProvider{api.Duo, api.U2f, 99}, true, nil},
		{"empty", nil, nil, true, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Order(tc.cfg, tc.offered, tc.fido); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUnsupportedText(t *testing.T) {
	e := &UnsupportedError{Offered: []api.TwoFactorProvider{api.Duo, api.WebAuthn, 12}}
	if got, want := e.Error(), "unsupported two factor methods: [Duo, WebAuthn, Unknown(12)]"; got != want {
		t.Fatalf("got %q", got)
	}
}

func TestPromptTexts(t *testing.T) {
	p := PromptFor(api.Authenticator, "")
	if p.Header != "Authenticator App" || p.Message != "Enter the 6 digit verification code from your authenticator app." || !p.Grab {
		t.Fatalf("%+v", p)
	}
	if p := PromptFor(api.Email, ""); p.Grab || p.Header != "Email Code" {
		t.Fatalf("%+v", p)
	}
	if p := PromptFor(api.WebAuthn, "example.com"); p.Message != "Touch your security key for example.com." {
		t.Fatalf("%+v", p)
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func challengeJSON(mut func(m map[string]any)) json.RawMessage {
	m := map[string]any{
		"challenge": b64(bytes.Repeat([]byte{7}, 32)), "timeout": 60000, "rpId": "vault.example.com",
		"allowCredentials": []any{map[string]any{"type": "public-key", "id": b64([]byte("cred1"))}},
		"userVerification": "discouraged", "extensions": map[string]any{"appid": "https://vault.example.com/app-id.json"},
		"status": "ok", "unknown": 1,
	}
	if mut != nil {
		mut(m)
	}
	raw, _ := json.Marshal(m)
	return raw
}

func TestParseAndValidate(t *testing.T) {
	const origin = "https://vault.example.com"
	long := strings.Repeat("a", 254)
	many := make([]any, 65)
	for i := range many {
		many[i] = map[string]any{"type": "public-key", "id": b64([]byte{byte(i)})}
	}
	type tc struct {
		name     string
		mut      func(m map[string]any)
		origin   string
		parseErr bool
		valErr   error
		anyVal   bool
	}
	tests := []tc{
		{name: "ok"},
		{name: "padded challenge", mut: func(m map[string]any) { m["challenge"] = b64(bytes.Repeat([]byte{7}, 31)) + "=" }},
		{name: "parent domain", mut: func(m map[string]any) { m["rpId"] = "example.com" }},
		{name: "bare tld", mut: func(m map[string]any) { m["rpId"] = "com" }, valErr: ErrRPIDMismatch},
		{name: "foreign rpid", mut: func(m map[string]any) { m["rpId"] = "accounts.google.com" }, valErr: ErrRPIDMismatch},
		{name: "sibling", mut: func(m map[string]any) { m["rpId"] = "evil.example.com" }, valErr: ErrRPIDMismatch},
		{name: "suffix trick", mut: func(m map[string]any) { m["rpId"] = "ault.example.com" }, valErr: ErrRPIDMismatch},
		{name: "upper case rpid", mut: func(m map[string]any) { m["rpId"] = "Vault.example.com" }, valErr: ErrRPIDMismatch},
		{name: "trailing dot rpid", mut: func(m map[string]any) { m["rpId"] = "example.com." }, valErr: ErrRPIDMismatch},
		{name: "foreign appid", mut: func(m map[string]any) { m["extensions"] = map[string]any{"appid": "https://evil.test/app-id.json"} }, valErr: ErrRPIDMismatch},
		{name: "http appid", mut: func(m map[string]any) {
			m["extensions"] = map[string]any{"appid": "http://vault.example.com/app-id.json"}
		}, valErr: ErrRPIDMismatch},
		{name: "appid other port", mut: func(m map[string]any) { m["extensions"] = map[string]any{"appid": "https://vault.example.com:8443/a"} }, valErr: ErrRPIDMismatch},
		{name: "appid with userinfo", mut: func(m map[string]any) { m["extensions"] = map[string]any{"appid": "https://x@vault.example.com/a"} }, valErr: ErrRPIDMismatch},
		{name: "appid absent", mut: func(m map[string]any) { delete(m, "extensions") }},
		{name: "uv required", mut: func(m map[string]any) { m["userVerification"] = "required" }, valErr: ErrUserVerificationRequired},
		{name: "uv preferred", mut: func(m map[string]any) { m["userVerification"] = "preferred" }},
		{name: "missing challenge", mut: func(m map[string]any) { delete(m, "challenge") }, parseErr: true},
		{name: "short challenge", mut: func(m map[string]any) { m["challenge"] = b64([]byte("short")) }, parseErr: true},
		{name: "huge challenge", mut: func(m map[string]any) { m["challenge"] = b64(make([]byte, 1025)) }, parseErr: true},
		{name: "challenge not base64", mut: func(m map[string]any) { m["challenge"] = "!!!!" }, parseErr: true},
		{name: "challenge wrong type", mut: func(m map[string]any) { m["challenge"] = 5 }, parseErr: true},
		{name: "missing rpid", mut: func(m map[string]any) { delete(m, "rpId") }, parseErr: true},
		{name: "long rpid", mut: func(m map[string]any) { m["rpId"] = long }, parseErr: true},
		{name: "65 creds", mut: func(m map[string]any) { m["allowCredentials"] = many }, parseErr: true},
		{name: "huge cred id", mut: func(m map[string]any) {
			m["allowCredentials"] = []any{map[string]any{"type": "public-key", "id": b64(make([]byte, 1024))}}
		}, parseErr: true},
		{name: "bad origin http", origin: "http://vault.example.com", valErr: ErrInvalidOrigin},
		{name: "origin with path", origin: "https://vault.example.com/web", valErr: ErrInvalidOrigin},
		{name: "empty origin", origin: "", valErr: ErrInvalidOrigin},
		{name: "ip host rpid parent", origin: "https://10.0.0.1", mut: func(m map[string]any) { m["rpId"] = "0.0.1" }, valErr: ErrRPIDMismatch},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			req, err := ParseWebAuthnChallenge(challengeJSON(c.mut))
			if c.parseErr {
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("parse err %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			o := origin
			if c.name == "bad origin http" || c.name == "origin with path" || c.name == "empty origin" || c.origin != "" {
				o = c.origin
			}
			err = req.Validate(o)
			if c.valErr == nil && err != nil || c.valErr != nil && !errors.Is(err, c.valErr) {
				t.Fatalf("validate err %v, want %v", err, c.valErr)
			}
		})
	}
}

func TestValidateLoopbackAndIP(t *testing.T) {
	req := WebAuthnRequest{RPID: "localhost"}
	for _, o := range []string{"http://localhost:8000", "http://localhost", "https://localhost"} {
		if err := req.Validate(o); err != nil {
			t.Errorf("%s: %v", o, err)
		}
	}
	if err := (WebAuthnRequest{RPID: "127.0.0.1"}).Validate("http://127.0.0.1:8000"); err != nil {
		t.Error(err)
	}
	if err := (WebAuthnRequest{RPID: "localhost"}).Validate("http://127.0.0.1:8000"); err == nil {
		t.Error("localhost rpId must not match an IP origin")
	}
	if err := req.Validate("http://evil.test"); err == nil {
		t.Error("http on a remote host must fail")
	}
}

func TestNormalizeOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Vault.Example.com":       "https://vault.example.com",
		"https://vault.example.com:443/":  "https://vault.example.com",
		"https://vault.example.com:8443":  "https://vault.example.com:8443",
		"http://[::1]:8000":               "http://[::1]:8000",
		"https://vault.example.com:0443":  "https://vault.example.com",
		"https://vault.example.com:00443": "https://vault.example.com",
		"http://localhost:0080":           "http://localhost",
		"http://localhost:08000":          "http://localhost:8000",
		"https://vault.example.com:80":    "https://vault.example.com:80",
		"http://localhost:443":            "http://localhost:443",
	} {
		got, err := NormalizeOrigin(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"vault.example.com", "ftp://x.com", "https://", "https://a b.com", "https://x.com:99999", "https://x.com:0", "https://x.com:000000",
		"https://u:p@x.com", "https://x.com?a=1", "https://x.com#f", "https://bücher.de", "https://x.com:", "javascript:alert(1)"} {
		if _, err := NormalizeOrigin(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestBuildClientDataJSON(t *testing.T) {
	got := string(BuildClientDataJSON([]byte{0xfb, 0xff, 0x00}, "https://a.example"))
	want := `{"type":"webauthn.get","challenge":"-_8A","origin":"https://a.example","crossOrigin":false}`
	if got != want {
		t.Fatalf("got %s", got)
	}
	got = string(BuildClientDataJSON(nil, "a\"b\\c\n\x01\x7f\xff"))
	want = `{"type":"webauthn.get","challenge":"","origin":"a\"b\\c\u000a\u0001` + "\x7f�" + `","crossOrigin":false}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestEncodeToken(t *testing.T) {
	a := Assertion{CredentialID: []byte("id"), AuthenticatorData: make([]byte, 37), Signature: []byte("sig"), ClientDataJSON: []byte("{}"), UsedAppID: true}
	got, err := EncodeToken(a)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":"aWQ","rawId":"aWQ","type":"public-key","extensions":{"appid":true},"response":{"authenticatorData":"%s","clientDataJson":"e30","signature":"c2ln"}}`,
		b64(make([]byte, 37)))
	if got != want {
		t.Fatalf("got %s", got)
	}
	for _, bad := range []Assertion{{}, {CredentialID: []byte("x"), AuthenticatorData: make([]byte, 36), Signature: []byte("s"), ClientDataJSON: []byte("{}")}} {
		if _, err := EncodeToken(bad); err == nil {
			t.Error("accepted bad assertion")
		}
	}
}

func FuzzParseWebAuthnChallenge(f *testing.F) {
	f.Add([]byte(challengeJSON(nil)), "https://vault.example.com")
	f.Add([]byte(`{}`), "https://x.com")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, raw []byte, origin string) {
		req, err := ParseWebAuthnChallenge(raw)
		if err != nil {
			return
		}
		if len(req.Challenge) < MinChallenge || len(req.Challenge) > MaxChallenge || len(req.AllowCredentials) > MaxAllowedCreds {
			t.Fatalf("limits broken: %+v", req)
		}
		if req.Validate(origin) != nil {
			return
		}
		o, err := NormalizeOrigin(origin)
		if err != nil {
			t.Fatalf("validated an origin that does not normalise: %q", origin)
		}
		ou, _ := url.Parse(o)
		host := ou.Hostname()
		if req.RPID != host && !strings.HasSuffix(host, "."+req.RPID) {
			t.Fatalf("rpId %q does not fit host %q", req.RPID, host)
		}
		if req.RPID != host && !strings.Contains(req.RPID, ".") {
			t.Fatalf("bare rpId %q accepted for %q", req.RPID, host)
		}
		if req.UserVerification == "required" {
			t.Fatal("required accepted")
		}
	})
}

func FuzzBuildClientDataJSON(f *testing.F) {
	f.Add([]byte("abc"), "https://x.com")
	f.Add([]byte{}, "\"\\\n\x00\xff")
	f.Fuzz(func(t *testing.T, ch []byte, origin string) {
		out := BuildClientDataJSON(ch, origin)
		var v struct {
			Type, Challenge, Origin string
			CrossOrigin             bool
		}
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatalf("invalid JSON %q: %v", out, err)
		}
		got, err := decodeB64URL(v.Challenge)
		if err != nil || !bytes.Equal(got, ch) && (len(got) != 0 || len(ch) != 0) {
			t.Fatalf("challenge round trip failed")
		}
		if want := strings.ToValidUTF8(origin, "�"); v.Origin != want || v.Type != "webauthn.get" || v.CrossOrigin {
			t.Fatalf("origin round trip: %q vs %q", v.Origin, want)
		}
	})
}

func TestClientDataJSONControlCharacters(t *testing.T) {
	for r := rune(0); r < 0x20; r++ {
		got := string(appendJSONString(nil, "a"+string(r)+"b"))
		want := `"a\u00` + string("0123456789abcdef"[r>>4]) + string("0123456789abcdef"[r&15]) + `b"`
		if got != want {
			t.Fatalf("U+%04X: got %s want %s", r, got, want)
		}
	}
}

func TestChallengeTimeoutIsClamped(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{`0.5`, MinTimeout}, {`1`, MinTimeout}, {`1e-9`, MinTimeout}, {`9999`, MinTimeout}, {`10000`, MinTimeout},
		{`45000`, 45 * time.Second}, {`120000`, MaxTimeout}, {`120001`, MaxTimeout},
		{`1e300`, MaxTimeout}, {`1e999`, DefaultTimeout}, {`"Inf"`, MaxTimeout}, {`"NaN"`, DefaultTimeout},
		{`-5`, DefaultTimeout}, {`0`, DefaultTimeout}, {`"abc"`, DefaultTimeout}, {`null`, DefaultTimeout}, {`[]`, DefaultTimeout},
		{`"30000"`, 30 * time.Second}, {``, DefaultTimeout},
	} {
		field := ""
		if tc.in != "" {
			field = `,"timeout":` + tc.in
		}
		r, err := ParseWebAuthnChallenge([]byte(`{"challenge":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY","rpId":"vault.example.com"` + field + `}`))
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if r.Timeout != tc.want {
			t.Errorf("timeout %q: got %v, want %v", tc.in, r.Timeout, tc.want)
		}
	}
}

func TestValidateNamesTheFieldThatFailed(t *testing.T) {
	const origin = "https://vault.example.com"
	err := WebAuthnRequest{RPID: "appid.evil.test"}.Validate(origin)
	if !errors.Is(err, ErrRPIDMismatch) || errors.Is(err, ErrAppIDMismatch) {
		t.Errorf("rpId failure: %v", err)
	}
	err = WebAuthnRequest{RPID: "vault.example.com", AppID: "https://evil.test/app-id.json"}.Validate(origin)
	if !errors.Is(err, ErrRPIDMismatch) || !errors.Is(err, ErrAppIDMismatch) {
		t.Errorf("appid failure: %v", err)
	}
}

func TestKeyDemandsUVErrorMatchesTheOldError(t *testing.T) {
	var err error = fmt.Errorf("wrapped: %w", &KeyDemandsUVError{Device: "key (1209:0001)"})
	var demand *KeyDemandsUVError
	if !errors.Is(err, ErrUserVerificationRequired) || !errors.As(err, &demand) || !strings.Contains(err.Error(), "key (1209:0001)") {
		t.Fatal(err)
	}
	if errors.Is(&KeyDemandsUVError{}, ErrNoSecurityKey) {
		t.Error("matches an unrelated error")
	}
}

func TestValidateStillRefusesRequiredUserVerification(t *testing.T) {
	r := WebAuthnRequest{RPID: "vault.example.com", UserVerification: "required"}
	if err := r.Validate("https://vault.example.com"); !errors.Is(err, ErrUserVerificationRequired) || errors.As(err, new(*KeyDemandsUVError)) {
		t.Fatal(err)
	}
}
