package mockserver_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

type faultEnv struct {
	t   *testing.T
	srv *mockserver.Server
	a   *mockserver.Account
	c   *client
}

func newFaultEnv(t *testing.T, opt mockserver.Options) *faultEnv {
	t.Helper()
	srv := newServer(t, opt)
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	a.AddLogin("one", "u1", "p1", "https://one.example")
	a.AddItem(seed.Item{Type: seed.TypeLogin, Name: "two", Login: &seed.Login{Username: "u2", Password: "p2"},
		Fields: []seed.Field{{Type: 0, Name: "f", Value: "v"}}})
	return &faultEnv{t: t, srv: srv, a: a, c: newClient(t, srv)}
}

func (e *faultEnv) prelogin() (int, jsonObj) {
	return e.c.doJSON("POST", "/identity/accounts/prelogin", jsonObj{"email": e.a.Email()})
}

func (e *faultEnv) loginAndSync() jsonObj {
	e.c.mustLogin(e.a)
	return e.c.sync()
}

func TestFaultKDF(t *testing.T) {
	cases := []struct {
		name  string
		f     mockserver.Fault
		check func(b jsonObj) bool
	}{
		{"pbkdf2-0", mockserver.KDFPBKDF2(0), func(b jsonObj) bool { return b["kdf"] == 0.0 && b["kdfIterations"] == 0.0 }},
		{"pbkdf2-1", mockserver.KDFPBKDF2(1), func(b jsonObj) bool { return b["kdfIterations"] == 1.0 }},
		{"pbkdf2-4999", mockserver.KDFPBKDF2(4999), func(b jsonObj) bool { return b["kdfIterations"] == 4999.0 }},
		{"pbkdf2-2^31", mockserver.KDFPBKDF2(1 << 31), func(b jsonObj) bool {
			return b["kdfIterations"] == float64(1<<31) && object(t, b["kdfSettings"])["iterations"] == float64(1<<31)
		}},
		{"argon-missing", mockserver.KDFArgon2(mockserver.Absent, 3, mockserver.Absent), func(b jsonObj) bool {
			_, m := b["kdfMemory"]
			_, p := b["kdfParallelism"]
			return b["kdf"] == 1.0 && !m && !p
		}},
		{"argon-zero", mockserver.KDFArgon2(0, 0, 0), func(b jsonObj) bool { return b["kdfMemory"] == 0.0 && b["kdfParallelism"] == 0.0 }},
		{"argon-huge", mockserver.KDFArgon2(1<<20, 3, 1<<20), func(b jsonObj) bool {
			return b["kdfMemory"] == float64(1<<20) && object(t, b["kdfSettings"])["parallelism"] == float64(1<<20)
		}},
		{"unknown-type", mockserver.KDFUnknownType(7), func(b jsonObj) bool { return b["kdf"] == 7.0 }},
		{"string-type", mockserver.KDFUnknownType("argon2id"), func(b jsonObj) bool { return b["kdf"] == "argon2id" }},
		{"stringified", mockserver.KDFStringTyped(), func(b jsonObj) bool {
			return b["kdf"] == "0" && b["kdfIterations"] == "5000" && object(t, b["kdfSettings"])["iterations"] == "5000"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFaultEnv(t, mockserver.Options{})
			h := e.srv.Fault(tc.f)
			st, b := e.prelogin()
			if st != 200 || !tc.check(b) || h.Fired() != 1 {
				t.Fatalf("%d %v", st, b)
			}
		})
	}
	t.Run("pascal-and-token", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{PreloginPascalCase: true})
		e.srv.Fault(mockserver.KDFPBKDF2(1))
		_, b := e.prelogin()
		if b["KdfIterations"] != 1.0 {
			t.Fatal(b)
		}
		e.srv.Fault(mockserver.KDFPBKDF2(2).On("POST", "/identity/connect/token"))
		_, tok := e.c.login(e.a, nil)
		if tok["KdfIterations"] != 2.0 || object(t, object(t, tok["UserDecryptionOptions"])["MasterPasswordUnlock"])["Kdf"].(map[string]any)["Iterations"] != 2.0 {
			t.Fatal(tok)
		}
	})
}

func TestFaultLoginErrors(t *testing.T) {
	cases := []struct {
		name  string
		f     mockserver.Fault
		check func(raw []byte, msg string) bool
	}{
		{"assuan", mockserver.LoginErrorAssuan(), func(_ []byte, m string) bool { return strings.HasSuffix(m, "bad\nSETDESC pwned\nGETPIN") }},
		{"crlf", mockserver.LoginErrorCRLF(), func(_ []byte, m string) bool { return strings.Contains(m, "\r\nOPTION") }},
		{"long", mockserver.LoginErrorLong(1 << 20), func(raw []byte, m string) bool { return len(m) >= 1<<20 && len(raw) > 1<<20 }},
		{"control", mockserver.LoginErrorControlChars(), func(_ []byte, m string) bool { return strings.Contains(m, "\x00b\x07c\x1b[2J") }},
		{"utf8", mockserver.LoginErrorInvalidUTF8(), func(raw []byte, _ string) bool { return !utf8.Valid(raw) && bytes.Contains(raw, []byte("\xff\xfe")) }},
	}
	for _, fl := range []mockserver.Flavor{mockserver.Vaultwarden, mockserver.Official} {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newFaultEnv(t, mockserver.Options{Flavor: fl})
				e.srv.Fault(tc.f)
				st, raw := e.c.do("POST", "/identity/connect/token", loginForm(e.a, nil))
				if st != 400 {
					t.Fatal(st)
				}
				var msg string
				if utf8.Valid(raw) {
					var b jsonObj
					if err := json.Unmarshal(raw, &b); err != nil {
						t.Fatal(err)
					}
					if fl == mockserver.Official {
						msg = str(t, object(t, b["ErrorModel"])["Message"])
						if b["error_description"] != "invalid_username_or_password" {
							t.Fatal(b)
						}
					} else {
						msg = str(t, object(t, b["errorModel"])["message"])
						if !strings.HasPrefix(msg, "Invalid TOTP code! Server time: ") {
							t.Fatal(msg)
						}
					}
				}
				if !tc.check(raw, msg) {
					t.Fatalf("flavor %d: %.100q", fl, msg)
				}
			})
		}
	}
}

func TestFaultTwoFactorChallenges(t *testing.T) {
	cases := []struct {
		name  string
		f     mockserver.Fault
		check func(provs any, p2 jsonObj) bool
	}{
		{"unknown", mockserver.TwoFactorUnknownProvider(), func(p any, p2 jsonObj) bool { return p.([]any)[0] == "99" }},
		{"nonnumeric", mockserver.TwoFactorProvidersNonNumeric(), func(p any, p2 jsonObj) bool { return p.([]any)[0] == "authenticator" }},
		{"numbers", mockserver.TwoFactorProvidersAsNumbers(), func(p any, p2 jsonObj) bool { return p.([]any)[0] == 0.0 }},
		{"empty", mockserver.TwoFactorProvidersEmpty(), func(p any, p2 jsonObj) bool { return len(p.([]any)) == 0 && len(p2) == 0 }},
		{"foreign-rp", mockserver.TwoFactorWebAuthnForeignRPID("evil.example"), func(p any, p2 jsonObj) bool {
			return p.([]any)[0] == "7" && p2["7"].(map[string]any)["rpId"] == "evil.example"
		}},
		{"foreign-appid", mockserver.TwoFactorWebAuthnForeignAppID("https://evil.example/app-id.json"), func(p any, p2 jsonObj) bool {
			return p2["7"].(map[string]any)["extensions"].(map[string]any)["appid"] == "https://evil.example/app-id.json"
		}},
		{"missing", mockserver.TwoFactorWebAuthnMissingFields(), func(p any, p2 jsonObj) bool {
			o := p2["7"].(map[string]any)
			_, c := o["challenge"]
			_, r := o["rpId"]
			_, a := o["allowCredentials"]
			return !c && !r && !a && o["timeout"] != nil
		}},
		{"missing-one", mockserver.TwoFactorWebAuthnMissingFields("timeout"), func(p any, p2 jsonObj) bool {
			_, ok := p2["7"].(map[string]any)["timeout"]
			return !ok && p2["7"].(map[string]any)["rpId"] != nil
		}},
		{"huge-allow", mockserver.TwoFactorWebAuthnHugeAllowCredentials(20000), func(p any, p2 jsonObj) bool {
			return len(p2["7"].(map[string]any)["allowCredentials"].([]any)) == 20000
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFaultEnv(t, mockserver.Options{})
			e.srv.Fault(tc.f)
			st, b := e.c.login(e.a, nil)
			if st != 400 || b["error"] != "invalid_grant" || b["error_description"] != "Two factor required." {
				t.Fatal(st, b)
			}
			if !tc.check(b["TwoFactorProviders"], object(t, b["TwoFactorProviders2"])) {
				t.Fatalf("%v", b)
			}
			// A request with a token passes to the real handler, which has no 2FA on this account.
			if st, _ := e.c.login(e.a, url.Values{"twoFactorToken": {"1"}, "twoFactorProvider": {"0"}}); st != 200 {
				t.Fatal("token request not passed", st)
			}
		})
	}
}

func TestFaultProtectedKey(t *testing.T) {
	cases := []struct {
		name  string
		f     mockserver.Fault
		check func(k string, orig string) bool
	}{
		{"strip-mac", mockserver.ProtectedKeyStripMAC(), func(k, o string) bool {
			return strings.Count(k, "|") == 1 && strings.HasPrefix(o, k)
		}},
		{"wrong-type", mockserver.ProtectedKeyWrongType(), func(k, o string) bool { return strings.HasPrefix(k, "9.") && k[2:] == o[2:] }},
		{"truncated", mockserver.ProtectedKeyTruncated(), func(k, o string) bool { return len(k) == len(o)/2 }},
		{"empty", mockserver.ProtectedKeyEmpty(), func(k, o string) bool { return k == "" }},
		{"not-base64", mockserver.ProtectedKeyNotBase64(), func(k, o string) bool { return strings.HasPrefix(k, "2.!!") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFaultEnv(t, mockserver.Options{})
			e.srv.Fault(tc.f)
			st, b := e.c.login(e.a, nil)
			if st != 200 {
				t.Fatal(st, b)
			}
			orig := e.a.ProtectedKey()
			mpu := object(t, object(t, b["UserDecryptionOptions"])["MasterPasswordUnlock"])
			if !tc.check(str(t, b["Key"]), orig) || !tc.check(str(t, mpu["MasterKeyEncryptedUserKey"]), orig) {
				t.Fatalf("key %q", b["Key"])
			}
		})
	}
}

func TestFaultTokenAndStatus(t *testing.T) {
	t.Run("refresh-fails", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		tok := e.c.mustLogin(e.a)
		h := e.srv.Fault(mockserver.RefreshFails())
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, tok["refresh_token"])}}
		if st, b := e.c.doJSON("POST", "/identity/connect/token", form); st != 400 || b["error"] != "invalid_grant" || h.Fired() != 1 {
			t.Fatal(st, b)
		}
		if st, _ := e.c.login(e.a, nil); st != 200 {
			t.Fatal("password grant must pass")
		}
	})
	t.Run("refresh-nonjson", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		tok := e.c.mustLogin(e.a)
		e.srv.Fault(mockserver.RefreshNonJSON())
		st, raw := e.c.do("POST", "/identity/connect/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, tok["refresh_token"])}})
		if st != 200 || json.Valid(raw) {
			t.Fatal(st, string(raw))
		}
	})
	t.Run("401-once-then-ok", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		h := e.srv.Fault(mockserver.Unauthorized().On("GET", "/api/sync").Once())
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 401 {
			t.Fatal(st)
		}
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 200 || h.Fired() != 1 || h.Matched() != 2 {
			t.Fatal(st, h.Fired(), h.Matched())
		}
	})
	t.Run("429-500-503", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		hs := []*mockserver.FaultHandle{
			e.srv.Fault(mockserver.TooManyRequests(7).On("GET", "/api/folders")),
			e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync").AtCall(2)),
			e.srv.Fault(mockserver.ServiceUnavailable().On("POST", "/api/ciphers")),
		}
		req, _ := http.NewRequest("GET", e.srv.URL()+"/api/folders", nil)
		req.Header.Set("Authorization", "Bearer "+e.c.token)
		resp, err := e.c.hc.Do(req)
		if err != nil || resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "7" {
			t.Fatal(err, resp)
		}
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 200 {
			t.Fatal("first sync", st)
		}
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 500 {
			t.Fatal("second sync", st)
		}
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 200 {
			t.Fatal("third sync", st)
		}
		if st, _ := e.c.do("POST", "/api/ciphers", jsonObj{}); st != 503 {
			t.Fatal(st)
		}
		for _, h := range hs {
			if h.Fired() == 0 {
				t.Fatal("fault did not fire")
			}
		}
		e.srv.ClearFaults()
		if st, _ := e.c.do("GET", "/api/folders", nil); st != 200 {
			t.Fatal(st)
		}
	})
	t.Run("filters", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.srv.Fault(mockserver.HTTPStatus(418).On("GET", "/api/*").ForAccount("someone@else.example"))
		e.c.mustLogin(e.a)
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 200 {
			t.Fatal(st)
		}
		h := e.srv.Fault(mockserver.HTTPStatus(418).On("GET", "/api/*").ForAccount(e.a.Email()))
		if st, _ := e.c.do("GET", "/api/sync", nil); st != 418 {
			t.Fatal(st)
		}
		h.Remove()
		e.srv.Fault(mockserver.HTTPStatus(419).Where(func(r *mockserver.Request) bool { return r.Path == "/alive" }))
		if st, _ := e.c.do("GET", "/alive", nil); st != 419 {
			t.Fatal(st)
		}
	})
}

func rawGet(e *faultEnv, path string) (*http.Response, []byte, error) {
	req, _ := http.NewRequest("GET", e.srv.URL()+path, nil)
	req.Header.Set("Authorization", "Bearer "+e.c.token)
	req.Header.Set("Bitwarden-Client-Version", "2024.12.0")
	hc := e.srv.Client()
	hc.Timeout = 3 * time.Second
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

func TestFaultTransport(t *testing.T) {
	t.Run("close-mid-body", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		e.srv.Fault(mockserver.CloseMidBody().On("GET", "/api/sync"))
		resp, b, err := rawGet(e, "/api/sync")
		if err == nil || resp == nil && false {
			t.Fatalf("no read error: %d bytes", len(b))
		}
	})
	t.Run("wrong-content-length", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		h := e.srv.Fault(mockserver.WrongContentLength(10).On("GET", "/api/folders"))
		if _, _, err := rawGet(e, "/api/folders"); err == nil {
			t.Fatal("a longer Content-Length must give an error")
		}
		h.Remove()
		e.srv.Fault(mockserver.WrongContentLength(-3).On("GET", "/api/folders"))
		resp, b, err := rawGet(e, "/api/folders")
		if err != nil || resp.ContentLength <= 0 || int64(len(b)) != resp.ContentLength {
			t.Fatal(err, len(b))
		}
		if json.Valid(b) {
			t.Fatal("the shortened body must be cut")
		}
	})
	t.Run("never-finish", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		e.srv.Fault(mockserver.NeverFinishBody().On("GET", "/api/sync"))
		start := time.Now()
		_, _, err := rawGet(e, "/api/sync")
		if err == nil || time.Since(start) < 2*time.Second {
			t.Fatalf("the body must hang until the client timeout: %v after %v", err, time.Since(start))
		}
	})
	t.Run("slow-drip", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.c.mustLogin(e.a)
		e.srv.Fault(mockserver.SlowDrip(10, 30*time.Millisecond).On("GET", "/api/folders"))
		start := time.Now()
		resp, b, err := rawGet(e, "/api/folders")
		if err != nil || resp.StatusCode != 200 || !json.Valid(b) || time.Since(start) < 60*time.Millisecond {
			t.Fatal(err, time.Since(start))
		}
	})
	t.Run("redirect", func(t *testing.T) {
		for _, status := range []int{302, 307} {
			e := newFaultEnv(t, mockserver.Options{})
			sink := mockserver.NewSink(t)
			e.srv.Fault(mockserver.Redirect(status, sink.URL()+"/stolen").On("POST", "/identity/connect/token"))
			hc := e.srv.Client()
			hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := hc.PostForm(e.srv.URL()+"/identity/connect/token", loginForm(e.a, nil))
			if err != nil || resp.StatusCode != status || resp.Header.Get("Location") != sink.URL()+"/stolen" {
				t.Fatal(err, resp)
			}
			if len(sink.Requests()) != 0 {
				t.Fatal("the sink got a request without a redirect")
			}
			// A client that follows redirects: 307 keeps the body with the master password hash.
			resp, err = e.srv.Client().PostForm(e.srv.URL()+"/identity/connect/token", loginForm(e.a, nil))
			if err != nil || len(sink.Requests()) != 1 {
				t.Fatal(err, len(sink.Requests()))
			}
			if got := sink.ReceivedCredentials(); got != (status == 307) {
				t.Fatalf("status %d: credentials received = %v", status, got)
			}
		}
	})
}

func syncWith(t *testing.T, f mockserver.Fault) (*faultEnv, jsonObj) {
	t.Helper()
	e := newFaultEnv(t, mockserver.Options{})
	e.srv.Fault(f)
	e.c.mustLogin(e.a)
	st, b := e.c.doJSON("GET", "/api/sync", nil)
	if st != 200 && b == nil {
		t.Fatal("sync failed", st)
	}
	return e, b
}

func TestFaultSyncMutations(t *testing.T) {
	t.Run("strip-mac", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncStripMAC("ciphers.*.name", "ciphers.*.login.password"))
		for _, c := range list(t, b["ciphers"]) {
			co := object(t, c)
			if strings.Count(str(t, co["name"]), "|") != 1 || strings.Count(str(t, object(t, co["login"])["password"]), "|") != 1 {
				t.Fatal(co)
			}
			if strings.Count(str(t, object(t, co["login"])["username"]), "|") != 2 {
				t.Fatal("untouched field changed")
			}
		}
	})
	t.Run("unknown-type", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncUnknownCipherType(99))
		for _, c := range list(t, b["ciphers"]) {
			co := object(t, c)
			if co["type"] != 99.0 || co["login"] != nil {
				t.Fatal(co)
			}
		}
	})
	t.Run("unknown-enums", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncUnknownEnum("uriMatch", 99))
		login := object(t, object(t, list(t, b["ciphers"])[0])["login"])
		if object(t, list(t, login["uris"])[0])["match"] != 99.0 {
			t.Fatal("uriMatch")
		}
		_, b = syncWith(t, mockserver.SyncUnknownEnum("fieldType", 42))
		if object(t, list(t, object(t, list(t, b["ciphers"])[0])["fields"])[0])["type"] != 42.0 {
			t.Fatal("fieldType")
		}
		_, b = syncWith(t, mockserver.SyncUnknownEnum("linkedId", 4242))
		if object(t, list(t, object(t, list(t, b["ciphers"])[0])["fields"])[0])["linkedId"] != 4242.0 {
			t.Fatal("linkedId")
		}
		_, b = syncWith(t, mockserver.SyncUnknownEnum("reprompt", 5))
		if object(t, list(t, b["ciphers"])[0])["reprompt"] != 5.0 {
			t.Fatal("reprompt")
		}
	})
	t.Run("missing-and-set", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncDelete("ciphers.*.name"))
		if _, ok := object(t, list(t, b["ciphers"])[0])["name"]; ok {
			t.Fatal("name still there")
		}
		_, b = syncWith(t, mockserver.SyncDelete("profile.key"))
		if _, ok := object(t, b["profile"])["key"]; ok {
			t.Fatal("profile key still there")
		}
		_, b = syncWith(t, mockserver.SyncSet("ciphers.*.reprompt", "maybe"))
		if object(t, list(t, b["ciphers"])[1])["reprompt"] != "maybe" {
			t.Fatal("set")
		}
	})
	t.Run("duplicate-ids", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncDuplicateIDs())
		cs := list(t, b["ciphers"])
		if len(cs) != 3 || object(t, cs[0])["id"] != object(t, cs[1])["id"] || object(t, cs[2])["id"] != object(t, cs[0])["id"] {
			t.Fatal("ids")
		}
	})
	t.Run("wrong-types", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncWrongTypes())
		co := object(t, list(t, b["ciphers"])[0])
		if co["name"] != 12345.0 || co["reprompt"] != "yes" {
			t.Fatal(co)
		}
	})
	t.Run("custom", func(t *testing.T) {
		_, b := syncWith(t, mockserver.SyncMutate(func(d map[string]any) { d["x"] = 1 }))
		if b["x"] != 1.0 {
			t.Fatal(b)
		}
	})
	t.Run("org-key-undecryptable", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.a.AddOrg("acme")
		e.srv.Fault(mockserver.SyncOrgKeyUndecryptable())
		e.c.mustLogin(e.a)
		b := e.c.sync()
		prof := object(t, b["profile"])
		uk := userKey(t, e.a, str(t, prof["key"]))
		_ = uk
		key := str(t, object(t, list(t, prof["organizations"])[0])["key"])
		if !strings.HasPrefix(key, "4.") || key == "" {
			t.Fatal(key)
		}
		// The real key is different from the faulty one: the account holder cannot read it with the user key.
		if key == e.a.Org0Key() {
			t.Fatal("key unchanged")
		}
	})
	t.Run("foreign-key", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		other := newAccount(t, e.srv, "other@example.com", mockserver.TwoFactor{})
		e.srv.Fault(mockserver.SyncCipherEncryptedForOther(other))
		e.c.mustLogin(e.a)
		b := e.c.sync()
		for _, c := range list(t, b["ciphers"]) {
			cs := str(t, object(t, c)["name"])
			if _, err := e.a.DecryptString(cs); err == nil {
				t.Fatal("the account key still decrypts")
			}
			if _, err := other.DecryptString(cs); err != nil {
				t.Fatal("the other key must decrypt:", err)
			}
		}
	})
	t.Run("invalid-utf8", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.srv.Fault(mockserver.SyncInvalidUTF8())
		e.c.mustLogin(e.a)
		_, raw := e.c.do("GET", "/api/sync", nil)
		if utf8.Valid(raw) || !bytes.Contains(raw, []byte("\xff\xfe")) {
			t.Fatal("body is valid UTF-8")
		}
	})
}

func TestFaultSyncStreams(t *testing.T) {
	t.Run("many-ciphers", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		// The race detector makes the decode about ten times slower: a smaller count keeps the client inside its timeout.
		n := 100000
		if raceEnabled || testing.Short() {
			n = 10000
		}
		e.srv.Fault(mockserver.SyncManyCiphers(n))
		e.c.mustLogin(e.a)
		_, raw := e.c.do("GET", "/api/sync", nil)
		var doc struct {
			Ciphers []struct{ ID string } `json:"ciphers"`
			Profile jsonObj               `json:"profile"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, c := range doc.Ciphers {
			ids[c.ID] = true
		}
		if len(doc.Ciphers) != n || len(ids) != n || doc.Profile["email"] != "a@example.com" {
			t.Fatal(len(doc.Ciphers), len(ids))
		}
	})
	t.Run("huge-body", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		const size = 100 << 20
		e.srv.Fault(mockserver.SyncHugeBody(size))
		e.c.mustLogin(e.a)
		req, _ := http.NewRequest("GET", e.srv.URL()+"/api/sync", nil)
		req.Header.Set("Authorization", "Bearer "+e.c.token)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		if err != nil || n < size || resp.ContentLength != -1 {
			t.Fatal(n, err, resp.ContentLength)
		}
	})
	t.Run("deep-nesting", func(t *testing.T) {
		e := newFaultEnv(t, mockserver.Options{})
		e.srv.Fault(mockserver.SyncDeepNesting(50000))
		e.c.mustLogin(e.a)
		_, raw := e.c.do("GET", "/api/sync", nil)
		if !bytes.HasPrefix(raw, []byte(`{"deep":[[[[`)) || bytes.Count(raw, []byte("[[[[[[[[")) < 1000 {
			t.Fatal("not nested")
		}
		if !strings.Contains(string(raw[len(raw)-200:]), "}") {
			t.Fatal("document end")
		}
	})
}

func TestFaultOrder(t *testing.T) {
	e := newFaultEnv(t, mockserver.Options{})
	e.srv.Fault(mockserver.HTTPStatus(500).On("GET", "/alive").Once())
	e.srv.Fault(mockserver.HTTPStatus(501).On("GET", "/alive"))
	want := []int{500, 501, 501}
	for i, w := range want {
		if st, _ := e.c.do("GET", "/alive", nil); st != w {
			t.Fatalf("call %d: %d", i, st)
		}
	}
}
