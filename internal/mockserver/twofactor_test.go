package mockserver_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/mockserver"
)

const totpSecret = "JBSWY3DPEHPK3PXP"

func TestTOTPVector(t *testing.T) {
	// RFC 6238 secret "12345678901234567890" in base32, SHA-1, 6 digits: time 59 gives 287082.
	if got := mockserver.TOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0)); got != "287082" {
		t.Fatal(got)
	}
}

func twoFactorBody(t *testing.T, body jsonObj) (providers []any, p2 jsonObj) {
	t.Helper()
	if body["error"] != "invalid_grant" || body["error_description"] != "Two factor required." {
		t.Fatalf("not a 2FA challenge: %v", body)
	}
	return list(t, body["TwoFactorProviders"]), object(t, body["TwoFactorProviders2"])
}

func TestTOTPLogin(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 10, 0, time.UTC)
	srv := newServer(t, mockserver.Options{Now: func() time.Time { return now }})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{TOTPSecret: totpSecret})
	c := newClient(t, srv)

	st, body := c.login(a, nil)
	provs, p2 := twoFactorBody(t, body)
	if st != 400 || len(provs) != 1 || provs[0] != "0" || p2["0"] != nil {
		t.Fatal(st, body)
	}
	bad := func(code, wantMsg string) {
		t.Helper()
		st, body := c.login(a, url.Values{"twoFactorToken": {code}, "twoFactorProvider": {"0"}})
		msg, _ := object(t, body["errorModel"])["message"].(string)
		if st != 400 || !strings.HasPrefix(msg, wantMsg) {
			t.Fatalf("%q: %d %v", code, st, body)
		}
	}
	bad("abc123", "TOTP code is not a number")
	bad("000000", "Invalid TOTP code! Server time: 2026-12-10 12:00:10 UTC")

	// A code of the previous step works, the server allows one step of drift.
	prev := mockserver.TOTPCode(totpSecret, now.Add(-30*time.Second))
	if st, body := c.login(a, url.Values{"twoFactorToken": {prev}, "twoFactorProvider": {"0"}}); st != 200 {
		t.Fatal(st, body)
	}
	// The same code a second time is a replay.
	bad(prev, "Invalid TOTP code!")
	// Two steps of drift fail.
	bad(mockserver.TOTPCode(totpSecret, now.Add(-65*time.Second)), "Invalid TOTP code!")
	// The current code works after the replayed one.
	cur := mockserver.TOTPCode(totpSecret, now)
	if st, body := c.login(a, url.Values{"twoFactorToken": {cur}, "twoFactorProvider": {"0"}}); st != 200 {
		t.Fatal(st, body)
	}
	// An empty token gets the challenge again, a foreign provider too.
	st, body = c.login(a, url.Values{"twoFactorToken": {" "}, "twoFactorProvider": {"0"}})
	twoFactorBody(t, body)
	st, body = c.login(a, url.Values{"twoFactorToken": {"123456"}, "twoFactorProvider": {"1"}})
	twoFactorBody(t, body)
	if st != 400 {
		t.Fatal(st)
	}
}

func TestOfficialFlavorTOTP(t *testing.T) {
	srv := newServer(t, mockserver.Options{Flavor: mockserver.Official})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{TOTPSecret: totpSecret, SSOEmail2faSessionToken: "sso-tok"})
	c := newClient(t, srv)
	_, body := c.login(a, nil)
	twoFactorBody(t, body)
	if object(t, body["ErrorModel"])["Message"] != "Two factor required." || body["SsoEmail2faSessionToken"] != "sso-tok" {
		t.Fatal(body)
	}
	st, body := c.login(a, url.Values{"twoFactorToken": {"000000"}, "twoFactorProvider": {"0"}})
	if st != 400 || body["error_description"] != "invalid_username_or_password" {
		t.Fatal(st, body)
	}
}

func TestEmailLogin(t *testing.T) {
	for _, fl := range []mockserver.Flavor{mockserver.Vaultwarden, mockserver.Official} {
		srv := newServer(t, mockserver.Options{Flavor: fl})
		a := newAccount(t, srv, "alice@example.com", mockserver.TwoFactor{EmailAddress: "alice@example.com"})
		c := newClient(t, srv)
		_, body := c.login(a, nil)
		_, p2 := twoFactorBody(t, body)
		if object(t, p2["1"])["Email"] != "al***@example.com" {
			t.Fatal(p2)
		}
		if fl == mockserver.Official {
			if a.EmailSends() != 1 {
				t.Fatal("the official server sends at the challenge")
			}
		} else {
			if a.EmailSends() != 0 {
				t.Fatal("Vaultwarden sends only on send-email-login")
			}
			// rbw sends the device id and no hash: allowed after a pending login.
			st, _ := c.doJSON("POST", "/api/two-factor/send-email-login", jsonObj{"email": a.Email(), "DeviceIdentifier": "11111111-2222-4333-8444-555555555555"})
			if st != 200 || a.EmailSends() != 1 {
				t.Fatal(st, a.EmailSends())
			}
			if st, _ := c.doJSON("POST", "/api/two-factor/send-email-login", jsonObj{"email": a.Email(), "DeviceIdentifier": "other-device"}); st != 400 {
				t.Fatal("unknown device", st)
			}
			if st, _ := c.doJSON("POST", "/api/two-factor/send-email-login", jsonObj{"email": a.Email(), "masterPasswordHash": a.MasterPasswordHash()}); st != 200 {
				t.Fatal(st)
			}
		}
		code := a.EmailCode()
		if len(code) != 6 {
			t.Fatal(code)
		}
		st, body := c.login(a, url.Values{"twoFactorToken": {"999999"}, "twoFactorProvider": {"1"}})
		if st != 400 {
			t.Fatal(st, body)
		}
		if fl == mockserver.Vaultwarden && !strings.HasPrefix(str(t, object(t, body["errorModel"])["message"]), "Token is invalid!") {
			t.Fatal(body)
		}
		if st, body := c.login(a, url.Values{"twoFactorToken": {code}, "twoFactorProvider": {"1"}}); st != 200 {
			t.Fatal(st, body)
		}
		// The code works once.
		if st, _ := c.login(a, url.Values{"twoFactorToken": {code}, "twoFactorProvider": {"1"}}); st != 400 {
			t.Fatal("a code works twice")
		}
	}
}

func TestYubiKeyLogin(t *testing.T) {
	otp := "cccccccccccc" + strings.Repeat("v", 32)
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{YubiKeyOTP: otp})
	c := newClient(t, srv)
	_, body := c.login(a, nil)
	_, p2 := twoFactorBody(t, body)
	if object(t, p2["3"])["Nfc"] != false {
		t.Fatal(p2)
	}
	for tok, msg := range map[string]string{
		"short":                                  "Invalid Yubikey OTP length",
		"dddddddddddd" + strings.Repeat("v", 32): "Given Yubikey is not registered",
		"cccccccccccc" + strings.Repeat("x", 32): "Failed to verify Yubikey",
	} {
		st, body := c.login(a, url.Values{"twoFactorToken": {tok}, "twoFactorProvider": {"3"}})
		if st != 400 || !strings.HasPrefix(str(t, object(t, body["errorModel"])["message"]), msg) {
			t.Fatalf("%q: %d %v", tok, st, body)
		}
	}
	if st, body := c.login(a, url.Values{"twoFactorToken": {otp}, "twoFactorProvider": {"3"}}); st != 200 {
		t.Fatal(st, body)
	}
}

type assertion struct {
	rpID, origin, typ string
	challenge         []byte
	credID            []byte
	flags             byte
}

func (a assertion) token(t *testing.T) string {
	t.Helper()
	rp := sha256.Sum256([]byte(a.rpID))
	authData := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 1)
	cd, _ := json.Marshal(jsonObj{"type": a.typ, "challenge": base64.RawURLEncoding.EncodeToString(a.challenge), "origin": a.origin})
	enc := base64.RawURLEncoding.EncodeToString
	tok, _ := json.Marshal(jsonObj{
		"id": enc(a.credID), "rawId": enc(a.credID), "type": "public-key", "extensions": jsonObj{},
		"response": jsonObj{"authenticatorData": enc(authData), "clientDataJson": enc(cd), "signature": enc([]byte("sig"))},
	})
	return string(tok)
}

func TestWebAuthnLogin(t *testing.T) {
	cred := []byte("credential-id-0123456789")
	srv := newServer(t, mockserver.Options{})
	var sigCalls int
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{
		CredentialIDs: [][]byte{cred},
		VerifySignature: func(id, ad, hash, sig []byte) error {
			sigCalls++
			if string(sig) != "sig" || len(hash) != 32 {
				t.Error("signature hook input")
			}
			return nil
		},
	}})
	c := newClient(t, srv)
	_, body := c.login(a, nil)
	provs, p2 := twoFactorBody(t, body)
	if len(provs) != 1 || provs[0] != "7" {
		t.Fatal(body)
	}
	opts := object(t, p2["7"])
	chal, err := base64.RawURLEncoding.DecodeString(str(t, opts["challenge"]))
	if err != nil || len(chal) != 32 {
		t.Fatal("challenge", err)
	}
	host, u := srv.WebAuthnOrigin()
	if host != "localhost" || !strings.HasPrefix(u, "http://localhost:") {
		t.Fatal("the default rpId must be a host name", host, u)
	}
	if opts["rpId"] != host || opts["userVerification"] != "discouraged" || opts["timeout"] != float64(60000) ||
		object(t, opts["extensions"])["appid"] != u+"/app-id.json" {
		t.Fatalf("options: %v", opts)
	}
	allow := object(t, list(t, opts["allowCredentials"])[0])
	if allow["type"] != "public-key" || allow["id"] != base64.RawURLEncoding.EncodeToString(cred) {
		t.Fatal(allow)
	}
	if _, has := opts["status"]; has {
		t.Fatal("Vaultwarden shape has no status field")
	}
	good := assertion{rpID: host, origin: u, typ: "webauthn.get", challenge: chal, credID: cred, flags: 1}
	try := func(as assertion, wantOK bool, wantErr string) {
		t.Helper()
		// Each attempt needs a fresh challenge.
		_, b := c.login(a, nil)
		_, p := twoFactorBody(t, b)
		as.challenge, _ = base64.RawURLEncoding.DecodeString(str(t, object(t, p["7"])["challenge"]))
		if as.typ == "" {
			as.typ = "webauthn.get"
		}
		st, body := c.login(a, url.Values{"twoFactorToken": {as.token(t)}, "twoFactorProvider": {"7"}})
		if wantOK {
			if st != 200 {
				t.Fatal(st, body)
			}
			return
		}
		msg, _ := object(t, body["errorModel"])["message"].(string)
		if st != 400 || !strings.Contains(msg, wantErr) {
			t.Fatalf("want %q: %d %v", wantErr, st, body)
		}
	}
	try(good, true, "")
	if sigCalls != 1 {
		t.Fatal("signature hook calls", sigCalls)
	}
	bad := good
	bad.typ = "webauthn.create"
	try(bad, false, "clientData type")
	bad = good
	bad.origin = "https://evil.example"
	try(bad, false, "origin")
	bad = good
	bad.rpID = "evil.example"
	try(bad, false, "rpIdHash")
	bad = good
	bad.flags = 0
	try(bad, false, "user presence")
	bad = good
	bad.credID = []byte("other-credential")
	try(bad, false, "not registered")

	// Wrong challenge, no challenge, bad encodings.
	_, b := c.login(a, nil)
	twoFactorBody(t, b)
	wrong := good
	wrong.challenge = []byte("not-the-challenge")
	st, body := c.login(a, url.Values{"twoFactorToken": {wrong.token(t)}, "twoFactorProvider": {"7"}})
	if st != 400 || !strings.Contains(str(t, object(t, body["errorModel"])["message"]), "challenge does not match") {
		t.Fatal(st, body)
	}
	st, body = c.login(a, url.Values{"twoFactorToken": {good.token(t)}, "twoFactorProvider": {"7"}})
	if st != 400 || !strings.Contains(str(t, object(t, body["errorModel"])["message"]), "Can't recover login challenge") {
		t.Fatalf("replay without a new challenge: %d %v", st, body)
	}
	for _, tok := range []string{"not json", `{"type":"public-key"}`, strings.Replace(good.token(t), `"id":"`, `"id":"+/=`, 1)} {
		c.login(a, nil)
		if st, _ := c.login(a, url.Values{"twoFactorToken": {tok}, "twoFactorProvider": {"7"}}); st != 400 {
			t.Fatalf("token %q accepted", tok)
		}
	}
}

func TestWebAuthnOfficialShapeAndCustomVerifier(t *testing.T) {
	srv := newServer(t, mockserver.Options{WebAuthnOfficialShape: true})
	var gotChallenge, gotToken []byte
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{
		CredentialIDs: [][]byte{[]byte("c")},
		Verifier:      func(ch, tok []byte) error { gotChallenge, gotToken = ch, tok; return nil },
	}})
	c := newClient(t, srv)
	_, body := c.login(a, nil)
	_, p2 := twoFactorBody(t, body)
	opts := object(t, p2["7"])
	if opts["status"] != "ok" || opts["errorMessage"] != "" {
		t.Fatal(opts)
	}
	st, _ := c.login(a, url.Values{"twoFactorToken": {"{}"}, "twoFactorProvider": {"7"}})
	if st != 200 || string(gotToken) != "{}" || base64.RawURLEncoding.EncodeToString(gotChallenge) != opts["challenge"] {
		t.Fatal(st, string(gotToken))
	}
}

func TestTwoFactorChallengeHelperAndSecondFactorOnAPIKeyBypass(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{TOTPSecret: totpSecret})
	if body := srv.TwoFactorChallenge(a); body["error_description"] != "Two factor required." {
		t.Fatal(body)
	}
}

func TestWebAuthnAppIDAndExactFieldNames(t *testing.T) {
	cred := []byte("credential-id-0123456789")
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{cred}}})
	c := newClient(t, srv)
	rpID, origin := srv.WebAuthnOrigin()
	appID := origin + "/app-id.json"
	// build makes a token for a fresh challenge. mutate edits the decoded token before it is sent.
	run := func(rp string, ext any, mutate func(tok map[string]any)) (int, string) {
		t.Helper()
		_, b := c.login(a, nil)
		_, p := twoFactorBody(t, b)
		chal, _ := base64.RawURLEncoding.DecodeString(str(t, object(t, p["7"])["challenge"]))
		var tok map[string]any
		if err := json.Unmarshal([]byte(assertion{rpID: rp, origin: origin, typ: "webauthn.get", challenge: chal, credID: cred, flags: 1}.token(t)), &tok); err != nil {
			t.Fatal(err)
		}
		if ext != nil {
			tok["extensions"] = ext
		}
		if mutate != nil {
			mutate(tok)
		}
		raw, _ := json.Marshal(tok)
		st, body := c.login(a, url.Values{"twoFactorToken": {string(raw)}, "twoFactorProvider": {"7"}})
		if st == 200 {
			return st, ""
		}
		msg, _ := object(t, body["errorModel"])["message"].(string)
		return st, msg
	}
	if st, msg := run(rpID, nil, nil); st != 200 {
		t.Fatal(st, msg)
	}
	if st, msg := run(appID, map[string]any{"appid": true}, nil); st != 200 {
		t.Fatalf("appid assertion: %d %s", st, msg)
	}
	if st, msg := run(appID, map[string]any{"appid": false}, nil); st != 400 || !strings.Contains(msg, "rpIdHash") {
		t.Fatalf("appid hash without the extension: %d %s", st, msg)
	}
	if st, msg := run(rpID, map[string]any{"appid": true}, nil); st != 400 || !strings.Contains(msg, "rpIdHash") {
		t.Fatalf("rpId hash with the extension: %d %s", st, msg)
	}
	rename := func(path []string, from, to string) func(map[string]any) {
		return func(tok map[string]any) {
			m := tok
			for _, k := range path {
				m = m[k].(map[string]any)
			}
			m[to] = m[from]
			delete(m, from)
		}
	}
	if st, msg := run(rpID, nil, rename([]string{"response"}, "clientDataJson", "clientDataJSON")); st != 200 {
		t.Fatalf("the alias clientDataJSON must work: %d %s", st, msg)
	}
	for name, mut := range map[string]func(map[string]any){
		"rawID":              rename(nil, "rawId", "rawID"),
		"raw_id":             rename(nil, "rawId", "raw_id"),
		"authenticator_data": rename([]string{"response"}, "authenticatorData", "authenticator_data"),
		"clientdatajson":     rename([]string{"response"}, "clientDataJson", "clientdatajson"),
		"Signature":          rename([]string{"response"}, "signature", "Signature"),
		"Type":               rename(nil, "type", "Type"),
		"no extensions":      func(tok map[string]any) { delete(tok, "extensions") },
		"no response":        func(tok map[string]any) { delete(tok, "response") },
	} {
		if st, msg := run(rpID, nil, mut); st != 400 || !strings.Contains(msg, "missing") {
			t.Errorf("%s accepted: %d %s", name, st, msg)
		}
	}
}

func TestFormFieldNamesAreChecked(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	c := newClient(t, srv)
	if st, _ := c.login(a, nil); st != 200 {
		t.Fatal(st)
	}
	f := loginForm(a, nil)
	f.Set("device_identifier", f.Get("deviceIdentifier"))
	f.Del("deviceIdentifier")
	if st, _ := c.doJSON("POST", "/identity/connect/token", f); st != 200 {
		t.Fatalf("snake_case name: %d", st)
	}
	f = loginForm(a, nil)
	f.Set("deviceid", f.Get("deviceIdentifier"))
	f.Del("deviceIdentifier")
	if st, _ := c.doJSON("POST", "/identity/connect/token", f); st == 200 {
		t.Fatal("a wrong field name was accepted")
	}
	f = loginForm(a, nil)
	f.Set("user_name", f.Get("username"))
	f.Del("username")
	if st, _ := c.doJSON("POST", "/identity/connect/token", f); st == 200 {
		t.Fatal("a wrong field name was accepted")
	}
}
