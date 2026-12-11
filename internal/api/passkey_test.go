package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

const optionsBody = `{"options":{"challenge":"AAECAwQFBgcICQoLDA0ODw","timeout":60000,"rpId":"vault.example.com","allowCredentials":[],"userVerification":"preferred","extensions":null},"token":"jwt.token.value","object":"webAuthnLoginAssertionOptions"}`

func TestParsePasskeyOptions(t *testing.T) {
	o, err := ParsePasskeyOptions([]byte(optionsBody))
	if err != nil {
		t.Fatal(err)
	}
	if o.RPID != "vault.example.com" || o.Token != "jwt.token.value" || len(o.Challenge) != 16 || o.Timeout != time.Minute ||
		len(o.AllowCredentials) != 0 || o.AppID || o.UserVerification != "preferred" {
		t.Fatalf("%+v", o)
	}
}

func TestParsePasskeyOptionsIgnoresKeyCase(t *testing.T) {
	body := `{"Options":{"Challenge":"AAECAwQFBgcICQoLDA0ODw","RpId":"a.b","AllowCredentials":[{"Type":"public-key","Id":"AQID"}],"Extensions":{"AppId":"https://x"}},"Token":"t"}`
	o, err := ParsePasskeyOptions([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if o.RPID != "a.b" || len(o.AllowCredentials) != 1 || string(o.AllowCredentials[0]) != "\x01\x02\x03" || !o.AppID {
		t.Fatalf("%+v", o)
	}
}

func TestParsePasskeyOptionsRefuses(t *testing.T) {
	long := strings.Repeat("A", 2000)
	cases := map[string]string{
		"empty":            ``,
		"array":            `[]`,
		"no token":         `{"options":{"challenge":"AAAA","rpId":"a"}}`,
		"empty token":      `{"token":"","options":{"challenge":"AAAA","rpId":"a"}}`,
		"long token":       `{"token":"` + strings.Repeat("a", MaxPasskeyToken+1) + `","options":{"challenge":"AAAA","rpId":"a"}}`,
		"no options":       `{"token":"t"}`,
		"no challenge":     `{"token":"t","options":{"rpId":"a"}}`,
		"std base64":       `{"token":"t","options":{"challenge":"+/+/","rpId":"a"}}`,
		"long challenge":   `{"token":"t","options":{"challenge":"` + long + `","rpId":"a"}}`,
		"no rpid":          `{"token":"t","options":{"challenge":"AAAA"}}`,
		"rpid number":      `{"token":"t","options":{"challenge":"AAAA","rpId":5}}`,
		"long rpid":        `{"token":"t","options":{"challenge":"AAAA","rpId":"` + strings.Repeat("a", 254) + `"}}`,
		"bad timeout":      `{"token":"t","options":{"challenge":"AAAA","rpId":"a","timeout":"x"}}`,
		"negative timeout": `{"token":"t","options":{"challenge":"AAAA","rpId":"a","timeout":-1}}`,
		"allow not list":   `{"token":"t","options":{"challenge":"AAAA","rpId":"a","allowCredentials":{}}}`,
		"bad allow id":     `{"token":"t","options":{"challenge":"AAAA","rpId":"a","allowCredentials":[{"id":"!!"}]}}`,
		"case duplicate":   `{"token":"t","options":{"challenge":"AAAA","rpId":"a","RPID":"b"}}`,
		"top duplicate":    `{"token":"t","Token":"u","options":{"challenge":"AAAA","rpId":"a"}}`,
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = `{"id":"AQ"}`
	}
	cases["many allowed"] = `{"token":"t","options":{"challenge":"AAAA","rpId":"a","allowCredentials":[` + strings.Join(many, ",") + `]}}`
	for name, body := range cases {
		if _, err := ParsePasskeyOptions([]byte(body)); !errors.Is(err, ErrBadResponse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPasskeyAssertionOptionsRequest(t *testing.T) {
	st := &stub{}
	st.set(200, optionsBody)
	srv := newServer(t, st)
	o, err := clientFor(t, srv, nil).PasskeyAssertionOptions(ctx(t))
	if err != nil || o.Token == "" {
		t.Fatal(o, err)
	}
	g := st.last(t)
	if g.Method != "GET" || g.Path != "/identity/accounts/webauthn/assertion-options" {
		t.Fatalf("%s %s", g.Method, g.Path)
	}
	if g.Header.Get("Authorization") != "" || g.Header.Get("auth-email") != "" || g.Header.Get("Bitwarden-Client-Version") == "" {
		t.Fatalf("headers %v", g.Header)
	}
}

func TestPasskeyAssertionOptionsStatusAndSize(t *testing.T) {
	st := &stub{}
	srv := newServer(t, st)
	c := clientFor(t, srv, nil)
	for _, code := range []int{400, 404, 405, 500} {
		st.set(code, `{}`)
		var rf *ErrRequestFailed
		if _, err := c.PasskeyAssertionOptions(ctx(t)); !errors.As(err, &rf) || rf.Status != code {
			t.Errorf("%d: %v", code, err)
		}
	}
	st.set(200, optionsBody[:len(optionsBody)-1]+`,"pad":"`+strings.Repeat("x", MaxPasskeyResponse)+`"}`)
	if _, err := c.PasskeyAssertionOptions(ctx(t)); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
}

func grantFixture() PasskeyGrant {
	return PasskeyGrant{Token: "tok en", CredentialID: []byte{1, 2, 3}, AuthenticatorData: []byte("ad"), Signature: []byte("sig"),
		ClientDataJSON: []byte(`{"a":1}`), UserHandle: []byte{9, 9}}
}

const passkeyTokenBody = `{"access_token":"a","refresh_token":"r","Key":"2.k|k|k","Kdf":0,"KdfIterations":600000,
"UserDecryptionOptions":{"HasMasterPassword":true,"MasterPasswordUnlock":{"Kdf":{"KdfType":0}},
"WebAuthnPrfOption":{"EncryptedPrivateKey":"2.p|p|p","EncryptedUserKey":"4.u","CredentialId":"AQID","Transports":[]}}}`

func TestLoginPasskeyRequest(t *testing.T) {
	st := &stub{}
	st.set(200, passkeyTokenBody)
	srv := newServer(t, st)
	tok, err := clientFor(t, srv, nil).LoginPasskey(ctx(t), grantFixture())
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "a" || tok.RefreshToken != "r" || tok.PRFOption == nil || tok.PRFOption.CredentialID != "AQID" ||
		tok.PRFOption.EncryptedPrivateKey != "2.p|p|p" || tok.PRFOption.EncryptedUserKey != "4.u" {
		t.Fatalf("%+v", tok)
	}
	g := st.last(t)
	if g.Method != "POST" || g.Path != "/identity/connect/token" || g.Header.Get("auth-email") != "" ||
		g.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || g.Header.Get("Bitwarden-Client-Version") != ClientVersion {
		t.Fatalf("%s %s %v", g.Method, g.Path, g.Header)
	}
	f, err := url.ParseQuery(string(g.Body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"grant_type": "webauthn", "scope": "api offline_access", "client_id": "cli", "token": "tok en",
		"deviceType": DeviceType, "deviceIdentifier": "11111111-2222-3333-4444-555555555555", "deviceName": "gbw", "devicePushToken": ""} {
		if f.Get(k) != v {
			t.Errorf("%s = %q", k, f.Get(k))
		}
	}
	for _, k := range []string{"username", "password", "twoFactorToken"} {
		if f.Has(k) {
			t.Errorf("field %s must not be sent", k)
		}
	}
	var dr struct {
		ID, RawID, Type string
		Extensions      map[string]any
		Response        map[string]string
	}
	if err := json.Unmarshal([]byte(f.Get("deviceResponse")), &dr); err != nil {
		t.Fatal(err)
	}
	b := base64.RawURLEncoding.EncodeToString
	if dr.ID != "AQID" || dr.RawID != "AQID" || dr.Type != "public-key" || dr.Extensions == nil || len(dr.Extensions) != 0 ||
		dr.Response["authenticatorData"] != b([]byte("ad")) || dr.Response["signature"] != b([]byte("sig")) ||
		dr.Response["clientDataJSON"] != b([]byte(`{"a":1}`)) || dr.Response["userHandle"] != b([]byte{9, 9}) || len(dr.Response) != 4 {
		t.Fatalf("%+v", dr)
	}
	if strings.Contains(f.Get("deviceResponse"), "=") {
		t.Fatal("base64url padding")
	}
}

func TestLoginPasskeyRefusesIncompleteGrant(t *testing.T) {
	st := &stub{}
	srv := newServer(t, st)
	c := clientFor(t, srv, nil)
	for name, mod := range map[string]func(g *PasskeyGrant){
		"token": func(g *PasskeyGrant) { g.Token = "" }, "id": func(g *PasskeyGrant) { g.CredentialID = nil },
		"ad": func(g *PasskeyGrant) { g.AuthenticatorData = nil }, "sig": func(g *PasskeyGrant) { g.Signature = nil },
		"cdj": func(g *PasskeyGrant) { g.ClientDataJSON = nil }, "handle": func(g *PasskeyGrant) { g.UserHandle = nil },
	} {
		g := grantFixture()
		mod(&g)
		if _, err := c.LoginPasskey(ctx(t), g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(st.got) != 0 {
		t.Fatal("a request went out")
	}
}

func TestLoginPasskeyResponses(t *testing.T) {
	st := &stub{}
	srv := newServer(t, st)
	c := clientFor(t, srv, nil)
	st.set(200, `{"access_token":"a","refresh_token":"r"}`)
	if tok, err := c.LoginPasskey(ctx(t), grantFixture()); err != nil || tok.PRFOption != nil {
		t.Fatalf("no PRF option: %v %v", tok, err)
	}
	st.set(200, `{"access_token":"a","refresh_token":"r","userDecryptionOptions":{"webAuthnPrfOption":{"encryptedPrivateKey":"x","encryptedUserKey":"y","credentialId":"AQID"}}}`)
	if tok, err := c.LoginPasskey(ctx(t), grantFixture()); err != nil || tok.PRFOption == nil {
		t.Fatalf("camel case: %v %v", tok, err)
	}
	for name, body := range map[string]string{
		"no access":     `{"refresh_token":"r"}`,
		"no refresh":    `{"access_token":"a"}`,
		"not json":      `x`,
		"empty option":  `{"access_token":"a","refresh_token":"r","UserDecryptionOptions":{"WebAuthnPrfOption":{"CredentialId":"AQID"}}}`,
		"bad id":        `{"access_token":"a","refresh_token":"r","UserDecryptionOptions":{"WebAuthnPrfOption":{"EncryptedPrivateKey":"x","EncryptedUserKey":"y","CredentialId":"!"}}}`,
		"long key":      `{"access_token":"a","refresh_token":"r","UserDecryptionOptions":{"WebAuthnPrfOption":{"EncryptedPrivateKey":"` + strings.Repeat("x", 2001) + `","EncryptedUserKey":"y","CredentialId":"AQID"}}}`,
		"option string": `{"access_token":"a","refresh_token":"r","UserDecryptionOptions":{"WebAuthnPrfOption":"x"}}`,
	} {
		st.set(200, body)
		if _, err := c.LoginPasskey(ctx(t), grantFixture()); !errors.Is(err, ErrBadResponse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoginPasskeyErrorClasses(t *testing.T) {
	st := &stub{}
	srv := newServer(t, st)
	c := clientFor(t, srv, nil)
	cases := []struct {
		name   string
		status int
		body   string
		check  func(error) bool
	}{
		{"invalid credential (Vaultwarden)", 400, `{"error":"","error_description":"","ErrorModel":{"Message":"Invalid credential","Object":"error"}}`,
			func(e error) bool {
				var x *ErrPasskeyRejected
				return errors.As(e, &x) && x.Message == "Invalid credential"
			}},
		{"invalid grant", 400, `{"error":"invalid_grant","error_description":"invalid_username_or_password"}`,
			func(e error) bool { var x *ErrPasskeyRejected; return errors.As(e, &x) }},
		{"sso required (Vaultwarden)", 400, `{"error":"","error_description":"","ErrorModel":{"Message":"SSO sign-in is required"}}`,
			func(e error) bool { var x *ErrSSORequired; return errors.As(e, &x) }},
		{"sso required (Bitwarden)", 400, `{"error":"invalid_grant","error_description":"sso_required"}`,
			func(e error) bool { var x *ErrSSORequired; return errors.As(e, &x) }},
		{"version header missing", 400, `{"error":"version_header_missing","error_description":"No client version header","ErrorModel":{"Message":"No client version header"}}`,
			func(e error) bool { var x *ErrClientVersion; return errors.As(e, &x) }},
		{"old client", 400, `{"error":"invalid_client_version","error_description":"Please update your app"}`,
			func(e error) bool {
				var x *ErrClientVersion
				return errors.As(e, &x) && strings.Contains(x.Error(), "Please update your app") && strings.Contains(x.Error(), "gbw does not support")
			}},
		{"two factor", 400, `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"]}`,
			func(e error) bool { var x *ErrTwoFactorRequired; return errors.As(e, &x) }},
		{"no body", 502, `<html>`, func(e error) bool { var x *ErrRequestFailed; return errors.As(e, &x) && x.Status == 502 }},
		{"rate limit", 429, `{"error":"","ErrorModel":{"Message":"Too many requests"}}`,
			func(e error) bool { var x *ErrRequestFailed; return errors.As(e, &x) && x.Status == 429 }},
	}
	for _, tc := range cases {
		st.set(tc.status, tc.body)
		if _, err := c.LoginPasskey(ctx(t), grantFixture()); err == nil || !tc.check(err) {
			t.Errorf("%s: %T %v", tc.name, err, err)
		}
	}
}

func TestDecodeSyncPRFOptionsAndEmail(t *testing.T) {
	opt := func(id string) string {
		return `{"encryptedPrivateKey":"2.p|p|p","encryptedUserKey":"4.u","credentialId":"` + id + `","transports":[]}`
	}
	body := `{"Ciphers":[],"Profile":{"PrivateKey":"p","Email":"A@B.c"},"userDecryption":{"webAuthnPrfOptions":[` +
		opt("AQID") + `,` + opt("AQID") + `,{"credentialId":"AQID"},5,` + opt("!") + `]}}`
	r, err := DecodeSync([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if r.Key != "" || r.Email != "A@B.c" || len(r.PRFOptions) != 1 || r.PRFOptions[0].CredentialID != "AQID" || len(r.Warnings) != 4 {
		t.Fatalf("%+v", r)
	}
	r, err = DecodeSync([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p"},"UserDecryption":{"WebAuthnPrfOptions":[{"EncryptedPrivateKey":"x","EncryptedUserKey":"y","CredentialId":"AQID"}]}}`))
	if err != nil || len(r.PRFOptions) != 1 {
		t.Fatalf("pascal case: %v %+v", err, r)
	}
}

func TestDecodeSyncPRFOptionIDIsCanonicalAndDeduplicated(t *testing.T) {
	item := func(id string) string {
		return `{"encryptedPrivateKey":"x","encryptedUserKey":"y","credentialId":"` + id + `"}`
	}
	r, err := DecodeSync([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p"},"userDecryption":{"webAuthnPrfOptions":[` +
		item("AAAA=") + `,` + item("AAAA") + `]}}`))
	if err != nil || len(r.PRFOptions) != 1 || r.PRFOptions[0].CredentialID != "AAAA" || len(r.Warnings) != 1 {
		t.Fatalf("%v %+v %v", err, r.PRFOptions, r.Warnings)
	}
}

func TestDecodeSyncPRFOptionsCapped(t *testing.T) {
	var items []string
	for i := 0; i < 40; i++ {
		id := base64.RawURLEncoding.EncodeToString([]byte{byte(i), 1})
		items = append(items, `{"encryptedPrivateKey":"x","encryptedUserKey":"y","credentialId":"`+id+`"}`)
	}
	r, err := DecodeSync([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p"},"userDecryption":{"webAuthnPrfOptions":[` + strings.Join(items, ",") + `]}}`))
	if err != nil || len(r.PRFOptions) != 16 || len(r.Warnings) != 24 {
		t.Fatalf("%v %d %d", err, len(r.PRFOptions), len(r.Warnings))
	}
}

func TestDecodeSyncBadUserDecryptionKeepsEntries(t *testing.T) {
	r, err := DecodeSync([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p"},"userDecryption":5}`))
	if err != nil || len(r.PRFOptions) != 0 || len(r.Warnings) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestDecodeSyncStringLengthCap(t *testing.T) {
	long := strings.Repeat("x", MaxPRFString+1)
	r, err := DecodeSync([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p"},"userDecryption":{"webAuthnPrfOptions":[{"encryptedPrivateKey":"` + long + `","encryptedUserKey":"y","credentialId":"AQID"}]}}`))
	if err != nil || len(r.PRFOptions) != 0 {
		t.Fatalf("%v %+v", err, r)
	}
}

func FuzzPasskeyOptions(f *testing.F) {
	f.Add([]byte(optionsBody))
	f.Add([]byte(`{"Options":{"Challenge":"AAAA","RpId":"a","AllowCredentials":[{"Id":"AQ"}],"Extensions":{"appid":"x"}},"Token":"t"}`))
	f.Add([]byte(`{"token":"t","options":{"challenge":"AAAA","rpId":"a","timeout":1e400}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		o, err := ParsePasskeyOptions(data)
		if err != nil {
			if !errors.Is(err, ErrBadResponse) {
				t.Fatalf("error class: %v", err)
			}
			return
		}
		if len(o.Challenge) == 0 || len(o.Challenge) > MaxPasskeyChallenge || o.RPID == "" || len(o.RPID) > maxRPIDLen ||
			o.Token == "" || len(o.AllowCredentials) > maxAllowCredentials || o.Timeout < 0 || o.Timeout > maxOptionsTimeout {
			t.Fatalf("limits broken: %+v", o)
		}
	})
}

func FuzzPasskeyTokens(f *testing.F) {
	f.Add([]byte(passkeyTokenBody))
	f.Add([]byte(`{"access_token":"a","refresh_token":"r","userDecryptionOptions":{"webAuthnPrfOption":null}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		tok, err := parsePasskeyTokens(data)
		if err != nil {
			return
		}
		if tok.AccessToken == "" || tok.RefreshToken == "" {
			t.Fatal("empty token accepted")
		}
		if o := tok.PRFOption; o != nil && (len(o.CredentialID) > MaxPRFString || len(o.EncryptedPrivateKey) > MaxPRFString || len(o.EncryptedUserKey) > MaxPRFString) {
			t.Fatal("limit broken")
		}
	})
}

func FuzzPasskeyLoginError(f *testing.F) {
	f.Add([]byte(`{"error":"","ErrorModel":{"Message":"Invalid credential"}}`))
	f.Add([]byte(`{"error":"invalid_grant","error_description":"sso_required"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if classifyPasskeyLogin(data, 400) == nil {
			t.Fatal("classifyPasskeyLogin returned nil")
		}
	})
}

func FuzzSyncPRFOptions(f *testing.F) {
	f.Add([]byte(`{"Ciphers":[],"Profile":{"PrivateKey":"p","Email":"e"},"userDecryption":{"webAuthnPrfOptions":[{"encryptedPrivateKey":"x","encryptedUserKey":"y","credentialId":"AQID"}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeSync(data)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		if len(r.PRFOptions) > 16 {
			t.Fatal("too many options")
		}
		for _, o := range r.PRFOptions {
			if seen[o.CredentialID] || o.EncryptedPrivateKey == "" || o.EncryptedUserKey == "" {
				t.Fatalf("bad option %+v", o)
			}
			seen[o.CredentialID] = true
		}
	})
}
