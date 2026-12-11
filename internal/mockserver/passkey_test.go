package mockserver_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
)

const passkeyPIN = "123456"

var prfInput = func() []byte { h := sha256.Sum256([]byte("passwordless-login")); return h[:] }()

type passkeyEnv struct {
	t       *testing.T
	srv     *mockserver.Server
	acct    *mockserver.Account
	key     *softauthn.Key
	ch      *ctaphid.Channel
	c       *client
	rpID    string
	origin  string
	prf     []byte
	lastPRF []byte
	passkey *mockserver.Passkey
}

func newKey(cfg softauthn.Config) *softauthn.Key {
	cfg.Algorithms = []int{softauthn.ES256}
	cfg.PIN = passkeyPIN
	cfg.HMACSecret = true
	cfg.ResidentKey = true
	cfg.PinUvAuthToken = true
	cfg.PINProtocols = []int{2, 1}
	cfg.Versions = []string{"FIDO_2_0", "FIDO_2_1"}
	return softauthn.New(cfg)
}

func openChannel(t *testing.T, k *softauthn.Key) *ctaphid.Channel {
	t.Helper()
	h, err := k.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	return ch
}

func newPasskeyEnv(t *testing.T, opt mockserver.Options, withPRF bool) *passkeyEnv {
	t.Helper()
	return newPasskeyEnvWith(t, opt, withPRF, nil)
}

func newPasskeyEnvWith(t *testing.T, opt mockserver.Options, withPRF bool, mutate func(*mockserver.PasskeyConfig, *softauthn.Key)) *passkeyEnv {
	t.Helper()
	e := &passkeyEnv{t: t, srv: newServer(t, opt)}
	e.acct = newAccount(t, e.srv, "pk@example.com", mockserver.TwoFactor{})
	e.key = newKey(softauthn.Config{})
	e.ch = openChannel(t, e.key)
	e.c = newClient(t, e.srv)
	e.c.hdr.Set("Bitwarden-Client-Version", "2026.10.0")
	e.rpID, e.origin = e.srv.PasskeyRP()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := softauthn.RegisterPasskey(ctx, e.ch, softauthn.RegisterPasskeyRequest{RPID: e.rpID, RPName: "Vault",
		UserID: e.acct.UserHandle(), UserName: e.acct.Email(), DisplayName: "PK", Algs: []int{softauthn.ES256},
		ClientDataJSON: []byte("{}"), PIN: passkeyPIN, PRFInput: prfInput})
	if err != nil {
		t.Fatal(err)
	}
	e.prf = res.PRFOutput
	cfg := mockserver.PasskeyConfig{Name: "Key", CredentialID: res.CredentialID, COSEPublicKey: e.key.Credentials()[0].COSEKey(), SupportsPRF: true}
	if withPRF {
		cfg.PRFOutput = res.PRFOutput
	}
	if mutate != nil {
		mutate(&cfg, e.key)
	}
	e.passkey = e.acct.AddPasskey(cfg)
	return e
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type loginOptions struct {
	Options jsonObj
	Token   string
}

func (e *passkeyEnv) options() loginOptions {
	e.t.Helper()
	st, body := e.c.doJSON("GET", "/identity/accounts/webauthn/assertion-options", nil)
	if st != 200 {
		e.t.Fatalf("options status %d: %v", st, body)
	}
	return loginOptions{Options: object(e.t, body["options"]), Token: str(e.t, body["token"])}
}

type assertionOpts struct {
	origin   string
	pin      string
	spelling string
	noPRF    bool
}

// deviceResponse runs the key and builds the JSON of the grant.
func (e *passkeyEnv) deviceResponse(o loginOptions, ao assertionOpts) string {
	e.t.Helper()
	if ao.origin == "" {
		ao.origin = e.origin
	}
	if ao.spelling == "" {
		ao.spelling = "clientDataJSON"
	}
	cd, _ := json.Marshal(jsonObj{"type": "webauthn.get", "challenge": o.Options["challenge"], "origin": ao.origin})
	req := softauthn.PasskeyAssertionRequest{RPID: str(e.t, o.Options["rpId"]), ClientDataJSON: cd, PIN: ao.pin, PRFInput: prfInput}
	if ao.noPRF {
		req.PRFInput = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, err := softauthn.AssertPasskey(ctx, e.ch, req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.lastPRF = a.PRFOutput
	out, _ := json.Marshal(jsonObj{"id": b64(a.CredentialID), "rawId": b64(a.CredentialID), "type": "public-key", "extensions": jsonObj{},
		"response": jsonObj{"authenticatorData": b64(a.AuthData), "signature": b64(a.Signature), ao.spelling: b64(cd), "userHandle": b64(a.UserID)}})
	return string(out)
}

func (e *passkeyEnv) grantForm(token, device string) url.Values {
	return url.Values{
		"grant_type": {"webauthn"}, "scope": {"api offline_access"}, "client_id": {"cli"}, "deviceType": {"8"},
		"deviceIdentifier": {"11111111-2222-4333-8444-555555555555"}, "deviceName": {"gbw"}, "token": {token}, "deviceResponse": {device},
	}
}

func (e *passkeyEnv) login(ao assertionOpts) (int, jsonObj) {
	e.t.Helper()
	o := e.options()
	return e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, e.deviceResponse(o, ao)))
}

func reasonOf(t *testing.T, srv *mockserver.Server, want string) {
	t.Helper()
	if got := srv.LastPasskeyError(); !strings.Contains(got, want) {
		t.Fatalf("reason %q does not contain %q", got, want)
	}
}

func TestPRFKeyVector(t *testing.T) {
	prf := make([]byte, 32)
	for i := range prf {
		prf[i] = byte(i)
	}
	k, err := mockserver.PRFKey(prf)
	if err != nil {
		t.Fatal(err)
	}
	want := "9c5639fac602366b486253191cb7900d7d8e3a1514676b118d5803a11dd97213" + "cce388b4ac0f05edee78d40dcbe78a7715640de75ed9ba06942fb42398d6b1f1"
	if hex.EncodeToString(k.Bytes()) != want {
		t.Fatalf("%x", k.Bytes())
	}
	if _, err := mockserver.PRFKey(prf[:16]); err == nil {
		t.Fatal("a short PRF output must fail")
	}
}

func TestPRFKeySetChain(t *testing.T) {
	uk, _ := seed.NewKey()
	prf := bytes.Repeat([]byte{7}, 32)
	ks, err := mockserver.NewPRFKeySet(uk, prf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ks.EncryptedUserKey, "4.") || !strings.HasPrefix(ks.EncryptedPrivateKey, "2.") || !strings.HasPrefix(ks.EncryptedPublicKey, "2.") {
		t.Fatalf("cipherstring types: %q %q %q", ks.EncryptedUserKey[:2], ks.EncryptedPrivateKey[:2], ks.EncryptedPublicKey[:2])
	}
	if got := openKeySet(t, ks, prf); !bytes.Equal(got.Bytes(), uk.Bytes()) {
		t.Fatal("the key set does not give the user key")
	}
	pub, err := seed.DecryptBytes(uk, ks.EncryptedPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(pub); err != nil {
		t.Fatal(err)
	}
}

func openKeySet(t *testing.T, ks mockserver.PRFKeySet, prf []byte) seed.Key {
	t.Helper()
	k, err := ks.OpenUserKey(prf)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPasskeyLoginBothStyles(t *testing.T) {
	for name, style := range map[string]mockserver.PasskeyStyle{"vaultwarden": mockserver.PasskeyStyleVaultwarden, "official": mockserver.PasskeyStyleOfficial} {
		t.Run(name, func(t *testing.T) {
			e := newPasskeyEnv(t, mockserver.Options{PasskeyStyle: style}, true)
			o := e.options()
			if o.Options["userVerification"] != "required" || len(list(t, o.Options["allowCredentials"])) != 0 || o.Options["extensions"] != nil {
				t.Fatalf("options %v", o.Options)
			}
			if _, official := o.Options["status"]; official != (style == mockserver.PasskeyStyleOfficial) {
				t.Fatalf("shape of the options: %v", o.Options)
			}
			spelling := "clientDataJson"
			if style == mockserver.PasskeyStyleOfficial {
				spelling = "clientDataJSON"
			}
			st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, e.deviceResponse(o, assertionOpts{pin: passkeyPIN, spelling: spelling})))
			if st != 200 {
				t.Fatalf("%d %v", st, body)
			}
			if body["Key"] != e.acct.ProtectedKey() || body["refresh_token"] == nil || body["scope"] != "api offline_access" {
				t.Fatalf("token response %v", body)
			}
			udo := object(t, body["UserDecryptionOptions"])
			mp := "masterPasswordUnlock"
			if style == mockserver.PasskeyStyleOfficial {
				mp = "MasterPasswordUnlock"
			}
			if udo[mp] == nil {
				t.Fatalf("no %s in %v", mp, udo)
			}
			prfOpt := object(t, udo["WebAuthnPrfOption"])
			ks, _ := e.passkey.KeySet()
			if prfOpt["EncryptedPrivateKey"] != ks.EncryptedPrivateKey || prfOpt["EncryptedUserKey"] != ks.EncryptedUserKey ||
				prfOpt["CredentialId"] != b64(e.passkey.CredentialID()) || len(list(t, prfOpt["Transports"])) != 0 {
				t.Fatalf("option %v", prfOpt)
			}
			if got := openKeySet(t, ks, e.lastPRF); !bytes.Equal(got.Bytes(), e.acct.UserKey().Bytes()) {
				t.Fatal("the PRF output from the login does not open the key set")
			}
			e.c.token = str(t, body["access_token"])
			doc := e.c.sync()
			opts := list(t, object(t, doc["userDecryption"])["webAuthnPrfOptions"])
			if len(opts) != 1 || object(t, opts[0])["encryptedUserKey"] != ks.EncryptedUserKey || object(t, opts[0])["credentialId"] != b64(e.passkey.CredentialID()) {
				t.Fatalf("sync options %v", opts)
			}
			if object(t, doc["profile"])["email"] != "pk@example.com" {
				t.Fatal("profile email")
			}
		})
	}
}

func TestPasskeyWithoutKeySetGivesNoPRFOption(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, false)
	st, body := e.login(assertionOpts{pin: passkeyPIN})
	if st != 200 {
		t.Fatalf("%d %v", st, body)
	}
	if _, found := object(t, body["UserDecryptionOptions"])["WebAuthnPrfOption"]; found {
		t.Fatal("unexpected PRF option")
	}
	e.c.token = str(t, body["access_token"])
	if _, found := object(t, e.c.sync()["userDecryption"])["webAuthnPrfOptions"]; found {
		t.Fatal("unexpected sync option")
	}
	e.passkey.EnablePRF(e.prf)
	if !e.passkey.PRFEnabled() {
		t.Fatal("EnablePRF")
	}
}

func TestPasskeyLoginWithoutPINIsRefused(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	st, body := e.login(assertionOpts{noPRF: true})
	if st != 400 || object(t, body["errorModel"])["message"] != "Invalid credential" {
		t.Fatalf("%d %v", st, body)
	}
	reasonOf(t, e.srv, "UV flags")
}

func TestPasskeyTokenIsSingleUse(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	o := e.options()
	dr := e.deviceResponse(o, assertionOpts{pin: passkeyPIN})
	if st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, dr)); st != 200 {
		t.Fatalf("%d %v", st, body)
	}
	st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, dr))
	if st != 400 || object(t, body["errorModel"])["message"] != "Invalid credential" {
		t.Fatalf("%d %v", st, body)
	}
	reasonOf(t, e.srv, "used before")
}

func TestPasskeyTokenExpires(t *testing.T) {
	now := time.Now()
	e := newPasskeyEnv(t, mockserver.Options{Now: func() time.Time { return now }}, true)
	o := e.options()
	dr := e.deviceResponse(o, assertionOpts{pin: passkeyPIN})
	now = now.Add(18 * time.Minute)
	st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, dr))
	if st != 400 || !strings.Contains(object(t, body["errorModel"])["message"].(string), "invalid or has expired") {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeyFaults(t *testing.T) {
	cases := map[string]struct {
		faults mockserver.PasskeyFaults
		reason string
	}{
		"expired token": {mockserver.PasskeyFaults{ExpiredToken: true}, "invalid or has expired"},
		"replay":        {mockserver.PasskeyFaults{Replay: true}, "used before"},
		"wrong origin":  {mockserver.PasskeyFaults{WrongOrigin: true}, "origin"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newPasskeyEnv(t, mockserver.Options{}, true)
			e.srv.SetPasskeyFaults(tc.faults)
			st, body := e.login(assertionOpts{pin: passkeyPIN})
			if st != 400 || body["access_token"] != nil {
				t.Fatalf("%d %v", st, body)
			}
			reasonOf(t, e.srv, tc.reason)
		})
	}
}

func TestPasskeyClientOrigin(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	st, _ := e.login(assertionOpts{pin: passkeyPIN, origin: "https://evil.example"})
	if st != 400 {
		t.Fatal(st)
	}
	reasonOf(t, e.srv, "origin")
}

func TestPasskeyClientDataSpelling(t *testing.T) {
	cases := []struct {
		style    mockserver.PasskeyStyle
		spelling string
		ok       bool
	}{
		{mockserver.PasskeyStyleVaultwarden, "clientDataJson", true},
		{mockserver.PasskeyStyleVaultwarden, "clientDataJSON", true},
		{mockserver.PasskeyStyleOfficial, "clientDataJSON", true},
		{mockserver.PasskeyStyleOfficial, "clientDataJson", false},
	}
	for _, tc := range cases {
		e := newPasskeyEnv(t, mockserver.Options{PasskeyStyle: tc.style}, true)
		st, body := e.login(assertionOpts{pin: passkeyPIN, spelling: tc.spelling})
		if (st == 200) != tc.ok {
			t.Fatalf("style %d spelling %s: %d %v", tc.style, tc.spelling, st, body)
		}
	}
}

func TestPasskeyVersionHeaderIsRequired(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	e.c.hdr.Del("Bitwarden-Client-Version")
	st, body := e.login(assertionOpts{pin: passkeyPIN})
	if st != 400 || body["error"] != "version_header_missing" {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeySSOOnly(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	o := e.options()
	dr := e.deviceResponse(o, assertionOpts{pin: passkeyPIN})
	e.srv.SetPasskeyFaults(mockserver.PasskeyFaults{SSOOnly: true})
	if st, body := e.c.doJSON("GET", "/identity/accounts/webauthn/assertion-options", nil); st != 400 || body["message"] != "Passkey login is not available" {
		t.Fatalf("%d %v", st, body)
	}
	st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, dr))
	if st != 400 || body["message"] != "SSO sign-in is required" {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeyGrantInputChecks(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	o := e.options()
	dr := e.deviceResponse(o, assertionOpts{pin: passkeyPIN})
	form := e.grantForm(o.Token, dr)
	for _, name := range []string{"client_id", "token", "deviceResponse", "scope", "deviceIdentifier", "deviceName", "deviceType"} {
		f := url.Values{}
		for k, v := range form {
			if k != name {
				f[k] = v
			}
		}
		st, body := e.c.doJSON("POST", "/identity/connect/token", f)
		if st != 400 || !strings.HasSuffix(str(t, body["message"]), "cannot be blank") {
			t.Errorf("%s: %d %v", name, st, body)
		}
	}
	form.Set("scope", "api")
	st, body := e.c.doJSON("POST", "/identity/connect/token", form)
	if st != 400 || !strings.Contains(str(t, body["message"]), "Scope (api) not supported") {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeyRefusesDefects(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, true)
	other := newKey(softauthn.Config{})
	otherCh := openChannel(t, other)
	stranger, err := softauthn.RegisterPasskey(context.Background(), otherCh, softauthn.RegisterPasskeyRequest{RPID: e.rpID, UserID: e.acct.UserHandle(),
		UserName: "x", Algs: []int{softauthn.ES256}, ClientDataJSON: []byte("{}"), PIN: passkeyPIN})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		mutate func(d jsonObj)
		reason string
	}{
		"unknown credential": {func(d jsonObj) {
			d["id"], d["rawId"] = b64(stranger.CredentialID), b64(stranger.CredentialID)
		}, "not registered"},
		"unknown user handle": {func(d jsonObj) {
			object(t, d["response"])["userHandle"] = b64([]byte("nobody"))
		}, "names no account"},
		"missing user handle": {func(d jsonObj) { delete(object(t, d["response"]), "userHandle") }, "userHandle"},
		"bad signature": {func(d jsonObj) {
			sig, _ := base64.RawURLEncoding.DecodeString(str(t, object(t, d["response"])["signature"]))
			sig[len(sig)-1] ^= 1
			object(t, d["response"])["signature"] = b64(sig)
		}, "signature"},
		"wrong type": {func(d jsonObj) { d["type"] = "other" }, "wrong"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			o := e.options()
			var d jsonObj
			if err := json.Unmarshal([]byte(e.deviceResponse(o, assertionOpts{pin: passkeyPIN})), &d); err != nil {
				t.Fatal(err)
			}
			tc.mutate(d)
			raw, _ := json.Marshal(d)
			st, body := e.c.doJSON("POST", "/identity/connect/token", e.grantForm(o.Token, string(raw)))
			if st != 400 || body["access_token"] != nil {
				t.Fatalf("%d %v", st, body)
			}
			reasonOf(t, e.srv, tc.reason)
		})
	}
}

func TestPasskeyOfficialStyleErrorShape(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{Flavor: mockserver.Official}, true)
	e.srv.SetPasskeyFaults(mockserver.PasskeyFaults{Replay: true})
	st, body := e.login(assertionOpts{pin: passkeyPIN})
	if st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("%d %v", st, body)
	}
}

func registerThroughAPI(t *testing.T, e *passkeyEnv, name string, mutate func(body jsonObj)) (int, jsonObj) {
	t.Helper()
	e.c.mustLogin(e.acct)
	st, opts := e.c.doJSON("POST", "/api/webauthn/attestation-options", jsonObj{"masterPasswordHash": e.acct.MasterPasswordHash()})
	if st != 200 {
		t.Fatalf("attestation options: %d %v", st, opts)
	}
	options := object(t, opts["options"])
	sel := object(t, options["authenticatorSelection"])
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" || opts["object"] != "webauthnCredentialCreateOptions" {
		t.Fatalf("options %v", opts)
	}
	user := object(t, options["user"])
	handle, _ := base64.RawURLEncoding.DecodeString(str(t, user["id"]))
	cd, _ := json.Marshal(jsonObj{"type": "webauthn.create", "challenge": options["challenge"], "origin": e.origin})
	key := newKey(softauthn.Config{})
	e.key, e.ch = key, openChannel(t, key)
	res, err := softauthn.RegisterPasskey(context.Background(), e.ch, softauthn.RegisterPasskeyRequest{RPID: str(t, object(t, options["rp"])["id"]),
		RPName: "Vault", UserID: handle, UserName: e.acct.Email(), DisplayName: "PK", Algs: []int{softauthn.ES256}, ClientDataJSON: cd,
		PIN: passkeyPIN, PRFInput: prfInput})
	if err != nil {
		t.Fatal(err)
	}
	e.prf = res.PRFOutput
	ks, err := mockserver.NewPRFKeySet(e.acct.UserKey(), res.PRFOutput)
	if err != nil {
		t.Fatal(err)
	}
	body := jsonObj{
		"deviceResponse": jsonObj{"id": b64(res.CredentialID), "rawId": b64(res.CredentialID), "type": "public-key", "extensions": jsonObj{},
			"response": jsonObj{"attestationObject": b64(res.Attestation), "clientDataJson": b64(cd), "transports": []string{"usb"}}},
		"name": name, "token": opts["token"], "supportsPrf": true,
		"encryptedUserKey": ks.EncryptedUserKey, "encryptedPublicKey": ks.EncryptedPublicKey, "encryptedPrivateKey": ks.EncryptedPrivateKey,
	}
	if mutate != nil {
		mutate(body)
	}
	return e.c.doJSON("POST", "/api/webauthn", body)
}

func TestPasskeyRegistrationThenLogin(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, false)
	e.acct = e.srv.AddAccount(mockserver.AccountConfig{Email: "second@example.com", Password: "pw", KDF: fastKDF})
	e.c = newClient(t, e.srv)
	e.c.hdr.Set("Bitwarden-Client-Version", "2026.10.0")
	st, body := registerThroughAPI(t, e, "My key", nil)
	if st != 200 || body["prfStatus"] != float64(2) || body["name"] != "My key" || body["object"] != "webauthnCredential" {
		t.Fatalf("%d %v", st, body)
	}
	st, listBody := e.c.doJSON("GET", "/api/webauthn", nil)
	data := list(t, listBody["data"])
	if st != 200 || len(data) != 1 || object(t, data[0])["id"] != body["id"] {
		t.Fatalf("%d %v", st, listBody)
	}
	e.c.token = ""
	st, tok := e.login(assertionOpts{pin: passkeyPIN})
	if st != 200 {
		t.Fatalf("%d %v", st, tok)
	}
	prfOpt := object(t, object(t, tok["UserDecryptionOptions"])["WebAuthnPrfOption"])
	ks := mockserver.PRFKeySet{EncryptedPrivateKey: str(t, prfOpt["EncryptedPrivateKey"]), EncryptedUserKey: str(t, prfOpt["EncryptedUserKey"])}
	if got := openKeySet(t, ks, e.lastPRF); !bytes.Equal(got.Bytes(), e.acct.UserKey().Bytes()) {
		t.Fatal("the registered key set does not open")
	}
}

func TestPasskeyRegistrationChecks(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, false)
	e.acct = e.srv.AddAccount(mockserver.AccountConfig{Email: "third@example.com", Password: "pw", KDF: fastKDF})
	e.c = newClient(t, e.srv)
	cases := map[string]struct {
		mutate func(b jsonObj)
		want   string
	}{
		"empty name":      {func(b jsonObj) { b["name"] = " " }, "maximum length of 50"},
		"long name":       {func(b jsonObj) { b["name"] = strings.Repeat("a", 51) }, "maximum length of 50"},
		"bad user key":    {func(b jsonObj) { b["encryptedUserKey"] = "2.a|b|c" }, "EncryptedUserKey"},
		"bad private key": {func(b jsonObj) { b["encryptedPrivateKey"] = "4.abc" }, "EncryptedPrivateKey"},
		"bad token":       {func(b jsonObj) { b["token"] = "nope" }, "invalid or has expired"},
		"bad challenge": {func(b jsonObj) {
			object(t, b["deviceResponse"])["response"].(jsonObj)["clientDataJson"] = b64([]byte(`{"type":"webauthn.create","challenge":"x","origin":"y"}`))
		}, "Unable to complete"},
	}
	for name, tc := range cases {
		st, body := registerThroughAPI(t, e, "Key", tc.mutate)
		if st != 400 || !strings.Contains(str(t, body["message"]), tc.want) {
			t.Errorf("%s: %d %v", name, st, body)
		}
	}
	if st, _ := e.c.doJSON("GET", "/api/webauthn", nil); st != 200 {
		t.Fatal(st)
	}
	e.c.token = ""
	if st, _ := e.c.doJSON("POST", "/api/webauthn/attestation-options", jsonObj{}); st != 401 {
		t.Fatalf("status %d without token", st)
	}
	e.c.mustLogin(e.acct)
	if st, body := e.c.doJSON("POST", "/api/webauthn/attestation-options", jsonObj{"masterPasswordHash": "wrong"}); st != 400 || body["message"] != "Invalid password" {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeyLimit(t *testing.T) {
	e := newPasskeyEnv(t, mockserver.Options{}, false)
	e.acct = e.srv.AddAccount(mockserver.AccountConfig{Email: "limit@example.com", Password: "pw", KDF: fastKDF})
	e.c = newClient(t, e.srv)
	for i := 0; i < 5; i++ {
		e.acct.AddPasskey(mockserver.PasskeyConfig{CredentialID: []byte{byte(i), 1, 2, 3}, COSEPublicKey: e.key.Credentials()[0].COSEKey()})
	}
	st, body := registerThroughAPI(t, e, "Sixth", nil)
	if st != 400 || !strings.Contains(str(t, body["message"]), "Unable to complete WebAuthn registration.") {
		t.Fatalf("%d %v", st, body)
	}
}

func TestPasskeyVerifyHook(t *testing.T) {
	calls := 0
	e := newPasskeyEnvWith(t, mockserver.Options{}, true, func(cfg *mockserver.PasskeyConfig, k *softauthn.Key) {
		verify := softauthn.VerifyFunc(k)
		cfg.COSEPublicKey = nil
		cfg.Verify = func(id, ad, cdh, sig []byte) error { calls++; return verify(id, ad, cdh, sig) }
	})
	st, body := e.login(assertionOpts{pin: passkeyPIN})
	if st != 200 || body["UserDecryptionOptions"] == nil || calls != 1 {
		t.Fatalf("%d %v calls %d", st, body, calls)
	}
}
