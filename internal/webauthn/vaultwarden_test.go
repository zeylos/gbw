package webauthn_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/tlspolicy"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

const vwBase = "http://localhost:8000"

var b64 = base64.RawURLEncoding

type vwClient struct {
	t  *testing.T
	hc *http.Client
}

func (c *vwClient) do(method, path, token string, in any, form url.Values, hdr map[string]string) ([]byte, int) {
	c.t.Helper()
	var body io.Reader
	ct := ""
	switch {
	case form != nil:
		body, ct = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	case in != nil:
		b, _ := json.Marshal(in)
		body, ct = bytes.NewReader(b), "application/json"
	}
	req, err := http.NewRequest(method, vwBase+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", "1.15.0")
	req.Header.Set("Device-Type", "8")
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b, resp.StatusCode
}

func (c *vwClient) must(method, path, token string, in any, out any) {
	c.t.Helper()
	b, status := c.do(method, path, token, in, nil, nil)
	if status/100 != 2 {
		c.t.Fatalf("%s %s: HTTP %d: %s", method, path, status, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
}

type vwAccount struct {
	email, password, hash, access string
}

func vwRegister(t *testing.T, c *vwClient) *vwAccount {
	t.Helper()
	var nonce [6]byte
	_, _ = rand.Read(nonce[:])
	a := &vwAccount{email: fmt.Sprintf("webauthn-%d-%x@example.com", time.Now().UnixNano(), nonce), password: "webauthn-test-master-password"}
	kdf := seed.KDF{Type: seed.KDFPBKDF2, Iterations: 600000}
	mk, err := seed.MasterKey(a.password, a.email, kdf)
	if err != nil {
		t.Fatal(err)
	}
	if a.hash, err = seed.MasterPasswordHash(mk, a.password); err != nil {
		t.Fatal(err)
	}
	stretched, _ := seed.StretchKey(mk)
	userKey, _ := seed.NewKey()
	protected, err := seed.EncryptBytes(stretched, userKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := seed.NewKeyPair(userKey)
	if err != nil {
		t.Fatal(err)
	}
	var token string
	c.must("POST", "/identity/accounts/register/send-verification-email", "", map[string]any{"email": a.email, "name": "WebAuthn Test"}, &token)
	c.must("POST", "/identity/accounts/register/finish", "", map[string]any{
		"email": a.email, "emailVerificationToken": token, "masterPasswordHash": a.hash, "masterPasswordHint": nil, "key": protected,
		"kdf": kdf.Type, "kdfIterations": kdf.Iterations, "kdfMemory": nil, "kdfParallelism": nil,
		"keys": map[string]string{"encryptedPrivateKey": keys.EncryptedPrivate, "publicKey": keys.PublicB64},
	}, nil)
	form := url.Values{"grant_type": {"password"}, "username": {a.email}, "password": {a.hash}, "scope": {"api offline_access"},
		"client_id": {"cli"}, "deviceType": {"8"}, "deviceIdentifier": {"00000000-0000-4000-8000-0000000000aa"}, "deviceName": {"gbw-test"}, "devicePushToken": {""}}
	b, status := c.do("POST", "/identity/connect/token", "", nil, form, map[string]string{"auth-email": b64.EncodeToString([]byte(a.email))})
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if status != 200 || json.Unmarshal(b, &tr) != nil || tr.AccessToken == "" {
		t.Fatalf("login after register: HTTP %d %s", status, b)
	}
	a.access = tr.AccessToken
	return a
}

// vwEnableWebAuthn registers the key of k on the account through the same API calls as the web vault.
func vwEnableWebAuthn(t *testing.T, c *vwClient, a *vwAccount, k *softauthn.Key) {
	t.Helper()
	var g struct {
		Token string `json:"userVerificationToken"`
	}
	c.must("POST", "/api/two-factor/get-webauthn", a.access, map[string]string{"masterPasswordHash": a.hash}, &g)
	var ch struct {
		Options struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID, Name string
			} `json:"rp"`
			User struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				DisplayName string `json:"displayName"`
			} `json:"user"`
			Params []struct {
				Alg int    `json:"alg"`
				Typ string `json:"type"`
			} `json:"pubKeyCredParams"`
		} `json:"options"`
	}
	raw, st := c.do("POST", "/api/two-factor/get-webauthn-challenge", a.access, map[string]string{"userVerificationToken": g.Token}, nil, nil)
	if st != 200 || json.Unmarshal(raw, &ch) != nil {
		t.Fatalf("get-webauthn-challenge: HTTP %d %s", st, raw)
	}
	t.Logf("challenge answer: %s", raw)
	o := ch.Options
	t.Logf("creation options: rp=%+v params=%+v", o.RP, o.Params)
	var algs []int
	for _, p := range o.Params {
		algs = append(algs, p.Alg)
	}
	uid, err := b64.DecodeString(o.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	cdj := []byte(fmt.Sprintf(`{"type":"webauthn.create","challenge":%q,"origin":%q,"crossOrigin":false}`, o.Challenge, vwBase))
	h, err := k.Open()
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	att, id, err := softauthn.Register(context.Background(), cc, softauthn.RegisterRequest{RPID: o.RP.ID, RPName: o.RP.Name, UserID: uid,
		UserName: o.User.Name, Algs: algs, ClientDataJSON: cdj})
	if err != nil {
		t.Fatalf("makeCredential: %v", err)
	}
	c.must("POST", "/api/two-factor/webauthn", a.access, map[string]any{
		"id": 1, "name": "gbw software key", "userVerificationToken": g.Token,
		"deviceResponse": map[string]any{"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
			"response": map[string]string{"AttestationObject": b64.EncodeToString(att), "clientDataJson": b64.EncodeToString(cdj)}},
	}, nil)
	t.Logf("registered credential id of %d bytes, algorithm %d", len(id), k.Credentials()[len(k.Credentials())-1].Alg)
}

func vwLogin(t *testing.T, a *vwAccount, cfgEdit func(*config.Config), asserter twofactor.Asserter) (*login.Session, *prompter, error) {
	t.Helper()
	hc, err := tlspolicy.NewClient(tlspolicy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := api.New(api.Options{HTTP: hc, BaseURL: vwBase + "/api", IdentityURL: vwBase + "/identity",
		DeviceID: "00000000-0000-4000-8000-0000000000bb", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	base := vwBase
	cfg.Email, cfg.BaseURLRaw = &a.email, &base
	if cfgEdit != nil {
		cfgEdit(&cfg)
	}
	pw, err := locked.FromBytes([]byte(a.password))
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Destroy()
	p := &prompter{}
	s, err := login.Login(context.Background(), login.Deps{API: client, Config: cfg, DeviceID: "dev", Prompter: p, Asserter: asserter}, a.email, pw)
	return s, p, err
}

func TestVaultwardenWebAuthnLogin(t *testing.T) {
	c := &vwClient{t: t, hc: &http.Client{Timeout: 30 * time.Second}}
	if resp, err := c.hc.Get(vwBase + "/alive"); err != nil {
		t.Skipf("Vaultwarden is not running at %s: %v", vwBase, err)
	} else {
		resp.Body.Close()
	}
	for _, alg := range []int{softauthn.RS256, softauthn.ES256} {
		t.Run(fmt.Sprintf("alg%d", alg), func(t *testing.T) {
			c := &vwClient{t: t, hc: c.hc}
			k := softauthn.New(softauthn.Config{Algorithms: []int{alg}, TouchDelay: 30 * time.Millisecond})
			acct := vwRegister(t, c)
			vwEnableWebAuthn(t, c, acct, k)
			asserter := realAsserter(k)

			s, p, err := vwLogin(t, acct, nil, asserter)
			if err != nil {
				t.Fatalf("login with the key: %v", err)
			}
			if s.AccessToken == "" || len(p.touches) != 1 || p.touches[0] != "localhost" || p.dismiss != 1 {
				t.Fatalf("touch prompt %+v", p)
			}

			// A configured origin that does not match the rpId is refused before the key is used.
			opens := k.Opens()
			_, _, err = vwLogin(t, acct, func(cfg *config.Config) { o := "https://vault.example.org"; cfg.WebAuthnOriginRaw = &o }, asserter)
			if !errors.Is(err, twofactor.ErrRPIDMismatch) || k.Opens() != opens {
				t.Fatalf("wrong origin: %v (opens %d -> %d)", err, opens, k.Opens())
			}

			// A key without the credential fails cleanly.
			_, _, err = vwLogin(t, acct, nil, realAsserter(softauthn.New(softauthn.Config{})))
			if !errors.Is(err, webauthn.ErrNoCredentials) {
				t.Fatalf("login with an unregistered key: %v", err)
			}
		})
	}
}
