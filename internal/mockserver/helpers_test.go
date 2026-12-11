package mockserver_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// fastKDF keeps the tests quick. The mock accepts any iteration count.
var fastKDF = seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}

type jsonObj = map[string]any

type client struct {
	t     *testing.T
	srv   *mockserver.Server
	hc    *http.Client
	token string
	hdr   http.Header
}

func newClient(t *testing.T, srv *mockserver.Server) *client {
	return &client{t: t, srv: srv, hc: srv.Client(), hdr: http.Header{}}
}

func newServer(t *testing.T, opt mockserver.Options) *mockserver.Server {
	t.Helper()
	return mockserver.New(t, opt)
}

func newAccount(t *testing.T, srv *mockserver.Server, email string, tf mockserver.TwoFactor) *mockserver.Account {
	t.Helper()
	return srv.AddAccount(mockserver.AccountConfig{Email: email, Password: "pw-" + email, KDF: fastKDF, TwoFactor: tf})
}

func (c *client) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case url.Values:
		rd, ct = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}
		rd, ct = bytes.NewReader(j), "application/json"
	}
	req, err := http.NewRequest(method, c.srv.URL()+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range c.hdr {
		req.Header[k] = v
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *client) doJSON(method, path string, body any) (int, jsonObj) {
	c.t.Helper()
	st, b := c.do(method, path, body)
	var o jsonObj
	_ = json.Unmarshal(b, &o)
	return st, o
}

func loginForm(a *mockserver.Account, extra url.Values) url.Values {
	f := url.Values{
		"grant_type": {"password"}, "username": {a.Email()}, "password": {a.MasterPasswordHash()},
		"scope": {"api offline_access"}, "client_id": {"cli"}, "deviceType": {"8"},
		"deviceIdentifier": {"11111111-2222-4333-8444-555555555555"}, "deviceName": {"rbw"}, "devicePushToken": {""},
	}
	for k, v := range extra {
		f[k] = v
	}
	return f
}

// login runs the password grant and keeps the access token when it works.
func (c *client) login(a *mockserver.Account, extra url.Values) (int, jsonObj) {
	c.t.Helper()
	st, body := c.doJSON("POST", "/identity/connect/token", loginForm(a, extra))
	if st == 200 {
		c.token, _ = body["access_token"].(string)
	}
	return st, body
}

func (c *client) mustLogin(a *mockserver.Account) jsonObj {
	c.t.Helper()
	st, body := c.login(a, nil)
	if st != 200 {
		c.t.Fatalf("login status %d: %v", st, body)
	}
	return body
}

func (c *client) sync() jsonObj {
	c.t.Helper()
	c.hdr.Set("Bitwarden-Client-Version", "2024.12.0")
	st, body := c.doJSON("GET", "/api/sync", nil)
	if st != 200 {
		c.t.Fatalf("sync status %d: %v", st, body)
	}
	return body
}

// userKey derives the user key like a client: master key, stretch, decrypt the protected key.
func userKey(t *testing.T, a *mockserver.Account, protected string) seed.Key {
	t.Helper()
	mk, err := seed.MasterKey(a.Password(), a.Email(), a.KDF())
	if err != nil {
		t.Fatal(err)
	}
	sk, err := seed.StretchKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := seed.DecryptBytes(sk, protected)
	if err != nil {
		t.Fatal(err)
	}
	k, err := seed.KeyFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func str(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("not a string: %#v", v)
	}
	return s
}

func list(t *testing.T, v any) []any {
	t.Helper()
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("not a list: %#v", v)
	}
	return l
}

func object(t *testing.T, v any) jsonObj {
	t.Helper()
	o, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("not an object: %#v", v)
	}
	return o
}

func findByName(t *testing.T, key seed.Key, ciphers []any, name string) jsonObj {
	t.Helper()
	for _, c := range ciphers {
		co := object(t, c)
		if cs, ok := co["name"].(string); ok {
			if n, err := seed.DecryptString(key, cs); err == nil && n == name {
				return co
			}
		}
	}
	t.Fatalf("cipher %q not found", name)
	return nil
}
