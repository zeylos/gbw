package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/pinentry/pinentrytest"
	"github.com/zeylos/gbw/internal/session"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/tlspolicy"
	"github.com/zeylos/gbw/internal/version"
	"github.com/zeylos/gbw/internal/webauthn"
)

// The tests in this file need the Vaultwarden "testing" image on port 8001 (make vaultwarden-passkey-up)
// and use the 1.37.5 server on port 8000 for one negative check. They skip when the servers are absent.
const (
	vwPasskeyBase = "http://localhost:8001"
	vwOldBase     = "http://localhost:8000"
	vwKeyPIN      = "123456"
	vwPINPrompt   = "Security key PIN"
)

var vwB64 = base64.RawURLEncoding

func vwAlive(base string) bool {
	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Get(base + "/alive")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func requirePasskeyServer(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts agents")
	}
	if !vwAlive(vwPasskeyBase) {
		t.Skipf("the Vaultwarden passkey server is not running at %s (make vaultwarden-passkey-up)", vwPasskeyBase)
	}
	req, _ := http.NewRequest("GET", vwPasskeyBase+"/identity/accounts/webauthn/assertion-options", nil)
	req.Header.Set("Bitwarden-Client-Version", "1.15.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("the server at %s has no passkey login (HTTP %d): it is not the testing image", vwPasskeyBase, resp.StatusCode)
	}
}

// vwHTTP sends the API calls that the web vault sends.
type vwHTTP struct {
	t      *testing.T
	hc     *http.Client
	base   string
	access string
}

func (c *vwHTTP) call(method, path string, in any) (int, []byte) {
	c.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Name", "web")
	req.Header.Set("Bitwarden-Client-Version", "2026.10.1")
	req.Header.Set("Device-Type", "9")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.access != "" {
		req.Header.Set("Authorization", "Bearer "+c.access)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *vwHTTP) must(method, path string, in, out any) {
	c.t.Helper()
	st, b := c.call(method, path, in)
	if st/100 != 2 {
		c.t.Fatalf("%s %s: HTTP %d: %s", method, path, st, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
}

func vwKeyConfig() softauthn.Config {
	return softauthn.Config{Name: "software key", Algorithms: []int{softauthn.ES256}, PIN: vwKeyPIN, HMACSecret: true, ResidentKey: true,
		PinUvAuthToken: true, PINProtocols: []int{2, 1}, Versions: []string{"FIDO_2_0", "FIDO_2_1"}}
}

type vwAccount struct {
	*seed.Created
	web *vwHTTP
}

func newVWAccount(t *testing.T, base string, items []seed.Item) *vwAccount {
	t.Helper()
	var nonce [6]byte
	_, _ = rand.Read(nonce[:])
	email := fmt.Sprintf("passkey-%d-%x@example.com", time.Now().UnixNano(), nonce)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	hc := &http.Client{Timeout: 30 * time.Second}
	c, err := seed.CreateAccount(ctx, seed.Options{BaseURL: base, HTTPClient: hc}, email, "passkey-test-master-password",
		seed.KDF{Type: seed.KDFPBKDF2, Iterations: 600000}, items)
	if err != nil {
		t.Fatal(err)
	}
	return &vwAccount{Created: c, web: &vwHTTP{t: t, hc: hc, base: base, access: c.AccessToken}}
}

func vwEntries() []seed.Item {
	return []seed.Item{
		{Type: seed.TypeLogin, Name: "plain-entry", Login: &seed.Login{Username: "plain-user", Password: "plain-secret-7731"}},
		{Type: seed.TypeLogin, Name: "other-entry", Login: &seed.Login{Username: "other-user", Password: "other-secret"}},
		{Type: seed.TypeLogin, Name: "careful-entry", Reprompt: 1, Login: &seed.Login{Username: "careful-user", Password: "careful-secret-4419"}},
	}
}

// registerPasskey does what the web vault does at "Log in with passkey": attestation options, makeCredential with a
// PIN and hmac-secret, one assertion for the PRF output, the key set, and the credential.
func (a *vwAccount) registerPasskey(t *testing.T, key *softauthn.Key, withEncryption bool) []byte {
	t.Helper()
	var opts struct {
		Token   string `json:"token"`
		Options struct {
			Challenge string `json:"challenge"`
			RP        struct{ ID, Name string }
			User      struct{ ID, Name, DisplayName string }
			Params    []struct {
				Alg int `json:"alg"`
			} `json:"pubKeyCredParams"`
			AuthenticatorSelection struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"options"`
	}
	a.web.must("POST", "/api/webauthn/attestation-options", map[string]string{"masterPasswordHash": a.Hash}, &opts)
	o := opts.Options
	t.Logf("attestation options: rp=%+v user=%s selection=%+v", o.RP, o.User.Name, o.AuthenticatorSelection)
	uid, err := vwB64.DecodeString(o.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	var algs []int
	for _, p := range o.Params {
		algs = append(algs, p.Alg)
	}
	cdj := []byte(fmt.Sprintf(`{"type":"webauthn.create","challenge":%q,"origin":%q,"crossOrigin":false}`, o.Challenge, vwPasskeyBase))
	h, err := key.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	input := sha256.Sum256([]byte("passwordless-login"))
	res, err := softauthn.RegisterPasskey(context.Background(), ch, softauthn.RegisterPasskeyRequest{RPID: o.RP.ID, RPName: o.RP.Name,
		UserID: uid, UserName: o.User.Name, DisplayName: o.User.DisplayName, Algs: algs, ClientDataJSON: cdj, PIN: vwKeyPIN, PRFInput: input[:]})
	if err != nil {
		t.Fatalf("makeCredential: %v", err)
	}
	body := map[string]any{
		"deviceResponse": map[string]any{"id": vwB64.EncodeToString(res.CredentialID), "rawId": vwB64.EncodeToString(res.CredentialID),
			"type": "public-key", "extensions": map[string]any{},
			"response": map[string]any{"attestationObject": vwB64.EncodeToString(res.Attestation),
				"clientDataJson": vwB64.EncodeToString(cdj), "transports": []string{"usb"}}},
		"name": "gbw software key", "token": opts.Token, "supportsPrf": withEncryption,
	}
	if withEncryption {
		ks, err := mockserver.NewPRFKeySet(a.UserKey, res.PRFOutput)
		if err != nil {
			t.Fatal(err)
		}
		body["encryptedUserKey"], body["encryptedPublicKey"], body["encryptedPrivateKey"] = ks.EncryptedUserKey, ks.EncryptedPublicKey, ks.EncryptedPrivateKey
	}
	var list struct{ Data []map[string]any }
	a.web.must("POST", "/api/webauthn", body, nil)
	a.web.must("GET", "/api/webauthn", nil, &list)
	if len(list.Data) != 1 {
		t.Fatalf("passkey list: %v", list)
	}
	t.Logf("registered passkey: %v", list.Data[0])
	return res.CredentialID
}

type syncLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *syncLog) log(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *syncLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// retryDoer repeats a request when the loopback connection hangs.
type retryDoer struct{ hc *http.Client }

func (d retryDoer) Do(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithCancelCause(req.Context())
		timer := time.AfterFunc(8*time.Second, func() { cancel(errors.New("no response header")) })
		r := req.Clone(ctx)
		if req.GetBody != nil {
			r.Body, _ = req.GetBody()
		}
		resp, err := d.hc.Do(r)
		timer.Stop()
		if err == nil {
			return resp, nil
		}
		cancel(nil)
		if attempt >= 2 || req.Context().Err() != nil {
			return nil, err
		}
	}
}

// vwEnv is one profile with a real agent in this process. The CLI finds the agent on its socket.
type vwEnv struct {
	t     *testing.T
	paths dirs.Paths
	cfg   config.Config
	pin   *pinentrytest.Fake
	clk   *clipboard.FakeClock
	logs  *syncLog
	key   *softauthn.Key
	email string

	cancel context.CancelFunc
	done   chan error
}

func newVWEnv(t *testing.T, email, base string, key *softauthn.Key, edit func(*config.Config)) *vwEnv {
	t.Helper()
	agentTestEnv(t)
	paths, err := dirs.ForProfile("default")
	if err != nil {
		t.Fatal(err)
	}
	e := &vwEnv{t: t, paths: paths, pin: &pinentrytest.Fake{}, clk: clipboard.NewFakeClock(), logs: &syncLog{}, key: key, email: email}
	e.cfg = config.Default()
	b, pe := base, "pinentry-fake"
	e.cfg.Email, e.cfg.BaseURLRaw, e.cfg.Pinentry = &email, &b, pe
	e.cfg.UnlockMethodRaw = config.UnlockPasskey
	e.cfg.ClipboardTimeout = 0
	if edit != nil {
		edit(&e.cfg)
	}
	e.saveConfig()
	e.start()
	t.Cleanup(e.stop)
	return e
}

// start runs an agent in this process, as a new agent process would start.
func (e *vwEnv) start() {
	e.t.Helper()
	t := e.t
	key := e.key
	a, err := agent.New(agent.Options{
		Profile: "default", Paths: e.paths, Version: version.String(), Log: e.logs.log, Clock: e.clk,
		NewPinentry: func(string) pinentry.Runner { return e.pin },
		Asserter:    webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(key), Poll: 10 * time.Millisecond}),
		Clipboard:   func(map[string]string) (clipboard.Backend, error) { return nil, clipboard.ErrNoTool },
		NewAPI: func(cfg config.Config, id string) (*api.Client, error) {
			hc, err := tlspolicy.NewClient(tlspolicy.Options{})
			if err != nil {
				return nil, err
			}
			return api.New(api.Options{HTTP: retryDoer{hc}, BaseURL: cfg.BaseURL(), IdentityURL: cfg.IdentityURL(),
				NotificationsURL: cfg.NotificationsURL(), UIURL: cfg.UIURL(), DeviceID: id, Version: "test"})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Serve(ctx) }()
	select {
	case <-a.Ready():
	case err := <-done:
		t.Fatalf("the agent stopped: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("the agent is not ready")
	}
	e.cancel, e.done = cancel, done
}

// stop ends the agent and waits for it. It does nothing when the agent has ended.
func (e *vwEnv) stop() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(10 * time.Second):
		e.t.Error("the agent did not stop")
	}
	e.cancel = nil
}

func (e *vwEnv) saveConfig() {
	e.t.Helper()
	if err := config.Save(e.paths, e.cfg); err != nil {
		e.t.Fatal(err)
	}
}

func (e *vwEnv) run(args ...string) (int, string, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	code := Execute(args, &out, &errb)
	return code, out.String(), errb.String()
}

func (e *vwEnv) must(args ...string) string {
	e.t.Helper()
	code, out, errs := e.run(args...)
	if code != 0 {
		e.t.Fatalf("gbw %v: exit %d, stderr %q\nagent log:\n%s", args, code, errs, e.logs.text())
	}
	return out
}

// withPIN queues the PIN for one key operation, runs the command and returns its result.
func (e *vwEnv) withPIN(pin string, args ...string) (int, string, string) {
	e.t.Helper()
	e.pin.Pin(pin)
	return e.run(args...)
}

func (e *vwEnv) dbFile() string { return e.paths.DBFile(e.cfg.ServerName(), e.email) }

func (e *vwEnv) onlyKeyPrompts() {
	e.t.Helper()
	for _, r := range e.pin.PinRequests() {
		if r.Prompt != vwPINPrompt {
			e.t.Fatalf("a dialogue with the prompt %q opened in passkey mode", r.Prompt)
		}
	}
}

func (e *vwEnv) hasDB() bool {
	e.t.Helper()
	ok, err := session.DBExists(e.paths.Cache)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func TestVaultwardenPasskeyFlow(t *testing.T) {
	requirePasskeyServer(t)
	acct := newVWAccount(t, vwPasskeyBase, vwEntries())
	key := softauthn.New(vwKeyConfig())
	acct.registerPasskey(t, key, true)
	e := newVWEnv(t, acct.Email, vwPasskeyBase, key, nil)

	// A login needs the PIN and one touch, no master password and no 2FA prompt.
	if code, _, errs := e.withPIN(vwKeyPIN, "login"); code != 0 {
		t.Fatalf("login: exit %d, stderr %q\nagent log:\n%s", code, errs, e.logs.text())
	}
	if n := len(e.pin.PinRequests()); n != 1 || len(e.pin.MessageRequests()) != 1 {
		t.Fatalf("login used %d PIN dialogues and %d touch messages", n, len(e.pin.MessageRequests()))
	}
	e.onlyKeyPrompts()
	if got := e.key.PINRetries(); got != 8 {
		t.Fatalf("PIN retries after login: %d", got)
	}

	list := e.must("list")
	for _, name := range []string{"plain-entry", "other-entry", "careful-entry"} {
		if !strings.Contains(list, name) {
			t.Errorf("list lacks %q: %q", name, list)
		}
	}
	if got := strings.TrimSpace(e.must("get", "plain-entry")); got != "plain-secret-7731" {
		t.Fatalf("get plain-entry: %q", got)
	}
	if got := strings.TrimSpace(e.must("get", "plain-entry", "--field", "username")); got != "plain-user" {
		t.Fatalf("get username: %q", got)
	}
	if n := len(e.pin.PinRequests()); n != 1 {
		t.Fatalf("a normal get asked for the key: %d dialogues", n)
	}

	// The db file holds no copy of the vault key that the master password opens.
	d, err := db.Load(e.dbFile())
	if err != nil {
		t.Fatal(err)
	}
	if d.UnlockMethod != "passkey" || d.ProtectedKey != nil || d.KDF != nil || d.RPID == "" || len(d.PRFOptions) != 1 {
		t.Fatalf("db shape: unlock_method %q, protected_key %v, kdf %v, rp_id %q, options %d", d.UnlockMethod, d.ProtectedKey, d.KDF, d.RPID, len(d.PRFOptions))
	}
	raw, err := os.ReadFile(e.dbFile())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{acct.Hash, "passkey-test-master-password", `"protected_key":"`, `"kdf":{`} {
		if strings.Contains(string(raw), m) {
			t.Errorf("the db file holds %.30q", m)
		}
	}

	// A local unlock asks for the key again.
	e.must("lock")
	if code, _, errs := e.run("get", "plain-entry"); code == 0 || errs == "" {
		t.Fatalf("get on a locked agent worked or had no error text (%d)", code)
	}
	before := len(e.pin.PinRequests())
	if code, _, errs := e.withPIN(vwKeyPIN, "unlock"); code != 0 {
		t.Fatalf("unlock: exit %d, stderr %q\nagent log:\n%s", code, errs, e.logs.text())
	}
	if n := len(e.pin.PinRequests()) - before; n != 1 {
		t.Fatalf("unlock used %d PIN dialogues", n)
	}

	// The reprompt entry needs the PIN and a touch again.
	before = len(e.pin.PinRequests())
	msgs := len(e.pin.MessageRequests())
	e.pin.Pin(vwKeyPIN)
	if got := strings.TrimSpace(e.must("get", "careful-entry")); got != "careful-secret-4419" {
		t.Fatalf("get careful-entry: %q", got)
	}
	if n := len(e.pin.PinRequests()) - before; n != 1 || len(e.pin.MessageRequests())-msgs != 1 {
		t.Fatalf("the reprompt used %d PIN dialogues and %d touch messages", n, len(e.pin.MessageRequests())-msgs)
	}
	if desc := e.pin.PinRequests()[before].Desc; !strings.Contains(desc, "careful-entry") {
		t.Errorf("the reprompt dialogue does not name the entry: %q", desc)
	}
	e.onlyKeyPrompts()

	// A wrong PIN uses one attempt of the key and gives a clear error.
	e.must("lock")
	before = len(e.pin.PinRequests())
	code, _, errs := e.withPIN("654321", "unlock")
	if code == 0 || !strings.Contains(errs, "wrong PIN, 7 attempts remain") {
		t.Fatalf("wrong PIN: exit %d, stderr %q", code, errs)
	}
	if n := len(e.pin.PinRequests()) - before; n != 1 {
		t.Fatalf("a wrong PIN gave %d dialogues", n)
	}
	if got := e.key.PINRetries(); got != 7 {
		t.Fatalf("PIN retries after a wrong PIN: %d", got)
	}
	if code, _, errs := e.withPIN(vwKeyPIN, "unlock"); code != 0 {
		t.Fatalf("unlock after a wrong PIN: exit %d, stderr %q", code, errs)
	}
	if got := e.key.PINRetries(); got != 8 {
		t.Fatalf("a right PIN does not reset the retries: %d", got)
	}

	// logout_timeout: the agent deletes the db, and the next command logs in again with the key.
	// The first use of the key ends the running session once, because no deadline exists yet.
	code, _, errs = e.run("config", "set", "logout_timeout", "60")
	if code != 0 || !strings.Contains(errs, "logout") {
		t.Fatalf("config set logout_timeout: exit %d, stderr %q", code, errs)
	}
	select {
	case <-e.done:
		e.cancel = nil
		e.start()
	case <-time.After(2 * time.Second):
	}
	e.pin.Pin(vwKeyPIN)
	e.must("unlock")
	if !e.hasDB() {
		t.Fatalf("no db after the login\nagent log:\n%s", e.logs.text())
	}
	e.clk.Advance(30 * time.Second)
	e.must("unlocked")
	e.clk.Advance(61 * time.Second)
	waitFor(t, func() bool { return !e.hasDB() }, "the logout after logout_timeout")
	if !strings.Contains(e.logs.text(), "logout timeout reached") {
		t.Fatalf("no logout log line:\n%s", e.logs.text())
	}
	if _, err := os.Stat(e.dbFile()); err == nil {
		t.Fatal("the db file exists after the logout")
	}
	if out := e.must("profiles", "list"); !strings.Contains(out, "logged out") {
		t.Fatalf("profiles list: %q", out)
	}
	before = len(e.pin.PinRequests())
	e.pin.Pin(vwKeyPIN)
	if got := strings.TrimSpace(e.must("get", "plain-entry")); got != "plain-secret-7731" {
		t.Fatalf("get after the logout: %q", got)
	}
	if n := len(e.pin.PinRequests()) - before; n != 1 || !e.hasDB() {
		t.Fatalf("the login after the logout used %d dialogues, db %v\nagent log:\n%s", n, e.hasDB(), e.logs.text())
	}
	e.onlyKeyPrompts()
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestVaultwardenPasskeyWithoutEncryption(t *testing.T) {
	requirePasskeyServer(t)
	acct := newVWAccount(t, vwPasskeyBase, vwEntries()[:1])
	key := softauthn.New(vwKeyConfig())
	acct.registerPasskey(t, key, false)
	e := newVWEnv(t, acct.Email, vwPasskeyBase, key, nil)
	code, _, errs := e.withPIN(vwKeyPIN, "login")
	if code == 0 || !strings.Contains(errs, `turn on "Use for vault encryption"`) {
		t.Fatalf("login: exit %d, stderr %q\nagent log:\n%s", code, errs, e.logs.text())
	}
	if e.hasDB() {
		t.Fatal("a db exists after the refused login")
	}
}

func TestVaultwardenOldServerHasNoPasskeyLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("starts agents")
	}
	if !vwAlive(vwOldBase) {
		t.Skipf("the Vaultwarden 1.37.5 server is not running at %s", vwOldBase)
	}
	key := softauthn.New(vwKeyConfig())
	e := newVWEnv(t, "nobody@example.com", vwOldBase, key, nil)
	code, _, errs := e.run("login")
	if code == 0 || !strings.Contains(errs, "the server does not support passkey login") {
		t.Fatalf("login: exit %d, stderr %q\nagent log:\n%s", code, errs, e.logs.text())
	}
	if n := len(e.pin.PinRequests()); n != 0 || key.Opens() != 0 {
		t.Fatalf("the agent used the key: %d dialogues, %d opens", n, key.Opens())
	}
}
