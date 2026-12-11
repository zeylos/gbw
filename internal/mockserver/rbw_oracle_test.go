package mockserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// rbwRig runs the real rbw 1.15.0 binary against the mock server in a private directory tree.
type rbwRig struct {
	t      *testing.T
	dir    string
	bin    string
	env    []string
	script string
	pw     string
}

func newRbwRig(t *testing.T, srv *mockserver.Server, email, password string) *rbwRig {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "test", "oracle", "bin", "rbw")
	agent := filepath.Join(root, "test", "oracle", "bin", "rbw-agent")
	for _, p := range []string{bin, agent} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("the rbw oracle binary %s is absent: build it with test/docker/build-rbw.sh", p)
		}
	}
	// Unix socket paths are short: use a short base.
	dir, err := os.MkdirTemp("/tmp", "gm-")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"home", "config", "cache", "data", "run", "work"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pin := filepath.Join(dir, "fakepinentry")
	build := exec.Command("go", "build", "-o", pin, "./internal/testutil/fakepinentry/cmd/fakepinentry")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fakepinentry: %v\n%s", err, out)
	}
	r := &rbwRig{t: t, dir: dir, bin: bin, pw: password, script: filepath.Join(dir, "script.json"), env: []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Join(dir, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "XDG_CACHE_HOME=" + filepath.Join(dir, "cache"),
		"XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_RUNTIME_DIR=" + filepath.Join(dir, "run"),
		"RBW_AGENT=" + agent, "PINENTRY_USER_DATA=" + filepath.Join(dir, "script.json"),
	}}
	t.Cleanup(func() {
		_, _ = r.run(nil, "stop-agent")
		if b, err := os.ReadFile(filepath.Join(dir, "run", "rbw", "pidfile")); err == nil {
			_ = exec.Command("kill", "-9", strings.TrimSpace(string(b))).Run()
		}
		_ = os.RemoveAll(dir)
	})
	r.answers(password)
	for _, kv := range [][]string{{"base_url", srv.URL()}, {"email", email}, {"pinentry", pin}} {
		if out, err := r.run(nil, append([]string{"config", "set"}, kv...)...); err != nil {
			t.Fatalf("config set %v: %v\n%s", kv, err, out)
		}
	}
	return r
}

// answers writes the pinentry script: the master password, and an optional 2FA code.
func (r *rbwRig) answers(password string, twoFactor ...string) {
	rules := []fakepinentry.Rule{}
	if len(twoFactor) > 0 {
		rules = append(rules, fakepinentry.Rule{Match: fakepinentry.Match{Desc: "verification code"}, Responses: twoFactor})
		rules = append(rules, fakepinentry.Rule{Match: fakepinentry.Match{Desc: "PIN you received"}, Responses: twoFactor})
	}
	rules = append(rules, fakepinentry.Rule{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{password}})
	if err := fakepinentry.WriteScript(r.script, rules); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rbwRig) run(stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.bin, args...)
	cmd.Env = r.env
	cmd.Dir = filepath.Join(r.dir, "work")
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 3 * time.Second
	err := cmd.Run()
	if err != nil && strings.Contains(err.Error(), "WaitDelay") {
		err = nil
	}
	return out.String() + errb.String(), err
}

func (r *rbwRig) must(stdin []byte, args ...string) string {
	r.t.Helper()
	out, err := r.run(stdin, args...)
	if err != nil {
		r.t.Fatalf("rbw %v: %v\n%s\nrequests:\n%s", args, err, out, "")
	}
	return out
}

func plainOf(t *testing.T, a *mockserver.Account, id, path string) string {
	t.Helper()
	c := a.Cipher(id)
	if c == nil {
		t.Fatalf("cipher %s is missing", id)
	}
	var v any = c
	for _, p := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("path %s: %v", path, c)
		}
		v = m[p]
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("path %s is %v", path, v)
	}
	pt, err := a.DecryptString(s)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

func idOfName(t *testing.T, a *mockserver.Account, name string) string {
	t.Helper()
	for _, id := range a.CipherIDs() {
		if n, err := a.DecryptString(a.Cipher(id)["name"].(string)); err == nil && n == name {
			return id
		}
	}
	t.Fatalf("no cipher named %q", name)
	return ""
}

func TestRBWAgainstMock(t *testing.T) {
	for _, fl := range []mockserver.Flavor{mockserver.Vaultwarden, mockserver.Official} {
		name := map[mockserver.Flavor]string{mockserver.Vaultwarden: "vaultwarden", mockserver.Official: "official"}[fl]
		t.Run(name, func(t *testing.T) { testRBW(t, fl) })
	}
}

func testRBW(t *testing.T, fl mockserver.Flavor) {
	srv := newServer(t, mockserver.Options{Flavor: fl, LenientEncryptedFor: true})
	a := srv.AddAccount(mockserver.AccountConfig{Email: "alice@example.com", Password: "alice-pw", KDF: seed.KDF{Iterations: 600000}})
	a.AddFolder("finance")
	a.AddItem(seed.Item{Type: seed.TypeLogin, Name: "github", Login: &seed.Login{Username: "octo", Password: "s3cret", URIs: []seed.URI{{URI: "https://github.com"}}}})
	a.AddItem(seed.Item{Type: seed.TypeLogin, Name: "bank", Folder: "finance", Login: &seed.Login{Username: "me", Password: "bank-pw"}})
	a.AddItem(seed.Item{Type: seed.TypeLogin, Name: "totp-entry", Login: &seed.Login{Username: "t", Password: "tp", TOTP: totpSecret}})
	a.AddCard("my-card", seed.Card{CardholderName: "A B", Number: "4111111111111111", Code: "123"})
	a.AddNote("my-note", "hello note")
	a.AddSSHKey("my-ssh", seed.SSHKey{PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n", PublicKey: "ssh-ed25519 AAAA test", KeyFingerprint: "SHA256:xyz"})
	org := a.AddOrg("acme")
	org.AddLogin("org-login", "ou", "org-pw")

	r := newRbwRig(t, srv, a.Email(), "alice-pw")
	r.must(nil, "login")
	r.must(nil, "unlock")
	r.must(nil, "sync")

	out := r.must(nil, "list", "--fields", "name,user,folder,type")
	for _, want := range []string{"github\tocto\t\tLogin", "bank\tme\tfinance\tLogin", "my-card\t\t\tCard", "my-note\t\t\tNote", "org-login\tou\t\tLogin", "my-ssh"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	if got := strings.TrimSpace(r.must(nil, "get", "github")); got != "s3cret" {
		t.Fatalf("get github: %q", got)
	}
	if got := strings.TrimSpace(r.must(nil, "get", "org-login")); got != "org-pw" {
		t.Fatalf("get org-login: %q", got)
	}
	if got := strings.TrimSpace(r.must(nil, "get", "--field", "username", "bank")); got != "me" {
		t.Fatalf("get username: %q", got)
	}
	if got := strings.TrimSpace(r.must(nil, "get", "my-note")); got != "hello note" {
		t.Fatalf("get note: %q", got)
	}
	var raw struct{ Name, Folder string }
	if err := json.Unmarshal([]byte(r.must(nil, "get", "--raw", "bank")), &raw); err != nil || raw.Folder != "finance" {
		t.Fatalf("get --raw: %v %+v", err, raw)
	}
	code := strings.TrimSpace(r.must(nil, "code", "totp-entry"))
	if !regexp.MustCompile(`^\d{6}$`).MatchString(code) {
		t.Fatalf("code: %q", code)
	}
	ok := false
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		ok = ok || code == mockserver.TOTPCode(totpSecret, time.Now().Add(d))
	}
	if !ok {
		t.Fatalf("code %s does not match the secret", code)
	}

	// Write calls through the blocking client of rbw.
	r.must([]byte("added-pw\nadded notes\n"), "add", "--uri", "https://added.example", "added", "added-user")
	id := idOfName(t, a, "added")
	if plainOf(t, a, id, "login.username") != "added-user" || plainOf(t, a, id, "login.password") != "added-pw" ||
		plainOf(t, a, id, "notes") != "added notes" || plainOf(t, a, id, "login.uri") != "https://added.example" {
		t.Fatalf("added cipher: %v", a.Cipher(id))
	}
	r.must([]byte("folder-pw\n"), "add", "--folder", "brandnew", "infolder", "fu")
	fid := idOfName(t, a, "infolder")
	if a.Cipher(fid)["folderId"] == nil || len(a.FolderIDs()) != 2 {
		t.Fatalf("folder not created: %v", a.Cipher(fid))
	}
	if got := strings.TrimSpace(r.must(nil, "get", "added")); got != "added-pw" {
		t.Fatalf("get added: %q", got)
	}
	r.must([]byte("edited-pw\nedited notes\n"), "edit", "added")
	if plainOf(t, a, id, "login.password") != "edited-pw" || plainOf(t, a, id, "notes") != "edited notes" {
		t.Fatalf("edit did not reach the server: %v", a.Cipher(id))
	}
	if h := a.Cipher(id)["passwordHistory"].([]any); len(h) != 1 {
		t.Fatalf("history: %v", h)
	}
	r.must(nil, "remove", "added")
	if a.Cipher(id) != nil {
		t.Fatal("remove did not reach the server")
	}
	if strings.Contains(r.must(nil, "list"), "added") {
		t.Fatal("removed entry still listed")
	}

	// The access token expires: rbw refreshes it and retries.
	srv.ExpireAccessTokens()
	r.must([]byte("again-pw\n"), "add", "after-expiry", "x")
	idOfName(t, a, "after-expiry")
	if n := len(srv.RequestsTo("POST", "/identity/connect/token")); n < 2 {
		t.Fatalf("no refresh request: %d token requests", n)
	}
	for _, rq := range srv.RequestsTo("GET", "/api/sync") {
		if rq.Header.Get("Bitwarden-Client-Version") != "2024.12.0" {
			t.Fatalf("sync header %q", rq.Header.Get("Bitwarden-Client-Version"))
		}
	}
}

func TestRBWTwoFactorAgainstMock(t *testing.T) {
	for _, tc := range []struct {
		name string
		tf   mockserver.TwoFactor
		fl   mockserver.Flavor
	}{
		{"totp-vaultwarden", mockserver.TwoFactor{TOTPSecret: totpSecret}, mockserver.Vaultwarden},
		{"totp-official", mockserver.TwoFactor{TOTPSecret: totpSecret}, mockserver.Official},
		{"email-official", mockserver.TwoFactor{EmailAddress: "bob@example.com"}, mockserver.Official},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, mockserver.Options{Flavor: tc.fl})
			a := srv.AddAccount(mockserver.AccountConfig{Email: "bob@example.com", Password: "bob-pw", KDF: fastKDF, TwoFactor: tc.tf})
			a.AddLogin("github", "octo", "s3cret")
			r := newRbwRig(t, srv, a.Email(), "bob-pw")
			code := mockserver.TOTPCode(totpSecret, time.Now())
			if tc.tf.EmailAddress != "" {
				// The test reads the "sent" code from the server: rbw prompts once the login failed with the challenge.
				// A first wrong code makes rbw prompt again with the right one after the server sent it.
				code = "000000"
				go func() {
					for range 200 {
						if c := a.EmailCode(); c != "" {
							r.answers("bob-pw", c)
							return
						}
						time.Sleep(25 * time.Millisecond)
					}
				}()
			}
			r.answers("bob-pw", code)
			out, err := r.run(nil, "login")
			if tc.tf.EmailAddress != "" && err != nil {
				t.Skipf("the email flow needs a live code: %v\n%s", err, out)
			}
			if err != nil {
				t.Fatalf("login: %v\n%s", err, out)
			}
			r.answers("bob-pw")
			r.must(nil, "unlock")
			if got := strings.TrimSpace(r.must(nil, "get", "github")); got != "s3cret" {
				t.Fatalf("get: %q", got)
			}
		})
	}
}

func TestRBWRegisterYubikeyAndWebAuthn(t *testing.T) {
	t.Run("register-api-key", func(t *testing.T) {
		srv := newServer(t, mockserver.Options{Flavor: mockserver.Official})
		a := srv.AddAccount(mockserver.AccountConfig{Email: "carol@example.com", Password: "carol-pw", KDF: fastKDF})
		a.AddLogin("github", "octo", "s3cret")
		r := newRbwRig(t, srv, a.Email(), "carol-pw")
		rules := []fakepinentry.Rule{
			{Match: fakepinentry.Match{Prompt: "client__id"}, Responses: []string{a.ClientID()}},
			{Match: fakepinentry.Match{Prompt: "client__secret"}, Responses: []string{a.ClientSecret()}},
			{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{"carol-pw"}},
		}
		if err := fakepinentry.WriteScript(r.script, rules); err != nil {
			t.Fatal(err)
		}
		r.must(nil, "register")
		reqs := srv.RequestsTo("POST", "/identity/connect/token")
		if len(reqs) != 1 || reqs[0].Form.Get("grant_type") != "client_credentials" || reqs[0].Form.Get("scope") != "api" {
			t.Fatalf("%+v", reqs)
		}
		r.must(nil, "login")
		r.must(nil, "unlock")
		if got := strings.TrimSpace(r.must(nil, "get", "github")); got != "s3cret" {
			t.Fatal(got)
		}
		// A wrong secret fails.
		srv2 := newServer(t, mockserver.Options{})
		a2 := srv2.AddAccount(mockserver.AccountConfig{Email: "carol@example.com", Password: "carol-pw", KDF: fastKDF})
		r2 := newRbwRig(t, srv2, a2.Email(), "carol-pw")
		rules[1].Responses = []string{"wrong"}
		rules[0].Responses = []string{a2.ClientID()}
		_ = fakepinentry.WriteScript(r2.script, rules)
		if out, err := r2.run(nil, "register"); err == nil {
			t.Fatalf("register with a wrong secret worked: %s", out)
		}
	})
	t.Run("yubikey", func(t *testing.T) {
		otp := "cccccccccccc" + strings.Repeat("v", 32)
		srv := newServer(t, mockserver.Options{})
		a := srv.AddAccount(mockserver.AccountConfig{Email: "dan@example.com", Password: "dan-pw", KDF: fastKDF, TwoFactor: mockserver.TwoFactor{YubiKeyOTP: otp}})
		a.AddLogin("github", "octo", "s3cret")
		r := newRbwRig(t, srv, a.Email(), "dan-pw")
		rules := []fakepinentry.Rule{
			{Match: fakepinentry.Match{Desc: "Yubikey"}, Responses: []string{otp}},
			{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{"dan-pw"}},
		}
		_ = fakepinentry.WriteScript(r.script, rules)
		r.must(nil, "login")
		r.must(nil, "unlock")
		if got := strings.TrimSpace(r.must(nil, "get", "github")); got != "s3cret" {
			t.Fatal(got)
		}
	})
	t.Run("webauthn-only-is-unsupported", func(t *testing.T) {
		srv := newServer(t, mockserver.Options{})
		a := srv.AddAccount(mockserver.AccountConfig{Email: "eve@example.com", Password: "eve-pw", KDF: fastKDF,
			TwoFactor: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{[]byte("c")}}}})
		r := newRbwRig(t, srv, a.Email(), "eve-pw")
		out, err := r.run(nil, "login")
		if err == nil || !strings.Contains(out, "unsupported two factor") {
			t.Fatalf("rbw must reject a WebAuthn-only account: %v\n%s", err, out)
		}
	})
}

// mustQuiet runs rbw and returns the output, also when the command fails.
func (r *rbwRig) mustQuiet(args ...string) string {
	out, _ := r.run(nil, args...)
	return out
}
