package config_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
)

func paths(t *testing.T) dirs.Paths {
	t.Helper()
	r := t.TempDir()
	return dirs.Paths{
		Config:  filepath.Join(r, "config"),
		Cache:   filepath.Join(r, "cache"),
		Data:    filepath.Join(r, "data"),
		Runtime: filepath.Join(r, "run"),
	}
}

func sp(s string) *string { return &s }

func TestDefaults(t *testing.T) {
	d := config.Default()
	if d.LockTimeout != 3600 || d.SyncInterval != 3600 || d.Pinentry != "pinentry" || d.ClipboardTimeout != 45 {
		t.Fatalf("defaults: %+v", d)
	}
	if d.Email != nil || len(d.TwoFactorOrder) != 0 || d.AllowInsecureHTTP || d.AllowWeakKDF || d.AllowLegacyTLSCurves || d.AllowTLS12 || d.SSHConfirm || d.AllowWeakSSHRSA {
		t.Fatalf("defaults: %+v", d)
	}
}

func TestShowFormat(t *testing.T) {
	c := config.Default()
	c.Email = sp("alice@example.com")
	c.BaseURLRaw = sp("https://s.example/<x>&")
	got, err := config.Show(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "email": "alice@example.com",
  "sso_id": null,
  "base_url": "https://s.example/<x>&",
  "identity_url": null,
  "ui_url": null,
  "notifications_url": null,
  "lock_timeout": 3600,
  "sync_interval": 3600,
  "pinentry": "pinentry",
  "client_cert_path": null,
  "clipboard_timeout": 45,
  "two_factor_order": [],
  "webauthn_origin": null,
  "allow_insecure_http": false,
  "allow_weak_kdf": false,
  "allow_legacy_tls_curves": false,
  "allow_tls12": false,
  "ssh_confirm": false,
  "allow_weak_ssh_rsa": false,
  "logout_timeout": 0,
  "unlock_method": "password"
}
`
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRBWConfigParsing(t *testing.T) {
	const real = `{"email":"bob@example.com","sso_id":null,"base_url":"https://vw.example.com/","identity_url":null,
"ui_url":null,"notifications_url":null,"lock_timeout":600,"sync_interval":0,"pinentry":"pinentry-curses",
"client_cert_path":"/etc/cert.pem","device_id":"11111111-2222-4333-8444-555555555555","future_key":{"a":[1,2]}}`
	c, w, err := config.Parse([]byte(real))
	if err != nil || len(w) != 0 {
		t.Fatal(err, w)
	}
	if *c.Email != "bob@example.com" || c.LockTimeout != 600 || c.SyncInterval != 0 || c.Pinentry != "pinentry-curses" ||
		*c.ClientCertPath != "/etc/cert.pem" || c.ClipboardTimeout != 45 {
		t.Fatalf("%+v", c)
	}
	out, _ := config.Show(c)
	if strings.Contains(string(out), "device_id") || strings.Contains(string(out), "future_key") {
		t.Fatalf("legacy or unknown key written:\n%s", out)
	}
}

func TestParseMinimalAndLockTimeoutZero(t *testing.T) {
	c, w, err := config.Parse([]byte(`{"lock_timeout":0}`))
	if err != nil || c.LockTimeout != 3600 || c.SyncInterval != 3600 || c.Pinentry != "pinentry" {
		t.Fatalf("%+v %v", c, err)
	}
	if !reflect.DeepEqual(w, []string{"lock_timeout must be greater than 0"}) {
		t.Fatalf("warnings %v", w)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{``, `{`, `[]`, `{"lock_timeout":-1}`, `{"lock_timeout":"x"}`, `{"email":5}`, `{"two_factor_order":"x"}`, strings.Repeat("[", 100000)} {
		if _, _, err := config.Parse([]byte(in)); err == nil {
			t.Errorf("%.20q: no error", in)
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	p := paths(t)
	if _, _, err := config.Load(p); !errors.Is(err, config.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	c, w, err := config.LoadOrDefault(p)
	if err != nil || len(w) != 0 || !reflect.DeepEqual(c, config.Default()) {
		t.Fatal(c, err)
	}
	c.Email = sp("a@b.c")
	c.TwoFactorOrder = []string{"yubikey", "email"}
	c.WebAuthnOriginRaw = sp("https://vault.example.com")
	c.AllowTLS12 = true
	c.ClipboardTimeout = 0
	if err := config.Save(p, c); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p.ConfigFile())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	got, _, err := config.Load(p)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip:\n%+v\n%+v\n%v", got, c, err)
	}
}

func TestLoadFailures(t *testing.T) {
	t.Run("corrupt", func(t *testing.T) {
		p := paths(t)
		_ = dirs.EnsurePrivateDir(p.Config)
		_ = os.WriteFile(p.ConfigFile(), []byte("{not json"), 0o600)
		if _, _, err := config.Load(p); err == nil || errors.Is(err, config.ErrNotFound) {
			t.Fatal(err)
		}
	})
	t.Run("oversize", func(t *testing.T) {
		p := paths(t)
		_ = dirs.EnsurePrivateDir(p.Config)
		_ = os.WriteFile(p.ConfigFile(), bytes.Repeat([]byte(" "), config.MaxFileSize+1), 0o600)
		if _, _, err := config.Load(p); !errors.Is(err, dirs.ErrTooLarge) {
			t.Fatal(err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		p := paths(t)
		_ = dirs.EnsurePrivateDir(p.Config)
		target := filepath.Join(t.TempDir(), "real.json")
		_ = os.WriteFile(target, []byte(`{"email":"x@y.z"}`), 0o600)
		if err := os.Symlink(target, p.ConfigFile()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := config.Load(p); !errors.Is(err, dirs.ErrSymlink) {
			t.Fatal(err)
		}
	})
}

func TestSetUnset(t *testing.T) {
	type tc struct {
		key, val string
		check    func(c config.Config) bool
		errText  string
		warning  string
	}
	cases := []tc{
		{key: "email", val: "a@b.c", check: func(c config.Config) bool { return *c.Email == "a@b.c" }},
		{key: "sso_id", val: "org", check: func(c config.Config) bool { return *c.SSOID == "org" }},
		{key: "base_url", val: "https://x", check: func(c config.Config) bool { return *c.BaseURLRaw == "https://x" }},
		{key: "identity_url", val: "https://i", check: func(c config.Config) bool { return *c.IdentityURLRaw == "https://i" }},
		{key: "ui_url", val: "https://u", check: func(c config.Config) bool { return *c.UIURLRaw == "https://u" }},
		{key: "notifications_url", val: "https://n", check: func(c config.Config) bool { return *c.NotificationsRaw == "https://n" }},
		{key: "client_cert_path", val: "/c.pem", check: func(c config.Config) bool { return *c.ClientCertPath == "/c.pem" }},
		{key: "pinentry", val: "pinentry-gtk", check: func(c config.Config) bool { return c.Pinentry == "pinentry-gtk" }},
		{key: "lock_timeout", val: "7200", check: func(c config.Config) bool { return c.LockTimeout == 7200 }},
		{key: "lock_timeout", val: "+5", check: func(c config.Config) bool { return c.LockTimeout == 5 }},
		{key: "lock_timeout", val: "0", check: func(c config.Config) bool { return c.LockTimeout == 3600 }, warning: "lock_timeout must be greater than 0"},
		{key: "lock_timeout", val: "abc", errText: "failed to parse value for lock_timeout: invalid digit found in string"},
		{key: "lock_timeout", val: "-1", errText: "failed to parse value for lock_timeout: invalid digit found in string"},
		{key: "lock_timeout", val: "", errText: "failed to parse value for lock_timeout: cannot parse integer from empty string"},
		{key: "lock_timeout", val: "99999999999999999999999", errText: "failed to parse value for lock_timeout: number too large to fit in target type"},
		{key: "sync_interval", val: "0", check: func(c config.Config) bool { return c.SyncInterval == 0 }},
		{key: "sync_interval", val: "600", check: func(c config.Config) bool { return c.SyncInterval == 600 }},
		{key: "sync_interval", val: "x", errText: "failed to parse value for sync_interval: invalid digit found in string"},
		{key: "clipboard_timeout", val: "0", check: func(c config.Config) bool { return c.ClipboardTimeout == 0 }},
		{key: "clipboard_timeout", val: "1.5", errText: "failed to parse value for clipboard_timeout: invalid digit found in string"},
		{key: "webauthn_origin", val: "https://w", check: func(c config.Config) bool { return *c.WebAuthnOriginRaw == "https://w" }},
		{key: "allow_insecure_http", val: "true", check: func(c config.Config) bool { return c.AllowInsecureHTTP }},
		{key: "allow_weak_kdf", val: "true", check: func(c config.Config) bool { return c.AllowWeakKDF }},
		{key: "allow_legacy_tls_curves", val: "true", check: func(c config.Config) bool { return c.AllowLegacyTLSCurves }},
		{key: "allow_tls12", val: "true", check: func(c config.Config) bool { return c.AllowTLS12 }},
		{key: "allow_tls12", val: "yes", errText: "invalid value for allow_tls12: must be true or false"},
		{key: "allow_tls12", val: "True", errText: "invalid value for allow_tls12: must be true or false"},
		{key: "ssh_confirm", val: "true", check: func(c config.Config) bool { return c.SSHConfirm }},
		{key: "ssh_confirm", val: "yes", errText: "invalid value for ssh_confirm: must be true or false"},
		{key: "allow_weak_ssh_rsa", val: "true", check: func(c config.Config) bool { return c.AllowWeakSSHRSA }},
		{key: "allow_weak_ssh_rsa", val: "1", errText: "invalid value for allow_weak_ssh_rsa: must be true or false"},
		{key: "lock_timeout", val: "86400", check: func(c config.Config) bool { return c.LockTimeout == 86400 }},
		{key: "lock_timeout", val: "86401", check: func(c config.Config) bool { return c.LockTimeout == 86401 }, warning: config.LockTimeoutLongWarning},
		{key: "two_factor_order", val: "yubikey,email", check: func(c config.Config) bool {
			return reflect.DeepEqual(c.TwoFactorOrder, []string{"yubikey", "email"})
		}},
		{key: "two_factor_order", val: " webauthn , authenticator", check: func(c config.Config) bool {
			return reflect.DeepEqual(c.TwoFactorOrder, []string{"webauthn", "authenticator"})
		}},
		{key: "two_factor_order", val: "", check: func(c config.Config) bool { return len(c.TwoFactorOrder) == 0 }},
		{key: "two_factor_order", val: "sms", errText: `invalid two_factor_order entry "sms": must be one of webauthn, authenticator, yubikey, email`},
		{key: "two_factor_order", val: "email,email", errText: `invalid two_factor_order: "email" is listed twice`},
		{key: "two_factor_order", val: "email,", errText: `invalid two_factor_order entry "": must be one of webauthn, authenticator, yubikey, email`},
		{key: "bogus", val: "x", errText: "invalid config key: bogus"},
		{key: "device_id", val: "x", errText: "invalid config key: device_id"},
		{key: "", val: "x", errText: "invalid config key: "},
	}
	for _, c := range cases {
		t.Run(c.key+"="+c.val, func(t *testing.T) {
			cfg := config.Default()
			w, err := config.Set(&cfg, c.key, c.val)
			if c.errText != "" {
				if err == nil || err.Error() != c.errText {
					t.Fatalf("error %v, want %q", err, c.errText)
				}
				if !reflect.DeepEqual(cfg, config.Default()) {
					t.Fatal("config changed on error")
				}
				return
			}
			if err != nil || w != c.warning {
				t.Fatalf("err %v warning %q", err, w)
			}
			if !c.check(cfg) {
				t.Fatalf("check failed: %+v", cfg)
			}
		})
	}
}

func TestLockTimeoutLongWarningText(t *testing.T) {
	if config.LockTimeoutLongWarning != "lock_timeout is more than 24 hours: the vault keys stay in memory for a long time" {
		t.Fatal(config.LockTimeoutLongWarning)
	}
}

func TestSSHKeysUnsetAndPersist(t *testing.T) {
	c := config.Default()
	for _, k := range []string{"ssh_confirm", "allow_weak_ssh_rsa"} {
		if _, err := config.Set(&c, k, "true"); err != nil {
			t.Fatal(err)
		}
	}
	p := paths(t)
	if err := config.Save(p, c); err != nil {
		t.Fatal(err)
	}
	got, _, err := config.Load(p)
	if err != nil || !got.SSHConfirm || !got.AllowWeakSSHRSA {
		t.Fatalf("%+v %v", got, err)
	}
	for _, k := range []string{"ssh_confirm", "allow_weak_ssh_rsa"} {
		if err := config.Unset(&got, k); err != nil {
			t.Fatal(err)
		}
	}
	if got.SSHConfirm || got.AllowWeakSSHRSA {
		t.Fatalf("%+v", got)
	}
}

func TestSetZeroKeepsOldValue(t *testing.T) {
	c := config.Default()
	c.LockTimeout = 99
	if w, err := config.Set(&c, "lock_timeout", "0"); err != nil || w == "" || c.LockTimeout != 99 {
		t.Fatal(w, err, c.LockTimeout)
	}
}

func TestEveryKeyHasSetAndUnset(t *testing.T) {
	for _, k := range config.Keys() {
		v := "true"
		switch k {
		case "lock_timeout", "sync_interval", "clipboard_timeout", "logout_timeout":
			v = "7"
		case "unlock_method":
			v = "passkey"
		case "two_factor_order":
			v = "email"
		case "email", "sso_id", "base_url", "identity_url", "ui_url", "notifications_url", "client_cert_path", "pinentry", "webauthn_origin":
			v = "x"
		}
		c := config.Default()
		if _, err := config.Set(&c, k, v); err != nil {
			t.Errorf("Set %s: %v", k, err)
		}
		if reflect.DeepEqual(c, config.Default()) {
			t.Errorf("Set %s changed nothing", k)
		}
		if err := config.Unset(&c, k); err != nil {
			t.Errorf("Unset %s: %v", k, err)
		}
		if !reflect.DeepEqual(c, config.Default()) {
			t.Errorf("Unset %s did not reset: %+v", k, c)
		}
	}
	c := config.Default()
	if err := config.Unset(&c, "bogus"); err == nil || err.Error() != "invalid config key: bogus" {
		t.Fatal(err)
	}
	k := config.Keys()
	k[0] = "changed"
	if config.Keys()[0] == "changed" {
		t.Fatal("Keys shares its slice")
	}
}

func TestUnsetSyncIntervalDeviation(t *testing.T) {
	c := config.Default()
	_, _ = config.Set(&c, "sync_interval", "10")
	if err := config.Unset(&c, "sync_interval"); err != nil || c.SyncInterval != 3600 {
		t.Fatal(err, c.SyncInterval)
	}
}

func TestURLDerivation(t *testing.T) {
	type urls struct{ api, id, ui, notif string }
	cases := []struct {
		name string
		mod  func(c *config.Config)
		want urls
		srv  string
	}{
		{"unset", func(c *config.Config) {}, urls{"https://api.bitwarden.com", "https://identity.bitwarden.com", "https://vault.bitwarden.com", "https://notifications.bitwarden.com"}, "default"},
		{"eu", func(c *config.Config) { c.BaseURLRaw = sp("https://api.bitwarden.eu") }, urls{"https://api.bitwarden.eu", "https://identity.bitwarden.eu", "https://vault.bitwarden.eu", "https://notifications.bitwarden.eu"}, "https://api.bitwarden.eu"},
		{"eu slash", func(c *config.Config) { c.BaseURLRaw = sp("https://api.bitwarden.eu//") }, urls{"https://api.bitwarden.eu", "https://identity.bitwarden.eu", "https://vault.bitwarden.eu", "https://notifications.bitwarden.eu"}, "https://api.bitwarden.eu//"},
		{"self hosted", func(c *config.Config) { c.BaseURLRaw = sp("https://vw.example.com") }, urls{"https://vw.example.com/api", "https://vw.example.com/identity", "https://vw.example.com", "https://vw.example.com/notifications"}, "https://vw.example.com"},
		{"self hosted slash", func(c *config.Config) { c.BaseURLRaw = sp("https://vw.example.com/") }, urls{"https://vw.example.com/api", "https://vw.example.com/identity", "https://vw.example.com", "https://vw.example.com/notifications"}, "https://vw.example.com/"},
		{"com is not special", func(c *config.Config) { c.BaseURLRaw = sp("https://bitwarden.com") }, urls{"https://bitwarden.com/api", "https://bitwarden.com/identity", "https://bitwarden.com", "https://bitwarden.com/notifications"}, "https://bitwarden.com"},
		{"overrides verbatim", func(c *config.Config) {
			c.BaseURLRaw = sp("https://vw.example.com/")
			c.IdentityURLRaw, c.UIURLRaw, c.NotificationsRaw = sp("https://i.example.com/"), sp("https://u.example.com/"), sp("https://n.example.com/")
		}, urls{"https://vw.example.com/api", "https://i.example.com/", "https://u.example.com/", "https://n.example.com/"}, "https://vw.example.com/"},
		{"overrides without base", func(c *config.Config) { c.IdentityURLRaw = sp("https://i.example.com") }, urls{"https://api.bitwarden.com", "https://i.example.com", "https://vault.bitwarden.com", "https://notifications.bitwarden.com"}, "default"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Default()
			tc.mod(&c)
			got := urls{c.BaseURL(), c.IdentityURL(), c.UIURL(), c.NotificationsURL()}
			if got != tc.want || c.ServerName() != tc.srv {
				t.Fatalf("got %+v %q", got, c.ServerName())
			}
		})
	}
}

func TestWebAuthnOrigin(t *testing.T) {
	c := config.Default()
	if got := c.WebAuthnOrigin(); got != "https://vault.bitwarden.com" {
		t.Fatal(got)
	}
	c.BaseURLRaw = sp("https://vw.example.com:8443/sub/")
	if got := c.WebAuthnOrigin(); got != "https://vw.example.com:8443" {
		t.Fatal(got)
	}
	c.UIURLRaw = sp("https://ui.example.com/app")
	if got := c.WebAuthnOrigin(); got != "https://ui.example.com" {
		t.Fatal(got)
	}
	c.WebAuthnOriginRaw = sp("https://other.example.com")
	if got := c.WebAuthnOrigin(); got != "https://other.example.com" {
		t.Fatal(got)
	}
	c = config.Default()
	c.UIURLRaw = sp("not a url")
	if got := c.WebAuthnOrigin(); got != "" {
		t.Fatal(got)
	}
}

func TestValidate(t *testing.T) {
	ok := func() config.Config { c := config.Default(); c.Email = sp("a@b.c"); return c }
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	noEmail := config.Default()
	err := noEmail.Validate()
	if !errors.Is(err, config.ErrNoEmail) || !strings.Contains(err.Error(), "gbw config set email <email>") || strings.Contains(err.Error(), "rbw") {
		t.Fatal(err)
	}
	empty := ok()
	empty.Email = sp("")
	if !errors.Is(empty.Validate(), config.ErrNoEmail) {
		t.Fatal("empty email")
	}

	urlCases := []struct {
		url     string
		insec   bool
		wantErr error
	}{
		{"https://example.com", false, nil},
		{"HTTPS://example.com/path", false, nil},
		{"http://localhost:8000", false, nil},
		{"http://LOCALHOST", false, nil},
		{"http://127.0.0.1", false, nil},
		{"http://127.9.9.9", false, nil},
		{"http://[::1]:8000", false, nil},
		{"http://example.com", false, config.ErrInsecureURL},
		{"http://example.com", true, nil},
		{"http://localhost.evil.com", false, config.ErrInsecureURL},
		{"http://127.0.0.1.evil.com", false, config.ErrInsecureURL},
		{"http://0.0.0.0", false, config.ErrInsecureURL},
		{"http://[::ffff:127.0.0.1]", false, config.ErrInsecureURL},
		{"http://[::1%25eth0]", false, config.ErrInsecureURL},
		{"http://localhost@evil.com", false, config.ErrInvalidURL},
		{"ftp://x", false, config.ErrInvalidURL},
		{"ftp://x", true, config.ErrInvalidURL},
		{"https://user:pw@host", false, config.ErrInvalidURL},
		{"http://user@localhost", true, config.ErrInvalidURL},
		{"https://", false, config.ErrInvalidURL},
		{"http://", true, config.ErrInvalidURL},
		{"", false, config.ErrInvalidURL},
		{"vault.example.com", false, config.ErrInvalidURL},
		{"https://exa mple.com", false, config.ErrInvalidURL},
		{"%zz", false, config.ErrInvalidURL},
	}
	for _, key := range []string{"base_url", "identity_url", "ui_url", "notifications_url"} {
		for _, tc := range urlCases {
			c := ok()
			c.AllowInsecureHTTP = tc.insec
			if _, err := config.Set(&c, key, tc.url); err != nil {
				t.Fatal(err)
			}
			err := c.Validate()
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Errorf("%s=%q insecure=%v: %v, want %v", key, tc.url, tc.insec, err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%q: error does not name the key: %v", key, tc.url, err)
			}
			if errors.Is(err, config.ErrInsecureURL) && !strings.Contains(err.Error(), "allow_insecure_http") {
				t.Errorf("error does not name the override: %v", err)
			}
		}
	}

	c := ok()
	c.BaseURLRaw = sp("https://user:secret@host")
	if err := c.Validate(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("password leaked: %v", err)
	}
	c = ok()
	c.ClientCertPath = sp("rel/cert.pem")
	if err := c.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatal(err)
	}
	c.ClientCertPath = sp("/abs/cert.pem")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c = ok()
	c.TwoFactorOrder = []string{"sms"}
	if err := c.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatal(err)
	}
	c = config.Default()
	c.BaseURLRaw = sp("http://example.com")
	is := c.Issues()
	if len(is) != 2 || is[0].Key != "email" || is[1].Key != "base_url" {
		t.Fatalf("%+v", is)
	}
}

func TestDeviceID(t *testing.T) {
	p := paths(t)
	id, err := config.DeviceID(p)
	if err != nil {
		t.Fatal(err)
	}
	if !config.IsUUID(id) || id != strings.ToLower(id) || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
		t.Fatalf("bad uuid %q", id)
	}
	st, err := os.Stat(p.DeviceIDFile())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	again, err := config.DeviceID(p)
	if err != nil || again != id {
		t.Fatal(again, err)
	}
	if err := os.WriteFile(p.DeviceIDFile(), []byte(" "+id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := config.DeviceID(p); err != nil || got != id {
		t.Fatal(got, err)
	}
	other := paths(t)
	if id2, _ := config.DeviceID(other); id2 == id {
		t.Fatal("two profiles share an id")
	}
	for _, bad := range []string{"", "not-a-uuid", id + "x", strings.Repeat("a", 5000), "../../etc/passwd"} {
		if err := os.WriteFile(p.DeviceIDFile(), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.DeviceID(p); err == nil {
			t.Errorf("%.20q accepted", bad)
		}
	}
}

func TestUUIDGenerator(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		u, err := config.NewUUID()
		if err != nil || !config.IsUUID(u) || seen[u] {
			t.Fatal(u, err)
		}
		seen[u] = true
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"email":"a","lock_timeout":0}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, _, err := config.Parse(b)
		if err == nil {
			_ = c.Validate()
			_, _ = config.Show(c)
			_ = c.WebAuthnOrigin()
		}
	})
}

func TestLogoutTimeoutSetAndNotice(t *testing.T) {
	c := config.Default()
	w, err := config.Set(&c, "logout_timeout", "600")
	if err != nil || w != config.LogoutTimeoutNotice || c.LogoutTimeout != 600 {
		t.Fatal(w, err, c.LogoutTimeout)
	}
	if w, err := config.Set(&c, "logout_timeout", "0"); err != nil || w != "" || c.LogoutTimeout != 0 {
		t.Fatal(w, err, c.LogoutTimeout)
	}
	if _, err := config.Set(&c, "logout_timeout", "-1"); err == nil {
		t.Fatal("negative value accepted")
	}
	c.LogoutTimeout = 5
	if err := config.Unset(&c, "logout_timeout"); err != nil || c.LogoutTimeout != 0 {
		t.Fatal(err, c.LogoutTimeout)
	}
}

func TestUnlockMethodSetParseAccessor(t *testing.T) {
	c := config.Default()
	if c.UnlockMethod() != config.UnlockPassword {
		t.Fatal(c.UnlockMethod())
	}
	if _, err := config.Set(&c, "unlock_method", "fingerprint"); !errors.Is(err, config.ErrUnlockMethod) {
		t.Fatal(err)
	}
	if _, err := config.Set(&c, "unlock_method", "passkey"); err != nil || c.UnlockMethod() != config.UnlockPasskey {
		t.Fatal(err)
	}
	if err := config.Unset(&c, "unlock_method"); err != nil || c.UnlockMethod() != config.UnlockPassword {
		t.Fatal(err)
	}
	for _, in := range []string{`{"unlock_method":"x"}`, `{"unlock_method":""}`, `{"unlock_method":"PASSKEY"}`} {
		got, w, err := config.Parse([]byte(in))
		if err != nil || len(w) != 0 {
			t.Fatalf("%s: %v %v", in, w, err)
		}
		got.Email = sp("a@b.c")
		if err := got.Validate(); !errors.Is(err, config.ErrUnlockMethod) {
			t.Fatalf("%s: the bad value is not a config error: %v", in, err)
		}
	}
	got, w, err := config.Parse([]byte(`{"unlock_method":"passkey","logout_timeout":30}`))
	if err != nil || len(w) != 0 || got.UnlockMethod() != config.UnlockPasskey || got.LogoutTimeout != 30 {
		t.Fatal(got, w, err)
	}
	if _, _, err := config.Parse([]byte(`{"unlock_method":5}`)); err == nil {
		t.Fatal("wrong type accepted")
	}
}

func TestPasskeyWithSSOIDIsConfigError(t *testing.T) {
	c := config.Default()
	c.Email = sp("a@b.c")
	c.SSOID = sp("org")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.UnlockMethodRaw = config.UnlockPasskey
	if err := c.Validate(); !errors.Is(err, config.ErrPasskeySSO) {
		t.Fatal(err)
	}
	c.SSOID = sp("")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
