package importrbw_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/importrbw"
)

const (
	uuidA = "11111111-2222-4333-8444-555555555555"
	uuidB = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

type env struct{ cfg, data string }

func setup(t *testing.T) env {
	t.Helper()
	root := t.TempDir()
	e := env{cfg: filepath.Join(root, "config"), data: filepath.Join(root, "data")}
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("XDG_CONFIG_HOME", e.cfg)
	t.Setenv("XDG_DATA_HOME", e.data)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))
	for _, d := range []string{e.cfg, e.data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e env) rbw(t *testing.T, dir, cfgJSON, deviceID string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(e.cfg, dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.cfg, dir, "config.json"), []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if deviceID != "" {
		_ = os.MkdirAll(filepath.Join(e.data, dir), 0o755)
		_ = os.WriteFile(filepath.Join(e.data, dir, "device_id"), []byte(deviceID), 0o644)
	}
}

const sampleCfg = `{"email":"alice@example.com","sso_id":"org","base_url":"https://vw.example.com","identity_url":null,
"ui_url":null,"notifications_url":null,"lock_timeout":600,"sync_interval":0,"pinentry":"pinentry-curses","client_cert_path":"/c.pem"}`

func snapshot(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, r := range roots {
		_ = filepath.WalkDir(r, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			info, _ := d.Info()
			content := ""
			if info.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				content = string(b)
			}
			out[p] = info.Mode().String() + "|" + content
			return nil
		})
	}
	return out
}

func equalSnap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestDiscover(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, uuidA)
	e.rbw(t, "rbw-work", sampleCfg, "")
	e.rbw(t, "rbw-my work", sampleCfg, uuidB)
	e.rbw(t, "rbw-", sampleCfg, "")
	e.rbw(t, "rbwx", sampleCfg, "")
	e.rbw(t, "other", sampleCfg, "")
	_ = os.MkdirAll(filepath.Join(e.cfg, "rbw-empty"), 0o755)
	_ = os.WriteFile(filepath.Join(e.cfg, "rbw-file"), []byte("x"), 0o600)
	_ = os.Symlink(filepath.Join(e.cfg, "rbw"), filepath.Join(e.cfg, "rbw-link"))
	_ = os.MkdirAll(filepath.Join(e.cfg, "rbw-nocfg", "config.json"), 0o755)
	_ = os.MkdirAll(filepath.Join(e.cfg, "gbw"), 0o755)

	got, err := importrbw.Discover()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	by := map[string]importrbw.Source{}
	for _, s := range got {
		by[s.RBWProfile] = s
	}
	if s := by[""]; s.DefaultTarget != "default" || s.NeedsRename || s.DeviceIDPath != filepath.Join(e.data, "rbw", "device_id") || s.ConfigPath != filepath.Join(e.cfg, "rbw", "config.json") {
		t.Fatalf("%+v", s)
	}
	if s := by["work"]; s.DefaultTarget != "work" || s.NeedsRename || s.DeviceIDPath != "" {
		t.Fatalf("%+v", s)
	}
	if s := by["my work"]; s.DefaultTarget != "my_work" || !s.NeedsRename || dirs.ValidateProfileName(s.DefaultTarget) != nil {
		t.Fatalf("%+v", s)
	}
}

func TestDiscoverNoRoot(t *testing.T) {
	setup(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "missing"))
	got, err := importrbw.Discover()
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"work": "work", "my work": "my_work", "a/b": "a_b", "é": "_", "": "imported",
		strings.Repeat("a", 100): strings.Repeat("a", 64), "..": "__", "a\nb": "a_b",
	} {
		got := importrbw.Sanitize(in)
		if got != want || dirs.ValidateProfileName(got) != nil {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func discoverOne(t *testing.T, profile string) importrbw.Source {
	t.Helper()
	got, err := importrbw.Discover()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range got {
		if s.RBWProfile == profile {
			return s
		}
	}
	t.Fatalf("profile %q not found", profile)
	return importrbw.Source{}
}

func TestImportHappyPath(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw-work", sampleCfg, uuidA+"\n")
	before := snapshot(t, e.cfg+"/rbw-work", e.data+"/rbw-work")
	src := discoverOne(t, "work")
	rep, err := importrbw.Import(src, src.DefaultTarget, importrbw.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], `pinentry is "pinentry-curses"`) || rep.Target != "work" {
		t.Fatalf("%+v", rep)
	}
	p, _ := dirs.ForProfile("work")
	c, _, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Email != "alice@example.com" || *c.SSOID != "org" || *c.BaseURLRaw != "https://vw.example.com" || c.LockTimeout != 600 ||
		c.SyncInterval != 0 || c.Pinentry != "pinentry-curses" || *c.ClientCertPath != "/c.pem" || c.ClipboardTimeout != 45 {
		t.Fatalf("%+v", c)
	}
	if id, err := config.DeviceID(p); err != nil || id != uuidA {
		t.Fatal(id, err)
	}
	for _, f := range []string{p.ConfigFile(), p.DeviceIDFile()} {
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatal(f, st, err)
		}
	}
	if !equalSnap(before, snapshot(t, e.cfg+"/rbw-work", e.data+"/rbw-work")) {
		t.Fatal("the rbw directories changed")
	}
	if _, err := os.Stat(filepath.Join(p.Cache)); err == nil {
		t.Fatal("import must not create a db directory")
	}
}

func TestImportDoesNotCopyGBWKeysOrDB(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", `{"email":"a@b.c","allow_weak_kdf":true,"allow_insecure_http":true,"allow_tls12":true,"ssh_confirm":true,"allow_weak_ssh_rsa":true,"clipboard_timeout":0,"two_factor_order":["email"],"webauthn_origin":"https://x"}`, uuidA)
	cache := filepath.Join(os.Getenv("XDG_CACHE_HOME"), "rbw")
	_ = os.MkdirAll(cache, 0o700)
	_ = os.WriteFile(filepath.Join(cache, "default:a@b.c.json"), []byte(`{"access_token":"secret"}`), 0o600)
	src := discoverOne(t, "")
	if _, err := importrbw.Import(src, "default", importrbw.Options{}); err != nil {
		t.Fatal(err)
	}
	p, _ := dirs.ForProfile("default")
	c, _, _ := config.Load(p)
	if c.AllowWeakKDF || c.AllowInsecureHTTP || c.AllowTLS12 || c.SSHConfirm || c.AllowWeakSSHRSA || c.ClipboardTimeout != 45 || len(c.TwoFactorOrder) != 0 || c.WebAuthnOriginRaw != nil {
		t.Fatalf("gbw keys copied: %+v", c)
	}
	if _, err := os.Stat(p.Cache); err == nil {
		t.Fatal("cache dir created")
	}
}

func TestImportLegacyDeviceID(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", `{"email":"a@b.c","device_id":"`+uuidB+`"}`, "")
	src := discoverOne(t, "")
	rep, err := importrbw.Import(src, "default", importrbw.Options{})
	if err != nil || len(rep.Warnings) != 0 {
		t.Fatal(rep, err)
	}
	p, _ := dirs.ForProfile("default")
	if id, _ := config.DeviceID(p); id != uuidB {
		t.Fatal(id)
	}
	if b, _ := os.ReadFile(p.ConfigFile()); strings.Contains(string(b), "device_id") {
		t.Fatal("legacy key written")
	}
}

func TestImportDeviceIDFileWinsOverLegacy(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", `{"email":"a@b.c","device_id":"`+uuidB+`"}`, uuidA)
	src := discoverOne(t, "")
	if _, err := importrbw.Import(src, "default", importrbw.Options{}); err != nil {
		t.Fatal(err)
	}
	p, _ := dirs.ForProfile("default")
	if id, _ := config.DeviceID(p); id != uuidA {
		t.Fatal(id)
	}
}

func TestImportBadDeviceID(t *testing.T) {
	for name, tc := range map[string]struct{ file, cfg string }{
		"bad file":            {"not-a-uuid", `{"email":"a@b.c"}`},
		"bad legacy":          {"", `{"email":"a@b.c","device_id":"zzz"}`},
		"no id":               {"", `{"email":"a@b.c"}`},
		"bad file, legacy ok": {"junk", `{"email":"a@b.c","device_id":"` + uuidB + `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.rbw(t, "rbw", tc.cfg, tc.file)
			src := discoverOne(t, "")
			rep, err := importrbw.Import(src, "default", importrbw.Options{})
			if err != nil || len(rep.Warnings) == 0 {
				t.Fatal(rep, err)
			}
			p, _ := dirs.ForProfile("default")
			id, err := config.DeviceID(p)
			if err != nil {
				t.Fatal(err)
			}
			if name == "bad file, legacy ok" {
				if id != uuidB {
					t.Fatal(id)
				}
			} else if id == "" || id == "not-a-uuid" || id == "zzz" {
				t.Fatal(id)
			}
		})
	}
}

func TestImportExistingTarget(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, uuidA)
	p, _ := dirs.ForProfile("default")
	mine := config.Default()
	mine.Email = new(string)
	*mine.Email = "mine@example.com"
	if err := config.Save(p, mine); err != nil {
		t.Fatal(err)
	}
	id, _ := config.DeviceID(p)
	src := discoverOne(t, "")

	if _, err := importrbw.Import(src, "default", importrbw.Options{}); !errors.Is(err, importrbw.ErrTargetExists) {
		t.Fatal(err)
	}
	if c, _, _ := config.Load(p); *c.Email != "mine@example.com" {
		t.Fatal("existing config overwritten")
	}
	if got, _ := config.DeviceID(p); got != id {
		t.Fatal("existing device id overwritten")
	}

	rep, err := importrbw.Import(src, "default", importrbw.Options{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if c, _, _ := config.Load(p); *c.Email != "alice@example.com" {
		t.Fatal("force did not replace")
	}
	if got, _ := config.DeviceID(p); got != uuidA || rep.DeviceIDWritten == "" {
		t.Fatal(got)
	}
}

func TestImportKeepsExistingDeviceIDWithoutForce(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, uuidA)
	p, _ := dirs.ForProfile("default")
	id, _ := config.DeviceID(p)
	rep, err := importrbw.Import(discoverOne(t, ""), "default", importrbw.Options{})
	if err != nil || len(rep.Warnings) != 2 || !strings.Contains(rep.Warnings[1], "device id") || rep.DeviceIDWritten != "" {
		t.Fatal(rep, err)
	}
	if got, _ := config.DeviceID(p); got != id {
		t.Fatal("device id overwritten")
	}
}

func TestImportInsecureURLWarning(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", `{"email":"a@b.c","base_url":"http://vault.example.com","identity_url":"http://localhost:8000/identity"}`, uuidA)
	rep, err := importrbw.Import(discoverOne(t, ""), "default", importrbw.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "base_url") || !strings.Contains(rep.Warnings[0], "allow_insecure_http") {
		t.Fatalf("%v", rep.Warnings)
	}
	p, _ := dirs.ForProfile("default")
	c, _, _ := config.Load(p)
	if *c.BaseURLRaw != "http://vault.example.com" || c.AllowInsecureHTTP {
		t.Fatalf("%+v", c)
	}
}

func TestImportWarnsNoEmailAndZeroLockTimeout(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", `{"lock_timeout":0}`, uuidA)
	rep, err := importrbw.Import(discoverOne(t, ""), "default", importrbw.Options{})
	if err != nil || len(rep.Warnings) != 2 {
		t.Fatal(rep, err)
	}
}

func TestImportRefusals(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, uuidA)
	src := discoverOne(t, "")

	if _, err := importrbw.Import(src, "bad name", importrbw.Options{}); !errors.Is(err, dirs.ErrProfileName) {
		t.Fatal(err)
	}
	if _, err := importrbw.Import(src, "../x", importrbw.Options{}); !errors.Is(err, dirs.ErrProfileName) {
		t.Fatal(err)
	}

	real := filepath.Join(t.TempDir(), "real.json")
	_ = os.WriteFile(real, []byte(sampleCfg), 0o600)
	link := src
	link.ConfigPath = filepath.Join(t.TempDir(), "link.json")
	_ = os.Symlink(real, link.ConfigPath)
	if _, err := importrbw.Import(link, "default", importrbw.Options{}); !errors.Is(err, dirs.ErrSymlink) {
		t.Fatal(err)
	}

	big := src
	big.ConfigPath = filepath.Join(t.TempDir(), "big.json")
	_ = os.WriteFile(big.ConfigPath, []byte(strings.Repeat(" ", 1<<20+1)), 0o600)
	if _, err := importrbw.Import(big, "default", importrbw.Options{}); !errors.Is(err, dirs.ErrTooLarge) {
		t.Fatal(err)
	}

	bad := src
	bad.ConfigPath = filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad.ConfigPath, []byte("{oops"), 0o600)
	if _, err := importrbw.Import(bad, "default", importrbw.Options{}); err == nil {
		t.Fatal("corrupt config accepted")
	}

	dirSrc := src
	dirSrc.ConfigPath = t.TempDir()
	if _, err := importrbw.Import(dirSrc, "default", importrbw.Options{}); err == nil {
		t.Fatal("directory accepted")
	}

	// Nothing was written for any refusal.
	p, _ := dirs.ForProfile("default")
	if _, err := os.Stat(p.ConfigFile()); err == nil {
		t.Fatal("a refused import wrote a config")
	}
}

func TestImportSymlinkedDeviceID(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, "")
	real := filepath.Join(t.TempDir(), "id")
	_ = os.WriteFile(real, []byte(uuidA), 0o600)
	_ = os.MkdirAll(filepath.Join(e.data, "rbw"), 0o755)
	_ = os.Symlink(real, filepath.Join(e.data, "rbw", "device_id"))
	// Discover skips a symlinked device id file.
	src := discoverOne(t, "")
	if src.DeviceIDPath != "" {
		t.Fatal("symlinked device id discovered")
	}
	src.DeviceIDPath = filepath.Join(e.data, "rbw", "device_id")
	rep, err := importrbw.Import(src, "default", importrbw.Options{})
	if err != nil || len(rep.Warnings) == 0 || rep.DeviceIDWritten != "" {
		t.Fatal(rep, err)
	}
}

func TestNothingWrittenUnderRBW(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw", sampleCfg, uuidA)
	e.rbw(t, "rbw-work", `{"email":"x@y.z","base_url":"http://bad.example"}`, "junk")
	before := snapshot(t, e.cfg+"/rbw", e.cfg+"/rbw-work", e.data+"/rbw", e.data+"/rbw-work")
	for _, s := range []importrbw.Source{discoverOne(t, ""), discoverOne(t, "work")} {
		if _, err := importrbw.Import(s, s.DefaultTarget, importrbw.Options{}); err != nil {
			t.Fatal(err)
		}
		if _, err := importrbw.Import(s, s.DefaultTarget, importrbw.Options{Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	if !equalSnap(before, snapshot(t, e.cfg+"/rbw", e.cfg+"/rbw-work", e.data+"/rbw", e.data+"/rbw-work")) {
		t.Fatal("rbw directories changed")
	}
}

func TestImportConcurrentOnlyOneWins(t *testing.T) {
	e := setup(t)
	e.rbw(t, "rbw-work", sampleCfg, uuidA+"\n")
	src := discoverOne(t, "work")
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, err := importrbw.Import(src, "work", importrbw.Options{})
			errs <- err
		}()
	}
	ok := 0
	for i := 0; i < n; i++ {
		err := <-errs
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, importrbw.ErrTargetExists):
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d imports succeeded, want 1", ok)
	}
}

func TestImportReportsPinentry(t *testing.T) {
	for _, tc := range []struct {
		value string
		warns int
		text  string
	}{
		{`"pinentry"`, 0, ""},
		{`"/usr/bin/pinentry-gtk-2"`, 1, "check that you trust"},
		{`""`, 1, "check that you trust"},
		{`"./evil"`, 2, "will not run"},
	} {
		e := setup(t)
		e.rbw(t, "rbw", `{"email":"a@b.c","pinentry":`+tc.value+`}`, uuidA)
		rep, err := importrbw.Import(discoverOne(t, ""), "default", importrbw.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Warnings) != tc.warns || (tc.text != "" && !strings.Contains(strings.Join(rep.Warnings, "|"), tc.text)) {
			t.Errorf("%s: %v", tc.value, rep.Warnings)
		}
	}
}
