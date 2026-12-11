package dirs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestResolveRoots(t *testing.T) {
	tests := []struct {
		name string
		goos string
		env  map[string]string
		home string
		want Paths
		err  bool
	}{
		{"linux all unset", "linux", nil, "/h", Paths{"/h/.config/gbw", "/h/.cache/gbw", "/h/.local/share/gbw", "/t/gbw-7"}, false},
		{"linux all set", "linux", map[string]string{"XDG_CONFIG_HOME": "/c", "XDG_CACHE_HOME": "/k", "XDG_DATA_HOME": "/d", "XDG_RUNTIME_DIR": "/r"}, "/h", Paths{"/c/gbw", "/k/gbw", "/d/gbw", "/r/gbw"}, false},
		{"linux empty", "linux", map[string]string{"XDG_CONFIG_HOME": "", "XDG_RUNTIME_DIR": ""}, "/h", Paths{"/h/.config/gbw", "/h/.cache/gbw", "/h/.local/share/gbw", "/t/gbw-7"}, false},
		{"linux relative ignored", "linux", map[string]string{"XDG_CONFIG_HOME": "rel", "XDG_CACHE_HOME": "./x", "XDG_DATA_HOME": "../y", "XDG_RUNTIME_DIR": "run"}, "/h", Paths{"/h/.config/gbw", "/h/.cache/gbw", "/h/.local/share/gbw", "/t/gbw-7"}, false},
		{"linux no home, all set", "linux", map[string]string{"XDG_CONFIG_HOME": "/c", "XDG_CACHE_HOME": "/k", "XDG_DATA_HOME": "/d"}, "", Paths{"/c/gbw", "/k/gbw", "/d/gbw", "/t/gbw-7"}, false},
		{"linux no home", "linux", nil, "", Paths{}, true},
		{"linux relative home", "linux", nil, "h", Paths{}, true},
		{"darwin ignores xdg", "darwin", map[string]string{"XDG_CONFIG_HOME": "/c", "XDG_RUNTIME_DIR": "/r"}, "/Users/u", Paths{"/Users/u/Library/Application Support/gbw", "/Users/u/Library/Caches/gbw", "/Users/u/Library/Application Support/gbw", "/t/gbw-7"}, false},
		{"darwin no home", "darwin", nil, "", Paths{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveRoots(tc.goos, envMap(tc.env), tc.home, 7, "/t")
			if (err != nil) != tc.err {
				t.Fatalf("err = %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRootsAndProfile(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(h, "run"))
	p, err := ForProfile("work")
	if err != nil {
		t.Fatal(err)
	}
	if p.Config != filepath.Join(h, ".config/gbw/profiles/work") || p.Runtime != filepath.Join(h, "run/gbw/profiles/work") {
		t.Fatalf("%+v", p)
	}
	if g, _ := GlobalConfigFile(); g != filepath.Join(h, ".config/gbw/gbw.json") {
		t.Fatal(g)
	}
	if _, err := ForProfile("../x"); !errors.Is(err, ErrProfileName) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h, ".config")); err == nil {
		t.Fatal("Roots created a directory")
	}
}

func TestFileNames(t *testing.T) {
	p := Paths{"/c", "/k", "/d", "/r"}
	for got, want := range map[string]string{
		p.ConfigFile(): "/c/config.json", p.DeviceIDFile(): "/d/device_id", p.AgentStdout(): "/d/agent.out",
		p.AgentStderr(): "/d/agent.err", p.PIDFile(): "/r/pidfile", p.Socket(): "/r/socket", p.SSHSocket(): "/r/ssh-agent-socket",
		p.DBFile("", "a@b.c"): "/k/default_a@b.c.json", p.DBFile("https://x.y/", "a@b"): "/k/https%3A%2F%2Fx.y%2F_a@b.json",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCheckSocketPaths(t *testing.T) {
	if err := (Paths{Runtime: "/r"}).CheckSocketPaths(); err != nil {
		t.Fatal(err)
	}
	long := "/" + strings.Repeat("a", 120)
	if err := (Paths{Runtime: long}).CheckSocketPaths(); !errors.Is(err, ErrSocketPath) {
		t.Fatal(err)
	}
	edge := "/" + strings.Repeat("a", 108-len("/socket")-1-1) // path /…/socket is 107 bytes: ok on linux
	if err := (Paths{Runtime: edge}).CheckSocketPaths(); err == nil {
		// ssh-agent-socket is longer, so this one must fail
		t.Fatal("ssh socket should be too long")
	}
}

func TestProfileNames(t *testing.T) {
	ok := []string{"a", "default", "A_b-C9", "-lead", "_", "0", strings.Repeat("x", 64)}
	bad := []string{"", strings.Repeat("x", 65), ".", "..", "a/b", "a b", "a\x00b", "é", "名前", "a\n", "\na", "a.b", "a\\b"}
	for _, n := range ok {
		if err := ValidateProfileName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range bad {
		if err := ValidateProfileName(n); !errors.Is(err, ErrProfileName) {
			t.Errorf("%q: %v", n, err)
		}
	}
}

func TestSafe(t *testing.T) {
	inputs := []string{"../../etc/passwd", "a/b", "a\x00b", strings.Repeat("a", 500), strings.Repeat("a", 501), strings.Repeat("%", 200),
		"", ".", "..", "...", ".hidden", "a.b", "100%", "%2F", "/", "é", "名前", "a_b", "a b", "A@b.c", "a\\b", "a:b", "\n"}
	seen := map[string]string{}
	for _, in := range inputs {
		out := safe(in)
		if out == "" || out == "." || out == ".." || strings.ContainsAny(out, "/\x00") || len(out) > safeMaxLen+1+safeHexSize {
			t.Errorf("safe(%q) = %q", in, out)
		}
		if prev, dup := seen[out]; dup {
			t.Errorf("collision %q and %q -> %q", prev, in, out)
		}
		seen[out] = in
	}
	if safe("../x") != "%2E%2E%2Fx" || safe("a.b") != "a.b" || safe("") != "_" {
		t.Errorf("%q %q", safe("../x"), safe("a.b"))
	}
	if s := safe(strings.Repeat("a", 101)); !strings.Contains(s, "~") || strings.Contains(safe("é"), "é") {
		t.Errorf("long: %q", s)
	}
	// A truncated name never splits a %XX escape.
	s := safe(strings.Repeat("a", 99) + "/")
	if !strings.HasPrefix(s, strings.Repeat("a", 99)+"~") {
		t.Errorf("%q", s)
	}
}

func TestDBFileInsideCache(t *testing.T) {
	cache := t.TempDir()
	p := Paths{Cache: cache}
	for _, s := range []string{"", "..", "../..", "a/../../b", "https://h/../x"} {
		for _, e := range []string{"", "..", "../../etc/passwd", "a/b", "\x00", ".."} {
			f := p.DBFile(s, e)
			rel, err := filepath.Rel(cache, f)
			if err != nil || filepath.Dir(rel) != "." || strings.HasPrefix(rel, "..") {
				t.Errorf("%q %q -> %q", s, e, f)
			}
		}
	}
}

func FuzzSafeName(f *testing.F) {
	for _, s := range []string{"", ".", "..", "a/b", "a\x00b", "../../x", strings.Repeat("é", 100), "%2e"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := safe(s)
		if out == "" || out == "." || out == ".." || strings.ContainsAny(out, "/\x00") || len(out) > safeMaxLen+1+safeHexSize {
			t.Fatalf("safe(%q) = %q", s, out)
		}
		if safe(s) != out {
			t.Fatal("not deterministic")
		}
	})
}
