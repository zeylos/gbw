package profile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zeylos/gbw/internal/dirs"
)

func setup(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(k, filepath.Join(h, k))
	}
	t.Setenv(EnvVar, "x")
	os.Unsetenv(EnvVar)
	return h
}

func TestResolve(t *testing.T) {
	setup(t)
	if n, err := Resolve(""); err != nil || n != "default" {
		t.Fatal(n, err)
	}
	if err := SaveGlobal(Global{DefaultProfile: "g"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := Resolve(""); n != "g" {
		t.Error(n)
	}
	t.Setenv(EnvVar, "e")
	if n, _ := Resolve(""); n != "e" {
		t.Error(n)
	}
	if n, _ := Resolve("f"); n != "f" {
		t.Error(n)
	}
	for _, bad := range []string{"a/b", "..", "a b"} {
		if _, err := Resolve(bad); !errors.Is(err, dirs.ErrProfileName) {
			t.Errorf("flag %q: %v", bad, err)
		}
		t.Setenv(EnvVar, bad)
		if _, err := Resolve(""); !errors.Is(err, dirs.ErrProfileName) {
			t.Errorf("env %q: %v", bad, err)
		}
	}
	t.Setenv(EnvVar, "x")
	os.Unsetenv(EnvVar)
	if err := SaveGlobal(Global{DefaultProfile: "../x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(""); !errors.Is(err, dirs.ErrProfileName) {
		t.Errorf("global: %v", err)
	}
	if n, err := Resolve("ok"); err != nil || n != "ok" {
		t.Error("flag must win over a bad global value", n, err)
	}
}

func TestGlobalFile(t *testing.T) {
	setup(t)
	if g, err := LoadGlobal(); err != nil || g != (Global{}) {
		t.Fatal(g, err)
	}
	want := Global{DefaultProfile: "w", AllProfiles: true}
	if err := SaveGlobal(want); err != nil {
		t.Fatal(err)
	}
	if g, err := LoadGlobal(); err != nil || g != want {
		t.Fatal(g, err)
	}
	path, _ := dirs.GlobalConfigFile()
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	os.WriteFile(path, []byte(`{"default_profile":"x","future":1}`), 0o600)
	if g, err := LoadGlobal(); err != nil || g.DefaultProfile != "x" {
		t.Error("unknown key", g, err)
	}
	for _, c := range []string{"{", "", "[]", `{"all_profiles":"yes"}`} {
		os.WriteFile(path, []byte(c), 0o600)
		if _, err := LoadGlobal(); err == nil {
			t.Errorf("corrupt %q accepted", c)
		}
	}
	if _, err := Resolve(""); err == nil {
		t.Error("corrupt global ignored")
	}
	if _, err := Resolve("flag"); err != nil {
		t.Error("flag needs no global file", err)
	}
}

func TestAddListRemove(t *testing.T) {
	h := setup(t)
	if l, err := List(); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	for _, n := range []string{"work", "b", "a_1"} {
		if err := Add(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := Add("work"); !errors.Is(err, ErrExists) {
		t.Error(err)
	}
	if err := Add("../x"); !errors.Is(err, dirs.ErrProfileName) {
		t.Error(err)
	}
	pdir := filepath.Join(h, "XDG_CONFIG_HOME/gbw/profiles")
	os.Mkdir(filepath.Join(pdir, "bad name"), 0o700)
	os.WriteFile(filepath.Join(pdir, "file"), nil, 0o600)
	os.Symlink(h, filepath.Join(pdir, "lnk"))
	if l, _ := List(); !reflect.DeepEqual(l, []string{"a_1", "b", "work"}) {
		t.Error(l)
	}
	if ok, _ := Exists("b"); !ok {
		t.Error("b")
	}
	if ok, err := Exists("zz"); ok || err != nil {
		t.Error(ok, err)
	}
	p, _ := dirs.ForProfile("work")
	for _, d := range []string{p.Cache, p.Data, p.Runtime} {
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "f"), nil, 0o600)
	}
	if err := SetDefault("work"); err != nil {
		t.Fatal(err)
	}
	if err := SetDefault("nope"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := Remove("work"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{p.Config, p.Cache, p.Data, p.Runtime} {
		if _, err := os.Lstat(d); err == nil {
			t.Errorf("%s remains", d)
		}
	}
	if g, _ := LoadGlobal(); g.DefaultProfile != "" {
		t.Error("default not cleared", g)
	}
	if err := Remove("work"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if ok, _ := Exists("b"); !ok {
		t.Error("other profile removed")
	}
}

func TestRemoveSymlinks(t *testing.T) {
	h := setup(t)
	if err := Add("p"); err != nil {
		t.Fatal(err)
	}
	p, _ := dirs.ForProfile("p")
	victim := filepath.Join(t.TempDir(), "victim")
	os.Mkdir(victim, 0o700)
	os.WriteFile(filepath.Join(victim, "f"), []byte("x"), 0o600)

	os.MkdirAll(filepath.Dir(p.Data), 0o700)
	os.Symlink(victim, p.Data)
	if err := Remove("p"); !errors.Is(err, dirs.ErrSymlink) {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(victim, "f")); err != nil {
		t.Error("victim deleted")
	}
	if ok, _ := Exists("p"); !ok {
		t.Error("partial removal before refusal")
	}
	os.Remove(p.Data)

	os.MkdirAll(filepath.Join(h, "XDG_CACHE_HOME/gbw"), 0o700)
	os.Symlink(victim, filepath.Join(h, "XDG_CACHE_HOME/gbw/profiles"))
	os.MkdirAll(filepath.Join(victim, "p"), 0o700)
	if err := Remove("p"); !errors.Is(err, dirs.ErrSymlink) {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(victim, "p")); err != nil {
		t.Error("victim deleted via profiles link")
	}

	os.RemoveAll(p.Config)
	os.Symlink(victim, p.Config)
	if _, err := Exists("p"); !errors.Is(err, dirs.ErrSymlink) {
		t.Error(err)
	}
	if err := Remove("p"); err == nil {
		t.Error("removed through a config symlink")
	}
	if _, err := os.Stat(filepath.Join(victim, "f")); err != nil {
		t.Error("victim deleted")
	}
}

func TestResolveEmptyEnvIsError(t *testing.T) {
	setup(t)
	t.Setenv(EnvVar, "")
	if _, err := Resolve(""); err == nil {
		t.Fatal("an empty GBW_PROFILE must be an error")
	}
	if n, err := Resolve("f"); err != nil || n != "f" {
		t.Fatal("the flag wins", n, err)
	}
}
