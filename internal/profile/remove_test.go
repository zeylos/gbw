package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/zeylos/gbw/internal/dirs"
)

// fallbackEnv makes the runtime root the fallback under a sticky temp directory.
func fallbackEnv(t *testing.T) (base, tmp, rt string) {
	t.Helper()
	base = setup(t)
	tmp = filepath.Join(base, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(tmp, 0o1777)
	t.Setenv("TMPDIR", tmp)
	t.Setenv("XDG_RUNTIME_DIR", "")
	rt = filepath.Join(tmp, "gbw-"+strconv.Itoa(os.Geteuid()))
	return
}

func victimDir(t *testing.T, base string) string {
	t.Helper()
	v := filepath.Join(base, "victim")
	if err := os.MkdirAll(filepath.Join(v, "profiles", "p1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v, "profiles", "p1", "precious"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(v, "profiles", "p1", "precious")
}

func configStillThere(t *testing.T, name string) {
	t.Helper()
	if ok, _ := Exists(name); !ok {
		t.Error("config directory removed although the check failed")
	}
}

func TestRemoveRefusesSymlinkRuntimeRoot(t *testing.T) {
	base, _, rt := fallbackEnv(t)
	if err := Add("p1"); err != nil {
		t.Fatal(err)
	}
	precious := victimDir(t, base)
	if err := os.Symlink(filepath.Join(base, "victim"), rt); err != nil {
		t.Fatal(err)
	}
	err := Remove("p1")
	if !errors.Is(err, dirs.ErrSymlink) {
		t.Fatalf("got %v", err)
	}
	if _, e := os.Stat(precious); e != nil {
		t.Fatal("victim file deleted")
	}
	configStillThere(t, "p1")
}

func TestRemoveRefusesForeignRuntimeRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	base, _, rt := fallbackEnv(t)
	if err := Add("p1"); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(rt, "profiles", "p1", "precious")
	os.MkdirAll(filepath.Dir(precious), 0o700)
	os.WriteFile(precious, []byte("x"), 0o600)
	os.Chown(rt, 65534, 65534)
	os.Chown(filepath.Join(rt, "profiles"), 65534, 65534)
	_ = base
	err := Remove("p1")
	if !errors.Is(err, dirs.ErrOwner) {
		t.Fatalf("got %v", err)
	}
	if _, e := os.Stat(precious); e != nil {
		t.Fatal("file deleted")
	}
	configStillThere(t, "p1")
}

func TestRemoveRefusesLooseModeRuntimeFallback(t *testing.T) {
	_, _, rt := fallbackEnv(t)
	if err := Add("p1"); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(rt, "profiles", "p1"), 0o700)
	os.Chmod(rt, 0o750)
	if err := Remove("p1"); !errors.Is(err, dirs.ErrNotPrivate) {
		t.Fatalf("got %v", err)
	}
	configStillThere(t, "p1")
	os.Chmod(rt, 0o700)
	if err := Remove("p1"); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveSymlinkAtEachLevel(t *testing.T) {
	for _, scope := range []string{"config", "cache", "data", "runtime"} {
		for _, level := range []string{"root", "profiles", "profile"} {
			t.Run(scope+"/"+level, func(t *testing.T) {
				base := setup(t)
				if err := Add("p1"); err != nil {
					t.Fatal(err)
				}
				precious := victimDir(t, base)
				r, _ := dirs.Roots()
				root := map[string]string{"config": r.Config, "cache": r.Cache, "data": r.Data, "runtime": r.Runtime}[scope]
				os.MkdirAll(filepath.Join(root, "profiles"), 0o700)
				v := filepath.Join(base, "victim")
				switch level {
				case "root":
					os.RemoveAll(root)
					os.Symlink(v, root)
				case "profiles":
					os.RemoveAll(filepath.Join(root, "profiles"))
					os.Symlink(filepath.Join(v, "profiles"), filepath.Join(root, "profiles"))
				case "profile":
					os.RemoveAll(filepath.Join(root, "profiles", "p1"))
					os.Symlink(filepath.Join(v, "profiles", "p1"), filepath.Join(root, "profiles", "p1"))
				}
				err := Remove("p1")
				if err == nil {
					t.Fatal("no error")
				}
				if _, e := os.Stat(precious); e != nil {
					t.Fatalf("victim file deleted (err %v)", err)
				}
			})
		}
	}
}

func TestRemoveRoutesThroughNoSymlinkInsideProfile(t *testing.T) {
	base := setup(t)
	if err := Add("p1"); err != nil {
		t.Fatal(err)
	}
	precious := victimDir(t, base)
	p, _ := dirs.ForProfile("p1")
	os.Symlink(filepath.Join(base, "victim"), filepath.Join(p.Config, "inner"))
	if err := Remove("p1"); err != nil {
		t.Fatal(err)
	}
	if _, e := os.Stat(precious); e != nil {
		t.Fatal("victim file deleted through an inner link")
	}
	if ok, _ := Exists("p1"); ok {
		t.Fatal("profile remains")
	}
}

func TestRemoveNotFoundWithRootsPresent(t *testing.T) {
	setup(t)
	if err := Add("other"); err != nil {
		t.Fatal(err)
	}
	if err := Remove("p1"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestLoadGlobalStrictKeys(t *testing.T) {
	setup(t)
	path, _ := dirs.GlobalConfigFile()
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{`{"Default_Profile":"x"}`, `{"all_profiles":true,"all_profiles":false}`} {
		os.WriteFile(path, []byte(in), 0o600)
		if _, err := LoadGlobal(); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
	os.WriteFile(path, []byte(`{"default_profile":"x","other":1}`), 0o600)
	if g, err := LoadGlobal(); err != nil || g.DefaultProfile != "x" {
		t.Fatal(g, err)
	}
}
