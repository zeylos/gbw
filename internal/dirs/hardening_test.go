package dirs

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestXDGRuntimeDirChecked(t *testing.T) {
	h := setupRoots(t)
	run := filepath.Join(h, "run")
	t.Setenv("XDG_RUNTIME_DIR", run)
	tmp := filepath.Join(h, "tmp")
	os.Mkdir(tmp, 0o700)
	t.Setenv("TMPDIR", tmp)
	fallback := filepath.Join(tmp, "gbw-"+strconv.Itoa(os.Geteuid()))

	os.Mkdir(run, 0o700)
	r, warn, err := RootsWarn()
	if err != nil || warn != "" || r.Runtime != filepath.Join(run, "gbw") {
		t.Fatalf("valid: %+v %q %v", r, warn, err)
	}
	os.Chmod(run, 0o770)
	r, warn, _ = RootsWarn()
	if warn == "" || r.Runtime != fallback {
		t.Fatalf("group-writable: %+v %q", r, warn)
	}
	os.Chmod(run, 0o700)
	if f := filepath.Join(h, "file"); os.WriteFile(f, nil, 0o600) == nil {
		t.Setenv("XDG_RUNTIME_DIR", f)
		if _, warn, _ = RootsWarn(); warn == "" {
			t.Fatal("regular file accepted")
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", run)
	if os.Geteuid() == 0 {
		os.Chown(run, foreign, foreign)
		r, warn, _ = RootsWarn()
		if warn == "" || r.Runtime != fallback || !strings.Contains(warn, run) {
			t.Fatalf("foreign owner: %+v %q", r, warn)
		}
	}
}

func TestCheckPrivateDirMiddleSymlink(t *testing.T) {
	h := setupRoots(t)
	root := filepath.Join(h, "XDG_RUNTIME_DIR", "gbw")
	real := filepath.Join(h, "elsewhere")
	if err := os.MkdirAll(filepath.Join(real, "leaf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(root, "profiles")); err != nil {
		t.Fatal(err)
	}
	err := CheckPrivateDir(filepath.Join(root, "profiles", "leaf"))
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got %v", err)
	}
	os.Remove(filepath.Join(root, "profiles"))
	os.Mkdir(filepath.Join(root, "profiles"), 0o700)
	os.Mkdir(filepath.Join(root, "profiles", "leaf"), 0o700)
	if err := CheckPrivateDir(filepath.Join(root, "profiles", "leaf")); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(root, "profiles"), 0o770)
	if err := CheckPrivateDir(filepath.Join(root, "profiles", "leaf")); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("group-writable middle: %v", err)
	}
	os.Chmod(filepath.Join(root, "profiles"), 0o700)
	if os.Geteuid() == 0 {
		os.Chown(filepath.Join(root, "profiles"), foreign, foreign)
		if err := CheckPrivateDir(filepath.Join(root, "profiles", "leaf")); !errors.Is(err, ErrOwner) {
			t.Fatalf("foreign middle: %v", err)
		}
	}
}

func TestDBFileCaseCollisions(t *testing.T) {
	p := Paths{Cache: "/c"}
	if p.DBFile("https://X.com", "a@x.com") == p.DBFile("https://x.com", "a@x.com") {
		t.Fatal("server names that differ by case map to one file")
	}
	if p.DBFile("https://x.com", "A@X.com") != p.DBFile("https://x.com", "a@x.com") {
		t.Fatal("email case changes the file")
	}
	seen := map[string]string{}
	for _, s := range []string{"https://Ab.com", "https://aB.com", "https://ab.com", "https://AB.com", "https://%41b.com"} {
		f := strings.ToLower(p.DBFile(s, "e@x"))
		if o, ok := seen[f]; ok {
			t.Errorf("%q and %q collide on a case-insensitive file system", s, o)
		}
		seen[f] = s
	}
}

func TestDBFileEmptyAndDefaultServerShareFile(t *testing.T) {
	p := Paths{Cache: "/c"}
	if p.DBFile("", "e@x") != p.DBFile("default", "e@x") {
		t.Fatal("the empty server and the literal default must map to one file")
	}
}

func treeEnv(t *testing.T) (root string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "gbw")
	if err := os.MkdirAll(filepath.Join(root, "profiles", "p1", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestTreeRemoveProfile(t *testing.T) {
	root := treeEnv(t)
	os.WriteFile(filepath.Join(root, "profiles", "p1", "sub", "f"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "profiles", "keep"), []byte("x"), 0o600)
	tr, err := OpenTree(root, false)
	if err != nil || tr == nil {
		t.Fatal(tr, err)
	}
	defer tr.Close()
	if ok, err := tr.HasProfile("p1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := tr.RemoveProfile("p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "profiles", "p1")); !os.IsNotExist(err) {
		t.Fatal("profile still exists")
	}
	if _, err := os.Lstat(filepath.Join(root, "profiles", "keep")); err != nil {
		t.Fatal("sibling removed")
	}
	if err := tr.RemoveProfile("p1"); err != nil {
		t.Fatal(err)
	}
}

func TestTreeMissing(t *testing.T) {
	tr, err := OpenTree(filepath.Join(t.TempDir(), "none"), false)
	if tr != nil || err != nil {
		t.Fatal(tr, err)
	}
	root := filepath.Join(t.TempDir(), "gbw")
	os.Mkdir(root, 0o700)
	tr, err = OpenTree(root, true)
	if err != nil || tr == nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if ok, err := tr.HasProfile("p"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := tr.RemoveProfile("p"); err != nil {
		t.Fatal(err)
	}
}

func TestTreeSymlinksNeverFollowed(t *testing.T) {
	victim := t.TempDir()
	os.MkdirAll(filepath.Join(victim, "profiles", "p1"), 0o700)
	precious := filepath.Join(victim, "profiles", "p1", "precious")
	os.WriteFile(precious, []byte("x"), 0o600)

	base := t.TempDir()
	rootLink := filepath.Join(base, "rootlink")
	os.Symlink(victim, rootLink)
	if _, err := OpenTree(rootLink, false); !errors.Is(err, ErrSymlink) {
		t.Fatalf("root symlink: %v", err)
	}

	root := filepath.Join(base, "gbw")
	os.Mkdir(root, 0o700)
	os.Symlink(filepath.Join(victim, "profiles"), filepath.Join(root, "profiles"))
	if _, err := OpenTree(root, false); !errors.Is(err, ErrSymlink) {
		t.Fatalf("profiles symlink: %v", err)
	}

	root2 := filepath.Join(base, "gbw2")
	os.MkdirAll(filepath.Join(root2, "profiles"), 0o700)
	os.Symlink(filepath.Join(victim, "profiles", "p1"), filepath.Join(root2, "profiles", "p1"))
	tr, err := OpenTree(root2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if _, err := tr.HasProfile("p1"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("profile symlink: %v", err)
	}

	// A symlink inside the profile is removed as a link, its target stays.
	root3 := filepath.Join(base, "gbw3")
	os.MkdirAll(filepath.Join(root3, "profiles", "p1"), 0o700)
	os.Symlink(victim, filepath.Join(root3, "profiles", "p1", "inner"))
	tr3, err := OpenTree(root3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tr3.Close()
	if err := tr3.RemoveProfile("p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(precious); err != nil {
		t.Fatalf("victim file removed: %v", err)
	}
}

func TestTreeRefusesWeakRoots(t *testing.T) {
	root := treeEnv(t)
	os.Chmod(root, 0o770)
	if _, err := OpenTree(root, false); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("group-writable root: %v", err)
	}
	os.Chmod(root, 0o750)
	if tr, err := OpenTree(root, false); err != nil {
		t.Fatal(err)
	} else {
		tr.Close()
	}
	if _, err := OpenTree(root, true); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("exact 0700: %v", err)
	}
	os.Chmod(root, 0o700)
	os.Chmod(filepath.Join(root, "profiles"), 0o777)
	if _, err := OpenTree(root, false); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("world-writable profiles: %v", err)
	}
	os.Chmod(filepath.Join(root, "profiles"), 0o700)
	if os.Geteuid() == 0 {
		os.Chown(root, foreign, foreign)
		if _, err := OpenTree(root, false); !errors.Is(err, ErrOwner) {
			t.Fatalf("foreign root: %v", err)
		}
		os.Chown(root, 0, 0)
		os.Chown(filepath.Join(root, "profiles"), foreign, foreign)
		if _, err := OpenTree(root, false); !errors.Is(err, ErrOwner) {
			t.Fatalf("foreign profiles: %v", err)
		}
	}
}

func TestTreeTooDeep(t *testing.T) {
	root := treeEnv(t)
	d := filepath.Join(root, "profiles", "p1")
	for range maxRemoveDepth + 2 {
		d = filepath.Join(d, "d")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Skip(err)
	}
	tr, _ := OpenTree(root, false)
	defer tr.Close()
	if err := tr.RemoveProfile("p1"); err == nil {
		t.Fatal("deep tree accepted")
	}
}
