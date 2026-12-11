package dirs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

const foreign = 65534

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func setupRoots(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	t.Setenv("HOME", h)
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(k, filepath.Join(h, k))
	}
	return h
}

func TestEnsurePrivateDirCreate(t *testing.T) {
	for _, um := range []int{0o000, 0o077} {
		t.Run(strconv.FormatInt(int64(um), 8), func(t *testing.T) {
			old := syscall.Umask(um)
			defer syscall.Umask(old)
			h := setupRoots(t)
			p := filepath.Join(h, "XDG_CACHE_HOME", "gbw", "profiles", "x")
			if err := EnsurePrivateDir(p); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{"XDG_CACHE_HOME/gbw", "XDG_CACHE_HOME/gbw/profiles", "XDG_CACHE_HOME/gbw/profiles/x"} {
				if m := mode(t, filepath.Join(h, d)); m != 0o700 {
					t.Errorf("%s: %o", d, m)
				}
			}
			if err := EnsurePrivateDir(p); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEnsurePrivateDirRepair(t *testing.T) {
	h := setupRoots(t)
	root := filepath.Join(h, "XDG_DATA_HOME", "gbw")
	sub := filepath.Join(root, "profiles", "x")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o755)
	if err := EnsurePrivateDir(sub); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{root, filepath.Dir(sub), sub} {
		if m := mode(t, d); m != 0o700 {
			t.Errorf("%s: %o", d, m)
		}
	}
}

func TestEnsurePrivateDirRejects(t *testing.T) {
	h := setupRoots(t)
	root := filepath.Join(h, "XDG_DATA_HOME", "gbw")
	elsewhere := t.TempDir()
	if err := EnsurePrivateDir(root); err != nil {
		t.Fatal(err)
	}
	os.Symlink(elsewhere, filepath.Join(root, "link"))
	os.WriteFile(filepath.Join(root, "file"), nil, 0o600)

	if err := EnsurePrivateDir(filepath.Join(root, "link")); !errors.Is(err, ErrSymlink) {
		t.Errorf("final symlink: %v", err)
	}
	if err := EnsurePrivateDir(filepath.Join(root, "link", "sub")); !errors.Is(err, ErrSymlink) {
		t.Errorf("middle symlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "sub")); err == nil {
		t.Error("created through a symlink")
	}
	if err := EnsurePrivateDir(filepath.Join(root, "file")); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("file: %v", err)
	}
	if err := EnsurePrivateDir("relative/path"); err == nil {
		t.Error("relative path accepted")
	}
	needRoot(t)
	own := filepath.Join(root, "own")
	os.Mkdir(own, 0o700)
	os.Chown(own, foreign, foreign)
	if err := EnsurePrivateDir(own); !errors.Is(err, ErrOwner) {
		t.Errorf("owner: %v", err)
	}
	if err := EnsurePrivateDir(filepath.Join(own, "sub")); !errors.Is(err, ErrOwner) {
		t.Errorf("owner parent: %v", err)
	}
	if mode(t, own) != 0o700 {
		t.Error("changed foreign dir")
	}
	os.Chmod(own, 0o755)
	EnsurePrivateDir(own)
	if mode(t, own) != 0o755 {
		t.Error("repaired a foreign dir")
	}
}

func TestEnsurePrivateDirOutsideRoot(t *testing.T) {
	setupRoots(t)
	d := t.TempDir()
	p := filepath.Join(d, "a", "b")
	if err := EnsurePrivateDir(p); err != nil {
		t.Fatal(err)
	}
	if mode(t, p) != 0o700 {
		t.Error("mode")
	}
	os.Symlink(d, filepath.Join(d, "l"))
	if err := EnsurePrivateDir(filepath.Join(d, "l")); !errors.Is(err, ErrSymlink) {
		t.Error(err)
	}
}

func TestCheckPrivateDir(t *testing.T) {
	d := t.TempDir()
	for _, m := range []os.FileMode{0o750, 0o755, 0o777, 0o770, 0o500, 0o701} {
		p := filepath.Join(d, "d"+m.String())
		os.Mkdir(p, 0o700)
		os.Chmod(p, m)
		if err := CheckPrivateDir(p); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%o: %v", m, err)
		}
		if mode(t, p) != m {
			t.Errorf("%o modified", m)
		}
	}
	good := filepath.Join(d, "good")
	os.Mkdir(good, 0o700)
	if err := CheckPrivateDir(good); err != nil {
		t.Error(err)
	}
	os.Symlink(good, filepath.Join(d, "l"))
	if err := CheckPrivateDir(filepath.Join(d, "l")); !errors.Is(err, ErrSymlink) {
		t.Error(err)
	}
	os.WriteFile(filepath.Join(d, "f"), nil, 0o700)
	if err := CheckPrivateDir(filepath.Join(d, "f")); !errors.Is(err, ErrNotPrivate) {
		t.Error(err)
	}
	if err := CheckPrivateDir(filepath.Join(d, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	if os.Geteuid() == 0 {
		os.Chown(good, foreign, foreign)
		if err := CheckPrivateDir(good); !errors.Is(err, ErrOwner) {
			t.Error(err)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	d := t.TempDir()
	f := filepath.Join(d, "f.json")
	if err := WriteFileAtomic(f, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if mode(t, f) != 0o600 {
		t.Errorf("mode %o", mode(t, f))
	}
	if err := WriteFileAtomic(f, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f); string(b) != "two" {
		t.Error(string(b))
	}
	noTemps(t, d, 1)
}

func noTemps(t *testing.T, d string, n int) {
	t.Helper()
	es, _ := os.ReadDir(d)
	if len(es) != n {
		t.Errorf("%d entries in %s, want %d: %v", len(es), d, n, es)
	}
}

func TestWriteFileAtomicRejects(t *testing.T) {
	d := t.TempDir()
	victim := filepath.Join(d, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	link := filepath.Join(d, "link")
	os.Symlink(victim, link)
	if err := WriteFileAtomic(link, []byte("x")); !errors.Is(err, ErrSymlink) {
		t.Error(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Error("link target changed")
	}
	os.Mkdir(filepath.Join(d, "dir"), 0o700)
	if err := WriteFileAtomic(filepath.Join(d, "dir"), []byte("x")); !errors.Is(err, ErrNotRegular) {
		t.Error(err)
	}
	if err := WriteFileAtomic(filepath.Join(d, "missing", "f"), []byte("x")); err == nil {
		t.Error("missing parent accepted")
	}
	noTemps(t, d, 3)
}

func TestWriteFileAtomicConcurrent(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	versions := [][]byte{bytes.Repeat([]byte("a"), 100000), bytes.Repeat([]byte("b"), 1), bytes.Repeat([]byte("c"), 50000)}
	if err := WriteFileAtomic(f, versions[0]); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				b, err := ReadFile(f, 1<<20)
				if err != nil {
					t.Error(err)
					return
				}
				ok := false
				for _, v := range versions {
					ok = ok || bytes.Equal(b, v)
				}
				if !ok {
					t.Errorf("partial read of %d bytes", len(b))
					return
				}
			}
		}()
	}
	for i := range 300 {
		if err := WriteFileAtomic(f, versions[i%3]); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	noTemps(t, d, 1)
}

func TestReadFile(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	os.WriteFile(f, []byte("hello"), 0o600)
	if b, err := ReadFile(f, 5); err != nil || string(b) != "hello" {
		t.Fatal(b, err)
	}
	if _, err := ReadFile(f, 4); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
	if _, err := ReadFile(filepath.Join(d, "none"), 5); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	os.Symlink(f, filepath.Join(d, "l"))
	if _, err := ReadFile(filepath.Join(d, "l"), 5); !errors.Is(err, ErrSymlink) {
		t.Error(err)
	}
	os.Mkdir(filepath.Join(d, "dir"), 0o700)
	if _, err := ReadFile(filepath.Join(d, "dir"), 5); !errors.Is(err, ErrNotRegular) {
		t.Error(err)
	}
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadFile(fifo, 5); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO read blocks")
	}
	if os.Geteuid() == 0 {
		os.Chown(f, foreign, foreign)
		if _, err := ReadFile(f, 5); !errors.Is(err, ErrOwner) {
			t.Error(err)
		}
	}
}

func TestRemoveFile(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	os.WriteFile(f, nil, 0o600)
	if err := RemoveFile(f); err != nil {
		t.Fatal(err)
	}
	if err := RemoveFile(f); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(d, "dir"), 0o700)
	if err := RemoveFile(filepath.Join(d, "dir")); err == nil {
		t.Error("directory removed")
	}
	target := filepath.Join(d, "t")
	os.WriteFile(target, nil, 0o600)
	os.Symlink(target, filepath.Join(d, "l"))
	if err := RemoveFile(filepath.Join(d, "l")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Error("link target removed")
	}
}
