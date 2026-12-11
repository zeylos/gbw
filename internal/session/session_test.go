package session_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/session"
)

func cacheDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "cache")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func at(n int64) time.Time { return time.Unix(n, 0) }

func TestSaveLoadRoundTrip(t *testing.T) {
	d := cacheDir(t)
	in := session.State{LastUseUnix: 1000, DeadlineUnix: 1600, WrittenUnix: 1010}
	if err := session.Save(d, in); err != nil {
		t.Fatal(err)
	}
	got, err := session.Load(d)
	in.Version = session.Version
	if err != nil || got != in {
		t.Fatalf("%+v %v", got, err)
	}
	st, err := os.Stat(session.Path(d))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if err := session.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := session.Remove(d); err != nil {
		t.Fatalf("second remove: %v", err)
	}
	if _, err := session.Load(d); !errors.Is(err, session.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestLoadRefusesDamagedFiles(t *testing.T) {
	good := `{"version":1,"last_use_unix":10,"deadline_unix":20,"written_unix":10}`
	cases := map[string]string{
		"empty":         ``,
		"not json":      `x`,
		"array":         `[]`,
		"unknown key":   `{"version":1,"last_use_unix":10,"deadline_unix":20,"written_unix":10,"x":1}`,
		"missing key":   `{"version":1,"last_use_unix":10,"deadline_unix":20}`,
		"wrong version": `{"version":2,"last_use_unix":10,"deadline_unix":20,"written_unix":10}`,
		"negative":      `{"version":1,"last_use_unix":-10,"deadline_unix":20,"written_unix":10}`,
		"zero":          `{"version":1,"last_use_unix":10,"deadline_unix":0,"written_unix":10}`,
		"huge":          `{"version":1,"last_use_unix":10,"deadline_unix":9223372036854775807,"written_unix":10}`,
		"float":         `{"version":1,"last_use_unix":1.5,"deadline_unix":20,"written_unix":10}`,
		"two objects":   good + good,
		"trailing text": good + ` x`,
		"too large":     good + strings.Repeat(" ", session.MaxFileSize),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			d := cacheDir(t)
			if err := os.WriteFile(session.Path(d), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := session.Load(d); !errors.Is(err, session.ErrInvalid) {
				t.Fatalf("got %v", err)
			}
		})
	}
	d := cacheDir(t)
	if err := os.WriteFile(session.Path(d), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Load(d); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusesSymlinkAndDirectory(t *testing.T) {
	d := cacheDir(t)
	target := filepath.Join(d, "target")
	if err := os.WriteFile(target, []byte(`{"version":1,"last_use_unix":10,"deadline_unix":20,"written_unix":10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, session.Path(d)); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Load(d); !errors.Is(err, session.ErrInvalid) {
		t.Fatalf("symlink: %v", err)
	}
	os.Remove(session.Path(d))
	if err := os.Mkdir(session.Path(d), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Load(d); !errors.Is(err, session.ErrInvalid) {
		t.Fatalf("directory: %v", err)
	}
}

func TestSaveRefusesBadValues(t *testing.T) {
	if err := session.Save(cacheDir(t), session.State{LastUseUnix: 1, DeadlineUnix: -1, WrittenUnix: 1}); !errors.Is(err, session.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestExpiredRules(t *testing.T) {
	s := session.State{Version: 1, LastUseUnix: 1000, DeadlineUnix: 1600, WrittenUnix: 1000}
	T := 600 * time.Second
	cases := []struct {
		name    string
		now     int64
		timeout time.Duration
		want    bool
	}{
		{"before the deadline", 1599, T, false},
		{"at the deadline", 1600, T, true},
		{"after the deadline", 5000, T, true},
		{"lower timeout applies at once", 1300, 200 * time.Second, true},
		{"lower timeout, still inside", 1199, 200 * time.Second, false},
		{"higher timeout cannot revive", 1600, 10000 * time.Second, true},
		{"higher timeout, inside the stored deadline", 1500, 10000 * time.Second, false},
		{"clock back within the skew", 1000 - 120, T, false},
		{"clock back over the skew", 1000 - 121, T, true},
		{"timeout 0 uses the stored deadline", 1599, 0, false},
	}
	for _, c := range cases {
		if got := s.Expired(at(c.now), c.timeout); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	if got := s.EffectiveDeadline(200 * time.Second); got != 1200 {
		t.Fatal(got)
	}
	if got := s.EffectiveDeadline(time.Duration(1 << 62)); got != 1600 {
		t.Fatal(got)
	}
}

func TestDBFiles(t *testing.T) {
	d := cacheDir(t)
	outside := filepath.Join(t.TempDir(), "outside_x.json")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := dirs.Paths{Cache: d}
	db1 := p.DBFile("https://vault.example", "Alice@Example.com")
	db2 := p.DBFile("", "bob@example.com")
	for _, f := range []string{
		db1, db1 + ".lock", db2, db2 + ".lock",
		filepath.Join(d, ".default_bob%40example.com.json.tmp-0123456789abcdef"),
		session.Path(d),
		filepath.Join(d, ".session.json.tmp-0123456789abcdef"),
		filepath.Join(d, "notes.txt"),
		filepath.Join(d, "other.json"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(d, "sub_dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(d, "link_x.json")); err != nil {
		t.Fatal(err)
	}
	got, err := session.DBFiles(d)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		db1, db2,
		filepath.Join(d, ".default_bob%40example.com.json.tmp-0123456789abcdef"),
		filepath.Join(d, "link_x.json"),
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, f := range got {
		if filepath.Dir(f) != d {
			t.Fatalf("outside the directory: %s", f)
		}
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("the link target changed: %q %v", b, err)
	}
}

func TestDBFilesMissingDirectory(t *testing.T) {
	got, err := session.DBFiles(filepath.Join(t.TempDir(), "none"))
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"version":1,"last_use_unix":10,"deadline_unix":20,"written_unix":10}`))
	f.Add([]byte(`{"version":1,"last_use_unix":-1}`))
	f.Add([]byte(`[`))
	f.Add([]byte(``))
	d := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(session.Path(d), data, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := session.Load(d)
		if err != nil {
			if !errors.Is(err, session.ErrInvalid) {
				t.Fatalf("unexpected error class: %v", err)
			}
			return
		}
		if !s.Valid() {
			t.Fatalf("invalid state accepted: %+v", s)
		}
		s.Expired(at(0), time.Hour)
		s.Expired(at(1<<41), time.Duration(1<<62))
	})
}
