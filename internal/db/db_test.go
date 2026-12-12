package db_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/dirs"
)

type fakeAuth struct{ key []byte }

func (f fakeAuth) MAC(data []byte) ([]byte, error) {
	h := hmac.New(sha256.New, f.key)
	h.Write(data)
	return h.Sum(nil), nil
}

type failAuth struct{}

func (failAuth) MAC([]byte) ([]byte, error) { return nil, errors.New("locked") }

var auth = fakeAuth{key: []byte("test key")}

func sp(s string) *string { return &s }
func ip(i int) *int       { return &i }
func up(u uint32) *uint32 { return &u }

const (
	cs  = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cs2 = "2.BBBBBBBBBBBBBBBBBBBBBB==|BBBBBBBBBBBBBBBBBBBBBB==|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
)

func sample() *db.DB {
	d := db.New()
	d.AccessToken, d.RefreshToken, d.ProtectedKey, d.ProtectedPrivateKey = sp("at"), sp("rt"), sp(cs), sp(cs)
	d.KDF = &db.KDF{Type: 1, Iterations: 3, Memory: up(64), Parallelism: up(4)}
	d.ProtectedOrgKeys = map[string]string{"org-1": "4.AAAA", "org-2": "4.BBBB"}
	d.Folders = []db.Folder{{ID: "f1", Name: cs}, {ID: "f2", Name: cs2}}
	d.Entries = []db.Entry{
		{ID: "1", OrgID: sp("org-1"), FolderID: sp("f1"), Folder: sp(cs), Name: cs, Type: db.TypeLogin, Notes: sp(cs), Key: sp(cs),
			Login:                  &db.Login{Username: sp(cs), Password: sp(cs2), TOTP: sp(cs), URIs: []db.URI{{URI: sp(cs), MatchType: ip(3)}, {URI: sp(cs)}}},
			Fields:                 []db.Field{{Type: ip(0), Name: sp(cs), Value: sp(cs)}, {Type: ip(3), LinkedID: new(uint16)}, {}},
			History:                []db.HistoryEntry{{LastUsedDate: "2026-01-01T00:00:00Z", Password: cs}},
			MasterPasswordReprompt: true},
		{ID: "2", Name: cs, Type: db.TypeCard, Card: &db.Card{CardholderName: sp(cs), Number: sp(cs), Brand: sp(cs), ExpMonth: sp(cs), ExpYear: sp(cs), Code: sp(cs)}},
		{ID: "3", Name: cs, Type: db.TypeIdentity, Identity: &db.Identity{Title: sp(cs), FirstName: sp(cs), MiddleName: sp(cs), LastName: sp(cs),
			Address1: sp(cs), Address2: sp(cs), Address3: sp(cs), City: sp(cs), State: sp(cs), PostalCode: sp(cs), Country: sp(cs), Phone: sp(cs),
			Email: sp(cs), SSN: sp(cs), LicenseNumber: sp(cs), PassportNumber: sp(cs), Username: sp(cs)}},
		{ID: "4", Name: cs, Type: db.TypeSecureNote, Notes: sp(cs)},
		{ID: "5", Name: cs, Type: db.TypeSSHKey, SSHKey: &db.SSHKey{PrivateKey: sp(cs), PublicKey: sp(cs), Fingerprint: sp(cs)}},
	}
	return d
}

func TestRoundTripEveryType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "x.json")
	d := sample()
	if err := d.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, d) {
		a, _ := json.MarshalIndent(got, "", " ")
		b, _ := json.MarshalIndent(d, "", " ")
		t.Fatalf("round trip differs\n%s\n%s", a, b)
	}
	if e, ok := got.EntryByID("4"); !ok || e.Type != db.TypeSecureNote {
		t.Fatal("EntryByID")
	}
	if _, ok := got.EntryByID("nope"); ok {
		t.Fatal("EntryByID found a missing id")
	}
	if got.NeedsLogin() {
		t.Fatal("sample needs no login")
	}
}

func TestSaveModeAndNoTempLeft(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	path := filepath.Join(dir, "x.json")
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestSaveRestoresDirMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	path := filepath.Join(dir, "x.json")
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	// Save repairs the directory mode first, so a 0500 directory does not block it.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("files: %v", ents)
	}
}

func TestSaveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("keep"), 0o600)
	link := filepath.Join(dir, "x.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := sample().Save(link); !errors.Is(err, dirs.ErrSymlink) {
		t.Fatal(err)
	}
	if _, err := db.Load(link); !errors.Is(err, dirs.ErrSymlink) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("target changed")
	}
}

func TestNeedsLogin(t *testing.T) {
	cases := []struct {
		name string
		mod  func(d *db.DB)
		want bool
	}{
		{"complete", func(d *db.DB) {}, false},
		{"no access token", func(d *db.DB) { d.AccessToken = nil }, true},
		{"no refresh token", func(d *db.DB) { d.RefreshToken = nil }, true},
		{"no kdf", func(d *db.DB) { d.KDF = nil }, true},
		{"no iterations", func(d *db.DB) { d.KDF.Iterations = 0 }, true},
		{"no protected key", func(d *db.DB) { d.ProtectedKey = nil }, true},
		{"no private key is fine", func(d *db.DB) { d.ProtectedPrivateKey = nil }, false},
		{"empty", func(d *db.DB) { *d = *db.New() }, true},
	}
	for _, c := range cases {
		d := sample()
		c.mod(d)
		if got := d.NeedsLogin(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestLoadFailures(t *testing.T) {
	dir := t.TempDir()
	if _, err := db.Load(filepath.Join(dir, "none.json")); !errors.Is(err, db.ErrNotFound) {
		t.Fatal(err)
	}
	good, _ := json.Marshal(sample())
	cases := map[string]struct {
		content string
		is      error
	}{
		"empty":           {"", db.ErrFormat},
		"truncated":       {string(good[:len(good)/2]), db.ErrFormat},
		"not object":      {`[]`, db.ErrFormat},
		"null":            {`null`, db.ErrVersion},
		"no version":      {`{"entries":[]}`, db.ErrVersion},
		"version 0":       {`{"version":0}`, db.ErrVersion},
		"version 2":       {`{"version":2}`, db.ErrVersion},
		"version string":  {`{"version":"1"}`, db.ErrFormat},
		"unknown type":    {`{"version":1,"entries":[{"id":"1","name":"x","type":"bogus"}]}`, db.ErrFormat},
		"missing type":    {`{"version":1,"entries":[{"id":"1","name":"x"}]}`, db.ErrFormat},
		"bad reprompt":    {`{"version":1,"entries":[{"id":"1","name":"x","type":"login","master_password_reprompt":2}]}`, db.ErrFormat},
		"reprompt string": {`{"version":1,"entries":[{"id":"1","name":"x","type":"login","master_password_reprompt":"1"}]}`, db.ErrFormat},
		"negative iter":   {`{"version":1,"kdf":{"type":0,"iterations":-1}}`, db.ErrFormat},
		"binary":          {"\x00\xff\xfe", db.ErrFormat},
	}
	for name, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		_ = os.WriteFile(p, []byte(c.content), 0o600)
		if _, err := db.Load(p); !errors.Is(err, c.is) {
			t.Errorf("%s: %v, want %v", name, err, c.is)
		}
	}
}

func TestRepromptForms(t *testing.T) {
	for in, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false, "null": false} {
		d, err := db.Parse([]byte(`{"version":1,"entries":[{"id":"1","name":"x","type":"login","master_password_reprompt":` + in + `}]}`))
		if err != nil || bool(d.Entries[0].MasterPasswordReprompt) != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	d, _ := db.Parse([]byte(`{"version":1,"entries":[{"id":"1","name":"x","type":"login"}]}`))
	if d.Entries[0].MasterPasswordReprompt {
		t.Fatal("default must be false")
	}
}

func TestHostileShapes(t *testing.T) {
	deep := strings.Repeat("[", 1_000_000) + strings.Repeat("]", 1_000_000)
	deepObj := strings.Repeat(`{"a":`, 200_000) + "1" + strings.Repeat("}", 200_000)
	var many strings.Builder
	many.WriteString(`{"version":1,"entries":[`)
	for i := range 100_000 {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"id":"x","name":"n","type":"secure_note"}`)
	}
	many.WriteString(`]}`)
	for name, in := range map[string]string{
		"deep array":        deep,
		"deep in field":     `{"version":1,"entries":[{"id":"1","name":"x","type":"login","extra":` + deep + `}]}`,
		"deep object":       deepObj,
		"deep unknown key":  `{"version":1,"x":` + deepObj + `}`,
		"many entries":      many.String(),
		"huge number":       `{"version":1,"kdf":{"iterations":1e999}}`,
		"long string":       `{"version":1,"access_token":"` + strings.Repeat("a", 5_000_000) + `"}`,
		"duplicate keys":    `{"version":1,"version":1,"entries":[],"entries":[]}`,
		"unicode surrogate": `{"version":1,"access_token":"\ud800"}`,
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", name, r)
				}
			}()
			_, _ = db.Parse([]byte(in))
		}()
	}
}

func TestOversizeFile(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	p := filepath.Join(t.TempDir(), "big.json")
	f, _ := os.Create(p)
	if err := f.Truncate(db.MaxFileSize + 1); err != nil {
		t.Skip(err)
	}
	f.Close()
	if _, err := db.Load(p); !errors.Is(err, dirs.ErrTooLarge) {
		t.Fatal(err)
	}
}

func TestSealVerify(t *testing.T) {
	d := sample()
	if err := d.Verify(auth); !errors.Is(err, db.ErrNoMAC) {
		t.Fatalf("unsealed: %v", err)
	}
	if err := d.Seal(auth); err != nil {
		t.Fatal(err)
	}
	if err := d.Verify(auth); err != nil {
		t.Fatal(err)
	}
	if err := d.Verify(fakeAuth{key: []byte("other")}); !errors.Is(err, db.ErrBadMAC) {
		t.Fatalf("other key: %v", err)
	}
	if err := d.Seal(failAuth{}); err == nil {
		t.Fatal("Seal must pass the authenticator error")
	}
	if err := d.Verify(failAuth{}); err == nil || errors.Is(err, db.ErrBadMAC) {
		t.Fatalf("Verify with a locked authenticator: %v", err)
	}

	path := filepath.Join(t.TempDir(), "x.json")
	if err := d.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Verify(auth); err != nil {
		t.Fatalf("after save and load: %v", err)
	}

	// Sealing twice gives the same value: the MAC field is not covered.
	m1 := d.MAC
	_ = d.Seal(auth)
	if d.MAC != m1 {
		t.Fatal("Seal is not stable")
	}
}

func TestSealIgnoresTokens(t *testing.T) {
	d := sample()
	if err := d.Seal(auth); err != nil {
		t.Fatal(err)
	}
	d.AccessToken, d.RefreshToken = sp("new-access"), nil
	if err := d.Verify(auth); err != nil {
		t.Fatalf("a token change must keep the MAC valid: %v", err)
	}
}

func TestSealCoversEverything(t *testing.T) {
	edits := map[string]func(d *db.DB){
		"flip reprompt":       func(d *db.DB) { d.Entries[0].MasterPasswordReprompt = !d.Entries[0].MasterPasswordReprompt },
		"flip reprompt other": func(d *db.DB) { d.Entries[1].MasterPasswordReprompt = true },
		"swap cipherstring": func(d *db.DB) {
			d.Entries[0].Login.Password, d.Entries[0].Login.Username = d.Entries[0].Login.Username, d.Entries[0].Login.Password
		},
		"change cipherstring":  func(d *db.DB) { d.Entries[0].Login.Password = sp(cs + "x") },
		"change name":          func(d *db.DB) { d.Entries[1].Name = "other" },
		"add entry":            func(d *db.DB) { d.Entries = append(d.Entries, db.Entry{ID: "9", Name: cs, Type: db.TypeSecureNote}) },
		"remove entry":         func(d *db.DB) { d.Entries = d.Entries[:len(d.Entries)-1] },
		"remove all entries":   func(d *db.DB) { d.Entries = nil },
		"reorder entries":      func(d *db.DB) { d.Entries[0], d.Entries[1] = d.Entries[1], d.Entries[0] },
		"change id":            func(d *db.DB) { d.Entries[2].ID = "zz" },
		"change org":           func(d *db.DB) { d.Entries[0].OrgID = sp("org-2") },
		"change folder id":     func(d *db.DB) { d.Entries[0].FolderID = nil },
		"change type":          func(d *db.DB) { d.Entries[3].Type = db.TypeLogin },
		"change uri match":     func(d *db.DB) { d.Entries[0].Login.URIs[0].MatchType = ip(4) },
		"change field type":    func(d *db.DB) { d.Entries[0].Fields[0].Type = ip(1) },
		"change history":       func(d *db.DB) { d.Entries[0].History[0].LastUsedDate = "2030-01-01" },
		"change entry key":     func(d *db.DB) { d.Entries[0].Key = sp(cs + "x") },
		"change kdf iter":      func(d *db.DB) { d.KDF.Iterations-- },
		"change kdf type":      func(d *db.DB) { d.KDF.Type = 0 },
		"change kdf memory":    func(d *db.DB) { d.KDF.Memory = up(1) },
		"change protected key": func(d *db.DB) { d.ProtectedKey = sp(cs + "x") },
		"change private key":   func(d *db.DB) { d.ProtectedPrivateKey = nil },
		"change org key":       func(d *db.DB) { d.ProtectedOrgKeys["org-1"] = "4.CCCC" },
		"add org key":          func(d *db.DB) { d.ProtectedOrgKeys["org-3"] = "4.CCCC" },
		"remove org key":       func(d *db.DB) { delete(d.ProtectedOrgKeys, "org-2") },
		"change identity":      func(d *db.DB) { d.Entries[2].Identity.SSN = sp(cs + "x") },
		"change card":          func(d *db.DB) { d.Entries[1].Card.Code = nil },
		"change ssh key":       func(d *db.DB) { d.Entries[4].SSHKey.Fingerprint = sp("x") },
		"change notes":         func(d *db.DB) { d.Entries[3].Notes = sp("x") },
		"change folder name":   func(d *db.DB) { d.Folders[0].Name = cs + "x" },
		"remove folder":        func(d *db.DB) { d.Folders = nil },
		"change mac":           func(d *db.DB) { d.MAC = "AAAA" },
		"invalid base64 mac":   func(d *db.DB) { d.MAC = "!!!" },
		"empty mac":            func(d *db.DB) { d.MAC = "" },
	}
	for name, edit := range edits {
		d := sample()
		if err := d.Seal(auth); err != nil {
			t.Fatal(err)
		}
		edit(d)
		err := d.Verify(auth)
		want := db.ErrBadMAC
		if name == "empty mac" {
			want = db.ErrNoMAC
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
}

func TestVerifyAfterEditOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	d := sample()
	_ = d.Seal(auth)
	_ = d.Save(path)
	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), `"master_password_reprompt":true`, `"master_password_reprompt":false`, 1)
	if tampered == string(raw) {
		t.Fatal("test fixture did not change")
	}
	_ = os.WriteFile(path, []byte(tampered), 0o600)
	got, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(auth); !errors.Is(err, db.ErrBadMAC) {
		t.Fatal(err)
	}
	// The 0/1 form of the same flag verifies, because the canonical form is bool.
	numeric := strings.Replace(string(raw), `"master_password_reprompt":true`, `"master_password_reprompt":1`, 1)
	_ = os.WriteFile(path, []byte(numeric), 0o600)
	got, _ = db.Load(path)
	if err := got.Verify(auth); err != nil {
		t.Fatal(err)
	}
}

func TestRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	if err := db.Remove(path); err != nil {
		t.Fatal(err)
	}
	_ = sample().Save(path)
	if err := db.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Load(path); !errors.Is(err, db.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestLockExcludes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "x.json")
	unlock, err := db.Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path + ".lock")
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	var got atomic.Bool
	done := make(chan struct{})
	go func() {
		u2, err := db.Lock(path)
		if err != nil {
			t.Error(err)
		} else {
			got.Store(true)
			u2()
		}
		close(done)
	}()
	time.Sleep(200 * time.Millisecond)
	if got.Load() {
		t.Fatal("second locker entered while the first holds the lock")
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("second locker never got the lock")
	}
	if !got.Load() {
		t.Fatal("second locker did not run")
	}
}

func TestLockCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	var inside, max atomic.Int32
	done := make(chan struct{})
	for range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 20 {
				u, err := db.Lock(path)
				if err != nil {
					t.Error(err)
					return
				}
				n := inside.Add(1)
				if n > max.Load() {
					max.Store(n)
				}
				inside.Add(-1)
				u()
			}
		}()
	}
	for range 8 {
		<-done
	}
	if max.Load() != 1 {
		t.Fatalf("%d lockers inside at once", max.Load())
	}
}

func FuzzLoadDB(f *testing.F) {
	good, _ := json.Marshal(sample())
	f.Add(good)
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":1,"entries":[{"type":"login","master_password_reprompt":1}]}`))
	f.Add([]byte(`[[[[`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := db.Parse(b)
		if err != nil {
			return
		}
		_ = d.NeedsLogin()
		_, _ = d.EntryByID("x")
		if err := d.Seal(auth); err != nil {
			t.Fatal(err)
		}
		if err := d.Verify(auth); err != nil {
			t.Fatalf("seal then verify: %v", err)
		}
	})
}

func TestDigestCoversMACContentOnly(t *testing.T) {
	d := db.New()
	name := "n"
	d.Entries = []db.Entry{{ID: "1", Name: name}}
	base, err := d.Digest()
	if err != nil {
		t.Fatal(err)
	}
	tok := "tok"
	d.AccessToken, d.MAC = &tok, "x"
	if got, _ := d.Digest(); got != base {
		t.Fatal("tokens and MAC must not change the digest")
	}
	d.Entries[0].Name = "other"
	if got, _ := d.Digest(); got == base {
		t.Fatal("an entry change must change the digest")
	}
}
