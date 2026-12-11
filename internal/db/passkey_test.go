package db_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
)

func passkeyDB() *db.DB {
	d := sample()
	d.ProtectedKey, d.KDF = nil, nil
	d.UnlockMethod = db.UnlockMethodPasskey
	d.RPID = "vault.example.com"
	d.PRFOptions = []db.PRFOption{{CredentialID: "Y3JlZA", EncryptedPrivateKey: cs, EncryptedUserKey: "4.AAAA"}}
	return d
}

func TestPasswordDBBytesHaveNoPasskeyField(t *testing.T) {
	d := sample()
	c, err := d.Digest()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	for _, k := range []string{"unlock_method", "rp_id", "prf_options"} {
		if strings.Contains(string(b), k) {
			t.Errorf("a password db holds the key %s", k)
		}
	}
	// The value comes from the struct of the db without the passkey fields.
	const want = "cb0227ca877a705dc201c3f241b29351a0e61121fff666e4a2702bf3d66662e3"
	if hex.EncodeToString(c[:]) != want {
		t.Fatalf("digest of the password sample changed: %x", c)
	}
}

func TestPasskeyNeedsLogin(t *testing.T) {
	cases := []struct {
		name string
		mod  func(d *db.DB)
		want bool
	}{
		{"complete without protected key and KDF", func(d *db.DB) {}, false},
		{"no access token", func(d *db.DB) { d.AccessToken = nil }, true},
		{"no refresh token", func(d *db.DB) { d.RefreshToken = nil }, true},
		{"no option", func(d *db.DB) { d.PRFOptions = nil }, true},
		{"no rp id", func(d *db.DB) { d.RPID = "" }, true},
	}
	for _, c := range cases {
		d := passkeyDB()
		c.mod(d)
		if got := d.NeedsLogin(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestSaveRefusesPasskeyDBWithPasswordSecrets(t *testing.T) {
	dir := t.TempDir()
	d := passkeyDB()
	d.ProtectedKey = sp(cs)
	if err := d.Save(filepath.Join(dir, "a.json")); !errors.Is(err, db.ErrPasskeyDBSecrets) {
		t.Fatalf("protected key: %v", err)
	}
	d = passkeyDB()
	d.KDF = &db.KDF{Type: 1, Iterations: 3}
	if err := d.Save(filepath.Join(dir, "b.json")); !errors.Is(err, db.ErrPasskeyDBSecrets) {
		t.Fatalf("kdf: %v", err)
	}
	if err := passkeyDB().Save(filepath.Join(dir, "c.json")); err != nil {
		t.Fatalf("clean passkey db: %v", err)
	}
}

func TestPasskeyFieldsRoundTripAndMAC(t *testing.T) {
	d := passkeyDB()
	if err := d.Seal(auth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "p.json")
	if err := d.Save(path); err != nil {
		t.Fatal(err)
	}
	l, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(auth); err != nil {
		t.Fatalf("verify after load: %v", err)
	}
	if l.RPID != d.RPID || len(l.PRFOptions) != 1 || l.PRFOptions[0] != d.PRFOptions[0] || !l.Passkey() {
		t.Fatalf("fields lost: %+v", l)
	}
}

func TestMACCoversPasskeyFields(t *testing.T) {
	edits := map[string]func(d *db.DB){
		"rp id":          func(d *db.DB) { d.RPID = "evil.example" },
		"credential id":  func(d *db.DB) { d.PRFOptions[0].CredentialID = "other" },
		"private key":    func(d *db.DB) { d.PRFOptions[0].EncryptedPrivateKey = cs2 },
		"user key":       func(d *db.DB) { d.PRFOptions[0].EncryptedUserKey = "4.BBBB" },
		"add option":     func(d *db.DB) { d.PRFOptions = append(d.PRFOptions, d.PRFOptions[0]) },
		"remove options": func(d *db.DB) { d.PRFOptions = nil },
		"unlock method":  func(d *db.DB) { d.UnlockMethod = "" },
	}
	for name, edit := range edits {
		d := passkeyDB()
		if err := d.Seal(auth); err != nil {
			t.Fatal(err)
		}
		edit(d)
		if err := d.Verify(auth); !errors.Is(err, db.ErrBadMAC) {
			t.Errorf("%s: a change outside the MAC: %v", name, err)
		}
	}
}

func TestParseRejectsBadPasskeyFields(t *testing.T) {
	many := make([]db.PRFOption, db.MaxPRFOptions+1)
	cases := map[string]func(d *db.DB){
		"unknown method":       func(d *db.DB) { d.UnlockMethod = "pin" },
		"too many options":     func(d *db.DB) { d.PRFOptions = many },
		"options without mode": func(d *db.DB) { d.UnlockMethod = "" },
	}
	for name, mod := range cases {
		d := passkeyDB()
		mod(d)
		b, _ := json.Marshal(d)
		if _, err := db.Parse(b); !errors.Is(err, db.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	b, _ := json.Marshal(passkeyDB())
	if _, err := db.Parse(b); err != nil {
		t.Fatal(err)
	}
}

func FuzzPasskeyFields(f *testing.F) {
	good, _ := json.Marshal(passkeyDB())
	f.Add(good)
	f.Add([]byte(`{"version":1,"unlock_method":"passkey","prf_options":[{}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := db.Parse(b)
		if err != nil {
			return
		}
		_ = d.NeedsLogin()
		if len(d.PRFOptions) > db.MaxPRFOptions {
			t.Fatal("too many options accepted")
		}
		if !d.Passkey() && (d.RPID != "" || len(d.PRFOptions) > 0) {
			t.Fatal("passkey fields without the mode")
		}
	})
}
