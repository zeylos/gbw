package login_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
)

func sp(s string) *string { return &s }

func unlockDB(t *testing.T) (*env, *db.DB) {
	e, d, _ := syncEnv(t)
	return e, d
}

func TestUnlockWrongPassword(t *testing.T) {
	e, d := unlockDB(t)
	_, err := login.Unlock(d, e.cfg, testEmail, pw(t, "wrong password"))
	if !errors.Is(err, keys.ErrIncorrectPassword) {
		t.Fatalf("got %v", err)
	}
	v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	v.Destroy()
}

func TestUnlockMACLessProtectedKey(t *testing.T) {
	e, d := unlockDB(t)
	k := *d.ProtectedKey
	i := strings.LastIndex(k, "|")
	d.ProtectedKey = sp(k[:i])
	for _, p := range []string{testPassword, "wrong", "a"} {
		v, err := login.Unlock(d, e.cfg, testEmail, pw(t, p))
		if err == nil || v != nil {
			t.Fatalf("password %q unlocked a db with a MAC-less key", p)
		}
		if errors.Is(err, keys.ErrIncorrectPassword) {
			t.Fatalf("a MAC-less key must not map to a wrong password: %v", err)
		}
	}
}

func TestUnlockTamperedKeys(t *testing.T) {
	flip := func(s string) string {
		b := []byte(s)
		i := len(b) - 3
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	tests := map[string]func(d *db.DB){
		"org key flipped": func(d *db.DB) {
			for id, k := range d.ProtectedOrgKeys {
				d.ProtectedOrgKeys[id] = flip(k)
			}
		},
		"org key junk": func(d *db.DB) {
			for id := range d.ProtectedOrgKeys {
				d.ProtectedOrgKeys[id] = "4.AAAA"
			}
		},
		"org key symmetric": func(d *db.DB) {
			for id := range d.ProtectedOrgKeys {
				d.ProtectedOrgKeys[id] = *d.ProtectedKey
			}
		},
		"private key flipped":  func(d *db.DB) { d.ProtectedPrivateKey = sp(flip(*d.ProtectedPrivateKey)) },
		"private key stripped": func(d *db.DB) { k := *d.ProtectedPrivateKey; d.ProtectedPrivateKey = sp(k[:strings.LastIndex(k, "|")]) },
		"user key flipped":     func(d *db.DB) { d.ProtectedKey = sp(flip(*d.ProtectedKey)) },
		"user key empty":       func(d *db.DB) { d.ProtectedKey = sp("") },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			e, d := unlockDB(t)
			edit(d)
			v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
			if strings.HasPrefix(name, "org key") {
				if err != nil {
					t.Fatalf("a bad org key must not fail the unlock: %v", err)
				}
				defer v.Destroy()
				if len(v.SkippedOrgs()) != len(d.ProtectedOrgKeys) || len(d.ProtectedOrgKeys) == 0 {
					t.Fatalf("skipped %v", v.SkippedOrgs())
				}
				return
			}
			if err == nil || v != nil {
				t.Fatal("must fail")
			}
			if strings.HasPrefix(name, "private key") && (errors.Is(err, keys.ErrIncorrectPassword) || !errors.Is(err, keys.ErrCorruptVault)) {
				t.Fatalf("want ErrCorruptVault only: %v", err)
			}
			if name == "user key flipped" && !errors.Is(err, keys.ErrIncorrectPassword) {
				t.Fatalf("a MAC failure on the user key is the password check: %v", err)
			}
		})
	}
}

func TestUnlockStoredKDF(t *testing.T) {
	m := func(v uint32) *uint32 { return &v }
	tests := []struct {
		name string
		kdf  db.KDF
		weak bool // allow_weak_kdf admits it
	}{
		{"pbkdf2 1", db.KDF{Type: 0, Iterations: 1}, true},
		{"pbkdf2 4999", db.KDF{Type: 0, Iterations: 4999}, true},
		{"pbkdf2 0", db.KDF{Type: 0, Iterations: 0}, false},
		{"pbkdf2 huge", db.KDF{Type: 0, Iterations: 1 << 31}, false},
		{"argon no memory", db.KDF{Type: 1, Iterations: 2, Parallelism: m(2)}, false},
		{"argon weak memory", db.KDF{Type: 1, Iterations: 2, Memory: m(1), Parallelism: m(1)}, true},
		{"argon huge memory", db.KDF{Type: 1, Iterations: 2, Memory: m(1 << 30), Parallelism: m(2)}, false},
		{"unknown type", db.KDF{Type: 5, Iterations: 600000}, false},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e, d := unlockDB(t)
			d.KDF = &c.kdf
			_, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
			if err == nil {
				t.Fatal("must fail")
			}
			if c.weak && !strings.Contains(err.Error(), "allow_weak_kdf") {
				t.Fatalf("error must name allow_weak_kdf: %v", err)
			}
			e.cfg.AllowWeakKDF = true
			_, err = login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
			if err == nil {
				t.Fatal("the stored parameters do not match the key: unlock must fail")
			}
			if !c.weak && strings.Contains(err.Error(), "incorrect password") {
				t.Fatalf("an invalid parameter set must be refused before any derivation: %v", err)
			}
		})
	}
}

func TestUnlockIncompleteDB(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	for _, d := range []*db.DB{db.New(), {Version: 1, KDF: &db.KDF{Iterations: 5000}}} {
		if _, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword)); !errors.Is(err, login.ErrNotLoggedIn) {
			t.Fatalf("got %v", err)
		}
	}
}
