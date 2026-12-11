package keys_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func newKeys(t testing.TB) (keys.Keys, seed.Key) {
	t.Helper()
	b := make([]byte, 64)
	rand.Read(b)
	sk, _ := seed.KeyFromBytes(b)
	buf, err := locked.FromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	k, err := keys.NewKeys(buf)
	if err != nil {
		t.Fatal(err)
	}
	return k, sk
}

func pair(t testing.TB, k keys.Keys) (enc, mac []byte) {
	t.Helper()
	if err := k.With(func(e, m []byte) error {
		enc, mac = bytes.Clone(e), bytes.Clone(m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return enc, mac
}

func loadRSA(t testing.TB, name string) (*rsa.PrivateKey, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey), blk.Bytes
}

func rsaEncrypt(t testing.TB, pub *rsa.PublicKey, pt []byte) string {
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, pt, nil) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	return "4." + base64.StdEncoding.EncodeToString(ct)
}

func seedFor(t testing.TB, k keys.Keys) seed.Key {
	t.Helper()
	enc, mac := pair(t, k)
	sk, err := seed.KeyFromBytes(append(enc, mac...))
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

type fixture struct {
	stretched                  keys.Keys
	userSeed, orgSeed          seed.Key
	protKey, protPriv, protOrg string
	priv                       *rsa.PrivateKey
	der                        []byte
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	mk, err := kdf.MasterKey([]byte("pw"), "a@b.c", kdf.Params{Type: kdf.PBKDF2, Iterations: 5000}, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := kdf.Stretch(mk)
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{stretched: st}
	_, f.userSeed = newKeys(t)
	_, f.orgSeed = newKeys(t)
	stSeed := seedFor(t, st)
	f.protKey, _ = seed.EncryptBytes(stSeed, f.userSeed.Bytes())
	f.priv, f.der = loadRSA(t, "rsa2048.pem")
	f.protPriv, _ = seed.EncryptBytes(f.userSeed, f.der)
	f.protOrg = rsaEncrypt(t, &f.priv.PublicKey, f.orgSeed.Bytes())
	return f
}

func TestNewKeysLengths(t *testing.T) {
	for _, n := range []int{1, 32, 63, 65, 128} {
		b, _ := locked.New(n)
		if _, err := keys.NewKeys(b); !errors.Is(err, keys.ErrKeyLength) {
			t.Fatalf("%d: %v", n, err)
		}
		b.Destroy()
	}
	if _, err := keys.NewKeys(nil); !errors.Is(err, keys.ErrKeyLength) {
		t.Fatal("nil must fail")
	}
	k, sk := newKeys(t)
	if enc, mac := pair(t, k); !bytes.Equal(enc, sk.Enc) || !bytes.Equal(mac, sk.Mac) {
		t.Fatal("split wrong")
	}
	var _ cipherstring.SymmetricKey = k
	k.Destroy()
	if err := k.With(func(_, _ []byte) error { t.Error("fn must not run"); return nil }); !errors.Is(err, locked.ErrDestroyed) {
		t.Fatalf("With after Destroy: %v", err)
	}
	var zero keys.Keys
	if err := zero.With(func(_, _ []byte) error { return nil }); !errors.Is(err, locked.ErrDestroyed) {
		t.Fatalf("zero Keys: %v", err)
	}
}

func TestUnlockAndUse(t *testing.T) {
	f := newFixture(t)
	v, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, map[string]string{"org1": f.protOrg})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	userCS, _ := seed.EncryptString(f.userSeed, "from user key")
	if pt, err := v.Decrypt(userCS, nil, ""); err != nil || string(pt) != "from user key" {
		t.Fatalf("user key: %v", err)
	}
	orgCS, _ := seed.EncryptString(f.orgSeed, "from org key")
	if pt, err := v.Decrypt(orgCS, nil, "org1"); err != nil || string(pt) != "from org key" {
		t.Fatalf("org key: %v", err)
	}
	if _, err := v.Decrypt(orgCS, nil, "nope"); !errors.Is(err, keys.ErrUnknownOrg) {
		t.Fatalf("unknown org: %v", err)
	}
	buf, err := v.DecryptLocked(orgCS, nil, "org1")
	if err != nil {
		t.Fatal(err)
	}
	_ = buf.With(func(p []byte) error {
		if string(p) != "from org key" {
			t.Errorf("DecryptLocked: %q", p)
		}
		return nil
	})
	buf.Destroy()

	enc, err := v.Encrypt([]byte("hello"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := seed.DecryptString(f.userSeed, enc); err != nil || s != "hello" {
		t.Fatalf("user encrypt: %v", err)
	}
	enc, _ = v.Encrypt([]byte("org data"), "org1")
	if s, err := seed.DecryptString(f.orgSeed, enc); err != nil || s != "org data" {
		t.Fatalf("org encrypt: %v", err)
	}
	if _, err := v.Encrypt([]byte("x"), "nope"); !errors.Is(err, keys.ErrUnknownOrg) {
		t.Fatal(err)
	}
	pt, err := v.Decrypt(enc, nil, "org1")
	if err != nil || string(pt) != "org data" {
		t.Fatalf("decrypt: %v", err)
	}
	if _, err := v.Decrypt(enc, nil, ""); !errors.Is(err, cipherstring.ErrInvalidMAC) {
		t.Fatalf("wrong key: %v", err)
	}

	entry, _ := seed.NewKey()
	entryCS, _ := seed.EncryptBytes(f.userSeed, entry.Bytes())
	field, _ := seed.EncryptString(entry, "field")
	pt, err = v.Decrypt(field, &entryCS, "")
	if err != nil || string(pt) != "field" {
		t.Fatalf("entry key: %v", err)
	}
	if _, err := v.Decrypt(field, nil, ""); err == nil {
		t.Fatal("field needs the entry key")
	}
	ek, err := v.DecryptEntryKey(entryCS, "")
	if err != nil {
		t.Fatal(err)
	}
	if enc, _ := pair(t, ek); !bytes.Equal(enc, entry.Enc) {
		t.Fatal("entry key decrypt")
	}
	ek.Destroy()
	bad := "2." + strings.SplitN(entryCS, ".", 2)[1]
	bad = bad[:strings.LastIndex(bad, "|")]
	if _, err := v.DecryptEntryKey(bad, ""); !errors.Is(err, cipherstring.ErrInvalid) {
		t.Fatalf("MAC-less entry key: %v", err)
	}
	short, _ := seed.EncryptBytes(f.userSeed, make([]byte, 63))
	if _, err := v.DecryptEntryKey(short, ""); !errors.Is(err, keys.ErrKeyLength) {
		t.Fatalf("short entry key: %v", err)
	}
	if _, err := v.DecryptEntryKey(entryCS, "nope"); !errors.Is(err, keys.ErrUnknownOrg) {
		t.Fatal(err)
	}

	v.Destroy()
	v.Destroy()
	if _, err := v.Encrypt([]byte("x"), ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("encrypt after Destroy: %v", err)
	}
	if _, err := v.Decrypt(field, &entryCS, ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("decrypt after Destroy: %v", err)
	}
	if _, err := v.Decrypt(enc, nil, "org1"); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("org decrypt after Destroy: %v", err)
	}
	if _, err := v.DecryptLocked(field, nil, ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("decrypt locked after Destroy: %v", err)
	}
	if _, err := v.DecryptEntryKey(entryCS, ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("entry key after Destroy: %v", err)
	}
	var nilVault *keys.Vault
	if _, err := nilVault.Encrypt([]byte("x"), ""); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("nil vault: %v", err)
	}
}

func TestConcurrentDecryptAndDestroy(t *testing.T) {
	f := newFixture(t)
	entry, _ := seed.NewKey()
	entryCS, _ := seed.EncryptBytes(f.userSeed, entry.Bytes())
	field, _ := seed.EncryptString(entry, "field")
	for range 20 {
		v, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, map[string]string{"org1": f.protOrg})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 20 {
					var pt []byte
					var err error
					switch i % 3 {
					case 0:
						pt, err = v.Decrypt(field, &entryCS, "")
					case 1:
						var s string
						if s, err = v.Encrypt([]byte("x"), "org1"); err == nil {
							pt, err = v.Decrypt(s, nil, "org1")
						}
					default:
						var ek keys.Keys
						if ek, err = v.DecryptEntryKey(entryCS, ""); err == nil {
							ek.Destroy()
						}
					}
					if err == nil {
						locked.Wipe(pt)
					} else if !errors.Is(err, keys.ErrLocked) {
						t.Errorf("unexpected error: %v", err)
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() { defer wg.Done(); v.Destroy() }()
		wg.Wait()
	}
}

func TestUnlockFailures(t *testing.T) {
	f := newFixture(t)
	stripMAC := func(s string) string { return s[:strings.LastIndex(s, "|")] }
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
	wrong, _ := kdf.MasterKey([]byte("other"), "a@b.c", kdf.Params{Type: kdf.PBKDF2, Iterations: 5000}, false)
	wrongSt, _ := kdf.Stretch(wrong)

	t.Run("wrong password", func(t *testing.T) {
		if _, err := keys.Unlock(wrongSt, f.protKey, f.protPriv, nil); !errors.Is(err, keys.ErrIncorrectPassword) {
			t.Fatal(err)
		}
	})
	t.Run("MAC-less protected key never succeeds", func(t *testing.T) {
		for _, st := range []keys.Keys{f.stretched, wrongSt} {
			v, err := keys.Unlock(st, stripMAC(f.protKey), f.protPriv, nil)
			if err == nil || v != nil {
				t.Fatal("unlock must fail")
			}
			if errors.Is(err, keys.ErrIncorrectPassword) || !errors.Is(err, cipherstring.ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
		}
	})
	user := func(n int) string {
		s, _ := seed.EncryptBytes(seedFor(t, f.stretched), make([]byte, n))
		return s
	}
	for _, n := range []int{0, 63, 65} {
		t.Run("user key length", func(t *testing.T) {
			if _, err := keys.Unlock(f.stretched, user(n), f.protPriv, nil); err == nil {
				t.Fatalf("%d bytes accepted", n)
			}
		})
	}
	t.Run("tampered private key", func(t *testing.T) {
		if _, err := keys.Unlock(f.stretched, f.protKey, flip(f.protPriv), nil); !errors.Is(err, cipherstring.ErrInvalidMAC) {
			t.Fatal(err)
		}
	})
	t.Run("private key without MAC", func(t *testing.T) {
		if _, err := keys.Unlock(f.stretched, f.protKey, stripMAC(f.protPriv), nil); !errors.Is(err, cipherstring.ErrInvalid) {
			t.Fatal(err)
		}
	})
	t.Run("private key garbage", func(t *testing.T) {
		s, _ := seed.EncryptBytes(f.userSeed, []byte("not der"))
		if _, err := keys.Unlock(f.stretched, f.protKey, s, nil); !errors.Is(err, cipherstring.ErrKey) {
			t.Fatal(err)
		}
	})
	t.Run("private key 1024 bits", func(t *testing.T) {
		_, der := loadRSA(t, "rsa1024.pem")
		s, _ := seed.EncryptBytes(f.userSeed, der)
		if _, err := keys.Unlock(f.stretched, f.protKey, s, nil); !errors.Is(err, cipherstring.ErrKey) {
			t.Fatal(err)
		}
	})
	t.Run("empty inputs", func(t *testing.T) {
		if _, err := keys.Unlock(f.stretched, "", f.protPriv, nil); err == nil {
			t.Fatal("empty protected key")
		}
		if _, err := keys.Unlock(f.stretched, f.protKey, "", nil); err == nil {
			t.Fatal("empty private key")
		}
	})
	t.Run("protected key is RSA type", func(t *testing.T) {
		if _, err := keys.Unlock(f.stretched, f.protOrg, f.protPriv, nil); !errors.Is(err, cipherstring.ErrWrongType) {
			t.Fatal(err)
		}
	})
	for name, org := range map[string]string{
		"org key 63 bytes": rsaEncrypt(t, &f.priv.PublicKey, make([]byte, 63)),
		"org key 65 bytes": rsaEncrypt(t, &f.priv.PublicKey, make([]byte, 65)),
		"org key garbage":  "4." + base64.StdEncoding.EncodeToString(make([]byte, 256)),
		"org key type 2":   f.protKey,
		"org key bad":      "nonsense",
	} {
		t.Run(name, func(t *testing.T) {
			v, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, map[string]string{"good": f.protOrg, "org-xyz": org})
			if err != nil {
				t.Fatalf("a bad org key must not fail the unlock: %v", err)
			}
			defer v.Destroy()
			if got := v.SkippedOrgs(); len(got) != 1 || got[0] != "org-xyz" {
				t.Fatalf("skipped orgs %v", got)
			}
			if _, err := v.Decrypt(f.protKey, nil, "org-xyz"); !errors.Is(err, keys.ErrOrgKeyUnavailable) {
				t.Fatalf("decrypt: %v", err)
			}
			if _, err := v.Encrypt([]byte("x"), "org-xyz"); !errors.Is(err, keys.ErrOrgKeyUnavailable) {
				t.Fatalf("encrypt: %v", err)
			}
			if _, err := v.Encrypt([]byte("x"), "good"); err != nil {
				t.Fatalf("good org: %v", err)
			}
		})
	}
}

func TestUnlockErrorsDoNotLeak(t *testing.T) {
	f := newFixture(t)
	_, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, map[string]string{"o": "4.AAAA"})
	for _, s := range []string{base64.StdEncoding.EncodeToString(f.userSeed.Enc), base64.StdEncoding.EncodeToString(f.userSeed.Mac)} {
		if err != nil && strings.Contains(err.Error(), s) {
			t.Fatal("leak")
		}
	}
}

func TestUnlockErrorMapping(t *testing.T) {
	f := newFixture(t)
	garbage, _ := seed.EncryptBytes(f.userSeed, []byte("not der"))
	for name, prot := range map[string]string{"garbage": garbage, "flipped": f.protPriv[:len(f.protPriv)-4] + "AAAA"} {
		_, err := keys.Unlock(f.stretched, f.protKey, prot, nil)
		if !errors.Is(err, keys.ErrCorruptVault) || errors.Is(err, keys.ErrIncorrectPassword) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	short, _ := seed.EncryptBytes(seedFor(t, f.stretched), make([]byte, 63))
	if _, err := keys.Unlock(f.stretched, short, f.protPriv, nil); !errors.Is(err, keys.ErrCorruptVault) || errors.Is(err, keys.ErrIncorrectPassword) {
		t.Fatalf("short user key: %v", err)
	}
}

func TestCheckPrivateKeyAndOrgKey(t *testing.T) {
	f := newFixture(t)
	v, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	if err := v.CheckPrivateKey(f.protPriv); err != nil {
		t.Fatal(err)
	}
	garbage, _ := seed.EncryptBytes(f.userSeed, []byte("not der"))
	if err := v.CheckPrivateKey(garbage); !errors.Is(err, keys.ErrCorruptVault) {
		t.Fatalf("garbage: %v", err)
	}
	other, der := loadRSA(t, "rsa1024.pem")
	_ = other
	small, _ := seed.EncryptBytes(f.userSeed, der)
	if err := v.CheckPrivateKey(small); !errors.Is(err, keys.ErrCorruptVault) {
		t.Fatalf("small key: %v", err)
	}
	if err := v.CheckOrgKey(f.protOrg); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckOrgKey(rsaEncrypt(t, &f.priv.PublicKey, make([]byte, 63))); err == nil {
		t.Fatal("63 byte org key accepted")
	}
	if err := v.CheckOrgKey("nonsense"); err == nil {
		t.Fatal("nonsense accepted")
	}
	v.MarkOrgUnavailable("o1")
	if _, err := v.Encrypt([]byte("x"), "o1"); !errors.Is(err, keys.ErrOrgKeyUnavailable) {
		t.Fatal(err)
	}
	v.Destroy()
	if err := v.CheckPrivateKey(f.protPriv); !errors.Is(err, keys.ErrLocked) {
		t.Fatal(err)
	}
}
