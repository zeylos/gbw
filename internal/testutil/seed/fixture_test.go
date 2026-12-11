package seed

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The recorded fixture (test/fixture) holds answers of a real Vaultwarden. Only the right key derivation,
// the right MAC and the right RSA padding decrypt them, so they are known-answer tests that no code of
// this package produced.

const fixtureDir = "../../../test/fixture"

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

type fixtureSync struct {
	Profile struct {
		Key           string `json:"key"`
		PrivateKey    string `json:"privateKey"`
		Organizations []struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"organizations"`
	} `json:"profile"`
	Ciphers []struct {
		ID             string  `json:"id"`
		Name           string  `json:"name"`
		Key            *string `json:"key"`
		OrganizationID *string `json:"organizationId"`
	} `json:"ciphers"`
}

func TestFixtureKnownAnswers(t *testing.T) {
	var res Result
	readJSON(t, filepath.Join(fixtureDir, "seed.json"), &res)
	if len(res.Accounts) < 4 {
		t.Fatalf("%d accounts in the fixture", len(res.Accounts))
	}
	userKeys := map[string]Key{}
	for _, a := range res.Accounts {
		t.Run(a.Name, func(t *testing.T) {
			dir := filepath.Join(fixtureDir, a.Name)
			var pre struct {
				Kdf, KdfIterations, KdfMemory, KdfParallelism int
			}
			readJSON(t, filepath.Join(dir, "prelogin.json"), &pre)
			kdf := KDF{Type: pre.Kdf, Iterations: pre.KdfIterations, Memory: pre.KdfMemory, Parallelism: pre.KdfParallelism}
			if kdf != a.KDF {
				t.Fatalf("prelogin %+v, seed %+v", kdf, a.KDF)
			}
			switch a.Name {
			case "bob":
				if kdf != (KDF{Type: KDFArgon2id, Iterations: 3, Memory: 64, Parallelism: 4}) {
					t.Fatalf("bob KDF %+v", kdf)
				}
			case "alice":
				if kdf != (KDF{Type: KDFPBKDF2, Iterations: 600000}) {
					t.Fatalf("alice KDF %+v", kdf)
				}
			}
			var token struct {
				Key string `json:"Key"`
			}
			readJSON(t, filepath.Join(dir, "token.json"), &token)
			mk, err := MasterKey(a.MasterPassword, a.Email, kdf)
			if err != nil {
				t.Fatal(err)
			}
			stretched, err := StretchKey(mk)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := DecryptBytes(stretched, token.Key)
			if err != nil {
				t.Fatalf("the token Key does not decrypt with the derived key: %v", err)
			}
			userKey, err := KeyFromBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			userKeys[a.Name] = userKey

			var sync fixtureSync
			readJSON(t, filepath.Join(dir, "sync.json"), &sync)
			if sync.Profile.Key != token.Key {
				t.Fatal("profile key and token Key differ")
			}
			names := map[string]string{}
			for _, c := range a.Ciphers {
				names[c.ID] = c.Name
			}
			var org Key
			if len(sync.Profile.Organizations) > 0 {
				der, err := DecryptBytes(userKey, sync.Profile.PrivateKey)
				if err != nil {
					t.Fatalf("private key: %v", err)
				}
				pk, err := x509.ParsePKCS8PrivateKey(der)
				if err != nil {
					t.Fatal(err)
				}
				orgRaw, err := DecryptRSA(pk.(*rsa.PrivateKey), sync.Profile.Organizations[0].Key)
				if err != nil {
					t.Fatalf("type 4 organization key: %v", err)
				}
				if org, err = KeyFromBytes(orgRaw); err != nil {
					t.Fatal(err)
				}
			}
			checked, withItemKey := 0, 0
			for _, c := range sync.Ciphers {
				want, ok := names[c.ID]
				if !ok {
					continue
				}
				parent := userKey
				if c.OrganizationID != nil {
					parent = org
				}
				k := parent
				if c.Key != nil {
					ik, err := DecryptBytes(parent, *c.Key)
					if err != nil {
						t.Fatalf("item key of %q: %v", want, err)
					}
					if k, err = KeyFromBytes(ik); err != nil {
						t.Fatal(err)
					}
					withItemKey++
				}
				got, err := DecryptString(k, c.Name)
				if err != nil || got != want {
					t.Fatalf("name of %s: %q, %v, want %q", c.ID, got, err, want)
				}
				checked++
			}
			if checked == 0 {
				t.Fatal("no cipher was checked")
			}
			t.Logf("%s: %d names decrypted, %d with an item key, %d organizations", a.Name, checked, withItemKey, len(sync.Profile.Organizations))
			if a.Name == "alice" && (withItemKey < 4 || len(sync.Profile.Organizations) != 1) {
				t.Fatalf("alice: %d item keys, %d organizations", withItemKey, len(sync.Profile.Organizations))
			}
		})
	}
}

func TestFixtureHoldsSeededCiphers(t *testing.T) {
	var res Result
	readJSON(t, filepath.Join(fixtureDir, "seed.json"), &res)
	for _, a := range res.Accounts {
		sync, err := os.ReadFile(filepath.Join(fixtureDir, a.Name, "sync.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := (&Recording{Sync: sync}).Verify(a); err != nil {
			t.Errorf("%s: %v", a.Name, err)
		}
	}
}

func TestFixtureTwoFactor(t *testing.T) {
	var res Result
	readJSON(t, filepath.Join(fixtureDir, "seed.json"), &res)
	for _, a := range res.Accounts {
		if a.TwoFactor == nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(fixtureDir, a.Name, "token-2fa-required.json"))
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Providers []string `json:"TwoFactorProviders"`
		}
		if err := json.Unmarshal(b, &body); err != nil || len(body.Providers) != 1 || body.Providers[0] != "0" {
			t.Fatalf("%s: %s %v", a.Name, b, err)
		}
		return
	}
	t.Fatal("no account with a second factor in the fixture")
}

func TestTOTPCode(t *testing.T) {
	// RFC 6238 appendix B: the SHA-1 secret "12345678901234567890" at time 59 gives 94287082 with 8 digits.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got, err := TOTPCode(secret, TOTPStep(time.Unix(59, 0))); err != nil || got != "287082" {
		t.Fatalf("%q %v", got, err)
	}
	if got, _ := TOTPCode(secret, TOTPStep(time.Unix(1111111109, 0))); got != "081804" {
		t.Fatalf("%q", got)
	}
	if _, err := TOTPCode("not base32!", 1); err == nil {
		t.Fatal("bad secret accepted")
	}
}
