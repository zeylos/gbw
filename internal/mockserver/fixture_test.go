package mockserver_test

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// The fixture test runs when test/fixture exists (a recorded Vaultwarden that `make golden` writes).
func TestFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "test", "fixture")
	if _, err := os.Stat(filepath.Join(dir, "seed.json")); err != nil {
		t.Skip("test/fixture is absent: record it with `make golden` to enable this test")
	}
	srv := newServer(t, mockserver.Options{LenientEncryptedFor: true})
	accts := srv.LoadFixture(dir)
	rawSeed, err := os.ReadFile(filepath.Join(dir, "seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var res seed.Result
	if err := json.Unmarshal(rawSeed, &res); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]string{}
	for _, sa := range res.Accounts {
		if sa.TwoFactor != nil {
			secrets[strings.ToLower(sa.Email)] = sa.TwoFactor.Secret
		}
	}
	if len(accts) != len(res.Accounts) {
		t.Fatalf("%d accounts, seed has %d", len(accts), len(res.Accounts))
	}
	if len(accts) < 4 {
		t.Fatalf("%d accounts", len(accts))
	}
	for _, a := range accts {
		t.Run(a.Email(), func(t *testing.T) {
			recorded := func(name string) jsonObj {
				b, err := os.ReadFile(filepath.Join(dir, a.Email()[:len(a.Email())-len("@example.com")], name))
				if err != nil {
					t.Fatal(err)
				}
				var o jsonObj
				if err := json.Unmarshal(b, &o); err != nil {
					t.Fatal(err)
				}
				return o
			}
			c := newClient(t, srv)
			st, pre := c.doJSON("POST", "/identity/accounts/prelogin", jsonObj{"email": a.Email()})
			if st != 200 || !reflect.DeepEqual(pre, recorded("prelogin.json")) {
				t.Fatal("prelogin differs", pre)
			}
			// A wrong hash does not log in.
			if st, _ := c.login(a, map[string][]string{"password": {"AAAA"}}); st != 400 {
				t.Fatal(st)
			}
			var tok jsonObj
			if secret := secrets[a.Email()]; secret != "" {
				st, body := c.login(a, nil)
				provs, _ := twoFactorBody(t, body)
				if st != 400 || len(provs) != 1 || provs[0] != "0" {
					t.Fatal("no 2FA challenge:", st, body)
				}
				code := mockserver.TOTPCode(secret, time.Now())
				st, tok = c.login(a, url.Values{"twoFactorToken": {code}, "twoFactorProvider": {"0"}})
				if st != 200 {
					t.Fatal("2FA login:", st, tok)
				}
			} else {
				tok = c.mustLogin(a)
			}
			rec := recorded("token.json")
			if tok["Key"] != rec["Key"] || tok["PrivateKey"] != rec["PrivateKey"] || tok["access_token"] == rec["access_token"] {
				t.Fatal("token body")
			}
			uk := userKey(t, a, str(t, tok["Key"]))
			doc := c.sync()
			if !reflect.DeepEqual(doc, recorded("sync.json")) {
				t.Fatal("sync body differs from the recording")
			}
			cs := list(t, doc["ciphers"])
			if len(cs) == 0 {
				t.Fatal("no ciphers")
			}
			for _, ci := range cs {
				co := object(t, ci)
				if co["organizationId"] != nil {
					continue
				}
				k := uk
				if ik, ok := co["key"].(string); ok {
					raw, err := seed.DecryptBytes(uk, ik)
					if err != nil {
						t.Fatal("item key:", err)
					}
					if k, err = seed.KeyFromBytes(raw); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := seed.DecryptString(k, str(t, co["name"])); err != nil {
					t.Fatal("cannot decrypt a recorded name:", err)
				}
			}
			// The SSH gate also holds for the recorded data.
			c.hdr.Set("Bitwarden-Client-Version", "1.15.0")
			_, old := c.doJSON("GET", "/api/sync", nil)
			for _, ci := range list(t, old["ciphers"]) {
				if object(t, ci)["type"] == 5.0 {
					t.Fatal("ssh key served to an old client")
				}
			}
			// Edit and delete work on recorded ciphers.
			first := object(t, cs[0])
			id := str(t, first["id"])
			put := jsonObj{"type": first["type"], "name": first["name"], "folderId": first["folderId"], "organizationId": first["organizationId"],
				"notes": first["notes"], "login": first["login"]}
			if first["type"] == 1.0 {
				if st, b := c.doJSON("PUT", "/api/ciphers/"+id, put); st != 200 {
					t.Fatal(st, b)
				}
			}
			if st, _ := c.do("DELETE", "/api/ciphers/"+id, nil); st != 200 {
				t.Fatal(st)
			}
		})
	}
}

func TestConcurrentClients(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	b := newAccount(t, srv, "b@example.com", mockserver.TwoFactor{TOTPSecret: totpSecret})
	a.AddLogin("seed", "u", "p")
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newClient(t, srv)
			form := loginForm(a, nil)
			st, body := c.doJSON("POST", "/identity/connect/token", form)
			if st != 200 {
				errs <- errString("login")
				return
			}
			c.token = body["access_token"].(string)
			enc := func(s string) string { cs, _ := seed.EncryptString(a.UserKey(), s); return cs }
			for range 10 {
				post := jsonObj{"type": 1, "name": enc("n"), "encryptedFor": a.ID(), "login": jsonObj{"username": enc("u")}}
				if st, _ := c.doJSON("POST", "/api/ciphers", post); st != 200 {
					errs <- errString("post")
					return
				}
				if st, _ := c.doJSON("POST", "/api/folders", jsonObj{"name": enc("f")}); st != 200 {
					errs <- errString("folder")
					return
				}
				if st, _ := c.do("GET", "/api/sync", nil); st != 200 {
					errs <- errString("sync")
					return
				}
				// Another account and the 2FA path run at the same time.
				if st, _ := c.doJSON("POST", "/identity/connect/token", loginForm(b, nil)); st != 400 {
					errs <- errString("2fa")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if n := len(a.CipherIDs()); n != 1+workers*10 {
		t.Fatalf("%d ciphers", n)
	}
	if n := len(a.FolderIDs()); n != workers*10 {
		t.Fatalf("%d folders", n)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
