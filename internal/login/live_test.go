package login_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

type liveSeed struct {
	BaseURL  string `json:"baseUrl"`
	Accounts []struct {
		Name           string `json:"name"`
		Email          string `json:"email"`
		MasterPassword string `json:"masterPassword"`
		Ciphers        []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Login *struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"login"`
		} `json:"ciphers"`
	} `json:"accounts"`
}

func readLiveSeed(t *testing.T) liveSeed {
	t.Helper()
	raw, err := os.ReadFile("../../test/fixture/seed.json")
	if err != nil {
		t.Skipf("no seed file: %v", err)
	}
	var s liveSeed
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestLiveVaultwarden runs Login, Sync, and Unlock against the Vaultwarden of the test harness.
func TestLiveVaultwarden(t *testing.T) {
	base := os.Getenv("GBW_LIVE_URL")
	if base == "" {
		base = "http://127.0.0.1:8000"
	}
	probe := http.Client{Timeout: 2 * time.Second}
	resp, err := probe.Get(base + "/alive")
	if err != nil {
		t.Skipf("no server at %s: %v", base, err)
	}
	resp.Body.Close()
	for _, name := range []string{"alice", "bob"} {
		t.Run(name, func(t *testing.T) {
			var last error
			for attempt := 0; attempt < 2; attempt++ {
				if attempt > 0 {
					time.Sleep(2 * time.Second)
				}
				if last = liveRun(t, base, name); last == nil {
					return
				}
				t.Logf("attempt %d: %v", attempt+1, last)
			}
			t.Fatal(last)
		})
	}
}

func liveRun(t *testing.T, base, name string) error {
	seed := readLiveSeed(t)
	cfg := config.Default()
	cfg.BaseURLRaw = &base
	hc, err := tlspolicy.NewClient(tlspolicy.Options{})
	if err != nil {
		return err
	}
	client, err := api.New(api.Options{HTTP: hc, BaseURL: cfg.BaseURL(), IdentityURL: cfg.IdentityURL(),
		DeviceID: "5d0a3b1c-0000-4000-8000-00000000a0f1", Version: "test"})
	if err != nil {
		return err
	}
	deps := login.Deps{API: client, Config: cfg, Prompter: &fakePrompter{}}
	for _, acct := range seed.Accounts {
		if acct.Name != name {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		sess, err := login.Login(ctx, deps, acct.Email, pw(t, acct.MasterPassword))
		if err != nil {
			return err
		}
		d := login.NewDBFromSession(sess)
		v, warns, err := login.Establish(ctx, deps, d, acct.Email, pw(t, acct.MasterPassword))
		if err != nil {
			return err
		}
		defer v.Destroy()
		if len(warns) != 0 {
			t.Logf("warnings: %v", warns)
		}
		if err := d.Verify(v); err != nil {
			return err
		}
		v2, err := login.Unlock(d, cfg, acct.Email, pw(t, acct.MasterPassword))
		if err != nil {
			return err
		}
		v2.Destroy()
		// The differential runs change the entries on the shared server: only properties that survive them are checked.
		decrypted := 0
		for _, e := range d.Entries {
			org := ""
			if e.OrgID != nil {
				org = *e.OrgID
			}
			nm, err := v.Decrypt(e.Name, e.Key, org)
			if err != nil {
				return err
			}
			if len(nm) == 0 {
				t.Fatal("an entry has an empty name")
			}
			if e.Login != nil && e.Login.Password != nil {
				if _, err := v.Decrypt(*e.Login.Password, e.Key, org); err != nil {
					return err
				}
			}
			decrypted++
		}
		if decrypted == 0 {
			t.Fatal("the db has no entry")
		}
		_, err = login.Unlock(d, cfg, acct.Email, pw(t, "wrong password"))
		if err == nil {
			t.Fatal("wrong password unlocked")
		}
		return nil
	}
	t.Skipf("account %s is not in the seed", name)
	return nil
}
