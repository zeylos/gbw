package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

type seedFile struct {
	BaseURL  string `json:"baseUrl"`
	Accounts []struct {
		Name           string `json:"name"`
		Email          string `json:"email"`
		MasterPassword string `json:"masterPassword"`
		UserID         string `json:"userId"`
		Ciphers        []struct {
			Deleted bool `json:"deleted"`
		} `json:"ciphers"`
	} `json:"accounts"`
}

func loadSeed(t *testing.T) *seedFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixture", "seed.json"))
	if err == nil {
		var s seedFile
		if json.Unmarshal(b, &s) == nil && len(s.Accounts) > 0 {
			return &s
		}
	}
	t.Skip("no seed file")
	return nil
}

func TestLiveVaultwarden(t *testing.T) {
	seed := loadSeed(t)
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

	hc, err := tlspolicy.NewClient(tlspolicy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{HTTP: hc, BaseURL: base + "/api", IdentityURL: base + "/identity", NotificationsURL: base + "/notifications", UIURL: base,
		DeviceID: "5d0a3b1c-0000-4000-8000-00000000a003", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	acc := seed.Accounts[0]
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		lastErr = liveRun(t, c, acc.Email, acc.MasterPassword, acc.UserID, len(acc.Ciphers))
		if lastErr == nil {
			return
		}
		t.Logf("attempt %d: %v", attempt+1, lastErr)
	}
	t.Fatal(lastErr)
}

func liveRun(t *testing.T, c *Client, email, password, userID string, seeded int) error {
	k, err := c.Prelogin(ctx(t), email)
	if err != nil {
		return err
	}
	p := kdf.Params{Type: kdf.Type(k.Type), Iterations: k.Iterations, Memory: k.Memory, Parallelism: k.Parallelism}
	pw := []byte(password)
	mk, err := kdf.MasterKey(pw, email, p, false)
	if err != nil {
		return err
	}
	defer mk.Destroy()
	hash, err := kdf.PasswordHash(mk, pw)
	if err != nil {
		return err
	}
	defer hash.Destroy()
	tok, err := c.LoginPassword(ctx(t), email, hash, nil)
	if err != nil {
		return err
	}
	res, err := c.Sync(ctx(t), tok.AccessToken)
	if err != nil {
		return err
	}
	t.Logf("sync: %d entries (seed lists %d ciphers), %d folders, %d org keys, warnings %v", len(res.Entries), seeded, len(res.Folders), len(res.OrgKeys), res.Warnings)
	if len(res.Entries) == 0 || len(res.Warnings) != 0 {
		return errors.New("empty sync or warnings")
	}
	for _, e := range res.Entries {
		if e.Name == "" || e.Type == "" {
			return errors.New("incomplete entry")
		}
	}
	if SubjectFromToken(tok.AccessToken) == "" {
		t.Error("access token has no sub claim")
	}

	st, err := kdf.Stretch(mk)
	if err != nil {
		return err
	}
	defer st.Destroy()
	vault, err := keys.Unlock(st, res.Key, res.PrivateKey, res.OrgKeys)
	if err != nil {
		return err
	}
	defer vault.Destroy()
	pt, err := vault.Decrypt(res.Entries[0].Name, res.Entries[0].Key, "")
	if err == nil && len(pt) == 0 {
		return errors.New("empty name")
	}
	if _, err := c.Folders(ctx(t), tok.AccessToken); err != nil {
		return err
	}

	na, err := c.WithRefresh(ctx(t), "not-a-token", tok.RefreshToken, func(a string) error {
		_, err := c.Sync(ctx(t), a)
		return err
	})
	if err != nil || na == "" {
		return errors.New("WithRefresh: " + err.Error())
	}

	if os.Getenv("GBW_SMOKE_WRITE") == "1" {
		return liveWrite(t, c, vault, na)
	}
	return nil
}

func liveWrite(t *testing.T, c *Client, vault *keys.Vault, access string) error {
	enc := func(s string) *string {
		v, err := vault.Encrypt([]byte(s), "")
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	name := *enc("gbw-api-smoke")
	if err := c.AddCipher(ctx(t), access, CipherWrite{Type: db.TypeLogin, Name: name, Login: &db.Login{Username: enc("u"), Password: enc("p")}}); err != nil {
		return err
	}
	res, err := c.Sync(ctx(t), access)
	if err != nil {
		return err
	}
	for _, e := range res.Entries {
		if e.Name == name {
			if err := c.EditCipher(ctx(t), access, e.ID, CipherWrite{Type: db.TypeLogin, Name: name, Login: &db.Login{Username: enc("u2")}}); err != nil {
				return err
			}
			if err := c.TrashCipher(ctx(t), access, e.ID); err != nil {
				return err
			}
			after, err := c.Sync(ctx(t), access)
			if err != nil {
				return err
			}
			for _, x := range after.Entries {
				if x.ID == e.ID {
					return errors.New("a trashed cipher is still in the sync result")
				}
			}
			return c.RemoveCipher(ctx(t), access, e.ID)
		}
	}
	return errors.New("added cipher not found")
}
