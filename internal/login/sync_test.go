package login_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

var baseNames = []string{"github", "gitlab", "bank", "acme-item"}

// syncEnv logs in, syncs, and unlocks an account with three personal logins and one organization login.
func syncEnv(t *testing.T) (*env, *db.DB, *keys.Vault) {
	t.Helper()
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	e.acct.AddFolder("work")
	e.acct.AddLogin("github", "octo", "pw1", "https://github.com")
	e.acct.AddLogin("gitlab", "octo", "pw2", "https://gitlab.com")
	e.acct.AddLogin("bank", "octo", "pw3")
	e.acct.AddOrg("acme").AddLogin("acme-item", "u", "p")
	d, _ := seedDB(t, e)
	v, warns, err := login.Establish(context.Background(), e.deps, d, testEmail, pw(t, testPassword))
	if err != nil || len(warns) != 0 {
		t.Fatalf("establish: %v %v", err, warns)
	}
	t.Cleanup(v.Destroy)
	if len(d.Entries) != 4 {
		t.Fatalf("want 4 entries, got %d", len(d.Entries))
	}
	return e, d, v
}

// snapshot serialises everything except the two tokens.
func snapshot(t *testing.T, d *db.DB) string {
	t.Helper()
	c := *d
	c.AccessToken, c.RefreshToken = nil, nil
	b, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func names(t *testing.T, d *db.DB, v *keys.Vault) []string {
	t.Helper()
	var out []string
	for _, e := range d.Entries {
		org := ""
		if e.OrgID != nil {
			org = *e.OrgID
		}
		pt, err := v.Decrypt(e.Name, e.Key, org)
		if err != nil {
			t.Fatalf("entry %s does not decrypt: %v", e.ID, err)
		}
		out = append(out, string(pt))
	}
	slices.Sort(out)
	return out
}

func checkConsistent(t *testing.T, d *db.DB, v *keys.Vault) {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	back, err := db.Parse(raw)
	if err != nil {
		t.Fatalf("the db does not load again: %v", err)
	}
	if err := back.Verify(v); err != nil {
		t.Fatalf("MAC: %v", err)
	}
	ids := map[string]bool{}
	for _, e := range d.Entries {
		if ids[e.ID] {
			t.Fatalf("duplicate id %s", e.ID)
		}
		ids[e.ID] = true
	}
}

func TestSyncFaults(t *testing.T) {
	tests := []struct {
		name string
		f    mockserver.Fault
		// ok: the sync succeeds with some entries; otherwise it must fail and keep the db.
		ok       bool
		warnings bool
		timeout  time.Duration
	}{
		{name: "unknown cipher type", f: mockserver.SyncUnknownCipherType(99), ok: true, warnings: true},
		{name: "unknown uri match", f: mockserver.SyncUnknownEnum("uriMatch", 77), ok: true, warnings: true},
		{name: "unknown field type", f: mockserver.SyncUnknownEnum("fieldType", 77), ok: true, warnings: true},
		{name: "unknown linked id", f: mockserver.SyncUnknownEnum("linkedId", 9999), ok: true, warnings: true},
		{name: "unknown reprompt", f: mockserver.SyncUnknownEnum("reprompt", 5), ok: true, warnings: true},
		{name: "missing names", f: mockserver.SyncDelete("ciphers.*.name"), ok: true, warnings: true},
		{name: "missing ids", f: mockserver.SyncDelete("ciphers.*.id"), ok: true, warnings: true},
		{name: "missing profile key", f: mockserver.SyncDelete("profile.key")},
		{name: "missing private key", f: mockserver.SyncDelete("profile.privateKey")},
		{name: "missing ciphers", f: mockserver.SyncDelete("ciphers")},
		{name: "duplicate ids", f: mockserver.SyncDuplicateIDs(), ok: true, warnings: true},
		{name: "wrong types", f: mockserver.SyncWrongTypes()},
		{name: "private key MAC stripped", f: mockserver.SyncStripMAC("profile.privateKey")},
		{name: "profile key garbage", f: mockserver.SyncSet("profile.key", "garbage")},
		{name: "ciphers null", f: mockserver.SyncSet("ciphers", nil)},
		{name: "invalid utf8", f: mockserver.SyncInvalidUTF8(), ok: true},
		{name: "deep nesting", f: mockserver.SyncDeepNesting(200000)},
		{name: "huge body", f: mockserver.SyncHugeBody(api.MaxSyncResponse + 1<<20)},
		{name: "close mid body", f: mockserver.CloseMidBody().On("GET", "/api/sync")},
		{name: "short content length", f: mockserver.WrongContentLength(100).On("GET", "/api/sync")},
		{name: "extra bytes", f: mockserver.WrongContentLength(-5).On("GET", "/api/sync")},
		{name: "never finishes", f: mockserver.NeverFinishBody().On("GET", "/api/sync"), timeout: time.Second},
		{name: "slow drip", f: mockserver.SlowDrip(64, 20*time.Millisecond).On("GET", "/api/sync"), timeout: time.Second},
		{name: "status 500", f: mockserver.ServerError().On("GET", "/api/sync")},
		{name: "status 503", f: mockserver.ServiceUnavailable().On("GET", "/api/sync")},
		{name: "status 429", f: mockserver.TooManyRequests(1).On("GET", "/api/sync")},
		{name: "status 403", f: mockserver.HTTPStatus(403).On("GET", "/api/sync")},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e, d, v := syncEnv(t)
			before := snapshot(t, d)
			e.srv.Fault(c.f.On("GET", "/api/sync"))
			ctx := context.Background()
			if c.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, c.timeout)
				defer cancel()
			}
			start := time.Now()
			warns, err := login.Sync(ctx, e.deps, d, v)
			if c.timeout > 0 && time.Since(start) > c.timeout+3*time.Second {
				t.Fatalf("the deadline was not honoured: %v", time.Since(start))
			}
			if !c.ok {
				if err == nil {
					t.Fatalf("a hostile sync must fail (warnings %v)", warns)
				}
				if got := snapshot(t, d); got != before {
					t.Fatal("a failed sync changed the db")
				}
				checkConsistent(t, d, v)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.warnings && len(warns) == 0 {
				t.Fatal("no warning")
			}
			checkConsistent(t, d, v)
			if c.warnings || c.name == "invalid utf8" {
				return
			}
			if got := names(t, d, v); !slices.Equal(got, sortedCopy(baseNames)) {
				t.Fatalf("names %v", got)
			}
		})
	}
}

func sortedCopy(s []string) []string { c := slices.Clone(s); slices.Sort(c); return c }

func TestSyncValidEntriesSurvive(t *testing.T) {
	e, d, v := syncEnv(t)
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		c := doc["ciphers"].([]any)
		c[0].(map[string]any)["type"] = 42
		for _, k := range []string{"login", "card", "identity", "secureNote", "sshKey"} {
			c[0].(map[string]any)[k] = nil
		}
		c[1].(map[string]any)["name"] = 7
	}).On("GET", "/api/sync"))
	warns, err := login.Sync(context.Background(), e.deps, d, v)
	if err != nil || len(warns) < 2 {
		t.Fatalf("%v %v", err, warns)
	}
	if len(d.Entries) != 2 {
		t.Fatalf("entries: %d", len(d.Entries))
	}
	checkConsistent(t, d, v)
	_ = names(t, d, v)
}

func TestSyncOrgKeyUndecryptable(t *testing.T) {
	e, d, v := syncEnv(t)
	orgKey := d.ProtectedOrgKeys
	e.srv.Fault(mockserver.SyncOrgKeyUndecryptable().On("GET", "/api/sync"))
	warns, err := login.Sync(context.Background(), e.deps, d, v)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warns, func(s string) bool { return strings.Contains(s, "organization key") && strings.Contains(s, "skipped") }) {
		t.Fatalf("no warning: %v", warns)
	}
	if len(d.ProtectedOrgKeys) != len(orgKey) {
		t.Fatalf("the old org key must stay: %v", d.ProtectedOrgKeys)
	}
	v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatalf("unlock must work: %v", err)
	}
	v2.Destroy()
}

func TestSyncOrgKeyUndecryptableForNewOrg(t *testing.T) {
	e, d, v := syncEnv(t)
	o := e.acct.AddOrg("evil")
	o.AddLogin("evil-item", "u", "p")
	e.srv.Fault(mockserver.SyncSet("profile.organizations.*.key", "4.AAAA").On("GET", "/api/sync"))
	warns, err := login.Sync(context.Background(), e.deps, d, v)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warns, func(s string) bool { return strings.Contains(s, o.ID()) && strings.Contains(s, "skipped") }) {
		t.Fatalf("the warning must name the org: %v", warns)
	}
	if _, ok := d.ProtectedOrgKeys[o.ID()]; ok {
		t.Fatal("a bad org key was stored")
	}
	found := false
	for _, en := range d.Entries {
		if en.OrgID != nil && *en.OrgID == o.ID() {
			found = true
			if _, err := v.Decrypt(en.Name, en.Key, o.ID()); !errors.Is(err, keys.ErrOrgKeyUnavailable) {
				t.Fatalf("got %v", err)
			}
		}
	}
	if !found {
		t.Fatal("no entry of the new org")
	}
}

func TestSyncSwappedProtectedKeyRefused(t *testing.T) {
	e, d, v := syncEnv(t)
	before := snapshot(t, d)
	fake := "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	e.srv.Fault(mockserver.SyncSet("profile.key", fake).On("GET", "/api/sync"))
	e.acct.AddLogin("late", "u", "p")
	_, err := login.Sync(context.Background(), e.deps, d, v)
	if !errors.Is(err, login.ErrAccountKeyChanged) {
		t.Fatalf("got %v", err)
	}
	if snapshot(t, d) != before {
		t.Fatal("the db changed")
	}
	e.srv.ClearFaults()
	v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatalf("unlock after the refused sync: %v", err)
	}
	v2.Destroy()
}

func TestSyncSwappedPrivateKeyRefused(t *testing.T) {
	e, d, v := syncEnv(t)
	before := snapshot(t, d)
	swap, err := seed.EncryptBytes(e.acct.UserKey(), []byte("not a pkcs8 key"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Fault(mockserver.SyncSet("profile.privateKey", swap).On("GET", "/api/sync"))
	_, err = login.Sync(context.Background(), e.deps, d, v)
	if !errors.Is(err, login.ErrBadServerKeys) {
		t.Fatalf("got %v", err)
	}
	if snapshot(t, d) != before {
		t.Fatal("the db changed")
	}
	v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatalf("unlock after the refused sync: %v", err)
	}
	v2.Destroy()
}

func TestSyncInjectedOrgWarns(t *testing.T) {
	e, d, v := syncEnv(t)
	o := e.acct.AddOrg("injected")
	warns, err := login.Sync(context.Background(), e.deps, d, v)
	if err != nil {
		t.Fatal(err)
	}
	want := "new organization " + o.ID() + " in the sync data"
	if !slices.Contains(warns, want) {
		t.Fatalf("want %q in %v", want, warns)
	}
	warns, err = login.Sync(context.Background(), e.deps, d, v)
	if err != nil || slices.Contains(warns, want) {
		t.Fatalf("the warning must appear once: %v %v", warns, err)
	}
}

func TestSyncLockedKeepsKeyMaterial(t *testing.T) {
	e, d, _ := syncEnv(t)
	k, p := *d.ProtectedKey, *d.ProtectedPrivateKey
	orgs := map[string]string{}
	for id, s := range d.ProtectedOrgKeys {
		orgs[id] = s
	}
	fake := "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		doc["profile"].(map[string]any)["key"] = fake
		doc["profile"].(map[string]any)["privateKey"] = fake
	}).On("GET", "/api/sync"))
	e.acct.AddOrg("new-org")
	if _, err := login.Sync(context.Background(), e.deps, d, nil); err != nil {
		t.Fatal(err)
	}
	if *d.ProtectedKey != k || *d.ProtectedPrivateKey != p || len(d.ProtectedOrgKeys) != len(orgs) {
		t.Fatal("the key material changed while locked")
	}
	for id, s := range orgs {
		if d.ProtectedOrgKeys[id] != s {
			t.Fatal("org key changed")
		}
	}
	e.srv.ClearFaults()
	v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	v2.Destroy()
}

func TestSyncManyCiphers(t *testing.T) {
	t.Run("40k succeed", func(t *testing.T) {
		e, d, v := syncEnv(t)
		e.srv.Fault(mockserver.SyncManyCiphers(40000).On("GET", "/api/sync"))
		start := time.Now()
		if _, err := login.Sync(context.Background(), e.deps, d, v); err != nil {
			t.Fatal(err)
		}
		t.Logf("40k ciphers: %v", time.Since(start))
		if time.Since(start) > sync40kLimit || len(d.Entries) != 40000 {
			t.Fatalf("%v, %d entries", time.Since(start), len(d.Entries))
		}
		if err := d.Verify(v); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("100k", func(t *testing.T) {
		e, d, v := syncEnv(t)
		before := snapshot(t, d)
		e.srv.Fault(mockserver.SyncManyCiphers(100000).On("GET", "/api/sync"))
		start := time.Now()
		_, err := login.Sync(context.Background(), e.deps, d, v)
		t.Logf("100k ciphers: %v, err %v, %d entries", time.Since(start), err, len(d.Entries))
		if time.Since(start) > 60*time.Second {
			t.Fatalf("too slow: %v", time.Since(start))
		}
		// The 64 MiB response limit refuses a body of this size: the db must then stay unchanged.
		if err != nil {
			if !errors.Is(err, api.ErrResponseTooLarge) || snapshot(t, d) != before {
				t.Fatal(err)
			}
			return
		}
		if len(d.Entries) != 100000 || d.Verify(v) != nil {
			t.Fatalf("%d entries", len(d.Entries))
		}
	})
}

func TestSyncRefresh(t *testing.T) {
	t.Run("401 once, refresh, success", func(t *testing.T) {
		e, d, v := syncEnv(t)
		old := *d.AccessToken
		e.srv.ExpireAccessTokens()
		warns, err := login.Sync(context.Background(), e.deps, d, v)
		if err != nil || len(warns) != 0 {
			t.Fatalf("%v %v", err, warns)
		}
		if *d.AccessToken == old {
			t.Fatal("the new access token was not stored")
		}
		if err := d.Verify(v); err != nil {
			t.Fatalf("a token change must not break the MAC: %v", err)
		}
		for _, r := range e.srv.RequestsTo("POST", "/identity/connect/token") {
			if r.Form.Get("grant_type") == "refresh_token" {
				return
			}
		}
		t.Fatal("no refresh request")
	})
	t.Run("refresh fails", func(t *testing.T) {
		e, d, v := syncEnv(t)
		before, old := snapshot(t, d), *d.AccessToken
		e.srv.ExpireAccessTokens()
		e.srv.Fault(mockserver.RefreshFails())
		if _, err := login.Sync(context.Background(), e.deps, d, v); err == nil {
			t.Fatal("must fail")
		}
		if snapshot(t, d) != before || *d.AccessToken != old {
			t.Fatal("db changed")
		}
	})
	t.Run("refresh answer is not JSON", func(t *testing.T) {
		e, d, v := syncEnv(t)
		before := snapshot(t, d)
		e.srv.ExpireAccessTokens()
		e.srv.Fault(mockserver.RefreshNonJSON())
		if _, err := login.Sync(context.Background(), e.deps, d, v); err == nil || snapshot(t, d) != before {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("401 again after refresh", func(t *testing.T) {
		e, d, v := syncEnv(t)
		e.srv.Fault(mockserver.Unauthorized().On("GET", "/api/sync"))
		before, calls := snapshot(t, d), len(e.srv.RequestsTo("GET", "/api/sync"))
		_, err := login.Sync(context.Background(), e.deps, d, v)
		if !errors.Is(err, api.ErrRequestUnauthorized) || snapshot(t, d) != before {
			t.Fatalf("got %v", err)
		}
		if n := len(e.srv.RequestsTo("GET", "/api/sync")) - calls; n != 2 {
			t.Fatalf("sync requests: %d", n)
		}
	})
	t.Run("locked sync stores the token without a MAC claim", func(t *testing.T) {
		e, d, _ := syncEnv(t)
		e.srv.ExpireAccessTokens()
		if _, err := login.Sync(context.Background(), e.deps, d, nil); err != nil {
			t.Fatal(err)
		}
		if d.MAC != "" {
			t.Fatal("a locked sync must clear the MAC")
		}
	})
}

func TestRedirectsNeverCarryCredentials(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run("sync "+string(rune('0'+status/100))+"xx", func(t *testing.T) {
			e, d, v := syncEnv(t)
			sink := mockserver.NewSink(t)
			e.srv.Fault(mockserver.Redirect(status, sink.URL()+"/steal").On("GET", "/api/sync"))
			before := snapshot(t, d)
			if _, err := login.Sync(context.Background(), e.deps, d, v); err == nil || snapshot(t, d) != before {
				t.Fatalf("got %v", err)
			}
			if sink.ReceivedCredentials() || len(sink.Requests()) != 0 {
				t.Fatalf("the second server got %+v", sink.Requests())
			}
		})
	}
	t.Run("login", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
		sink := mockserver.NewSink(t)
		e.srv.Fault(mockserver.Redirect(307, sink.URL()+"/steal").On("POST", "/identity/connect/token"))
		if _, err := e.login(testPassword); err == nil {
			t.Fatal("must fail")
		}
		if sink.ReceivedCredentials() || len(sink.Requests()) != 0 {
			t.Fatalf("the second server got %+v", sink.Requests())
		}
	})
	t.Run("refresh", func(t *testing.T) {
		e, d, v := syncEnv(t)
		sink := mockserver.NewSink(t)
		e.srv.ExpireAccessTokens()
		e.srv.Fault(mockserver.Redirect(307, sink.URL()+"/steal").On("POST", "/identity/connect/token"))
		if _, err := login.Sync(context.Background(), e.deps, d, v); err == nil {
			t.Fatal("must fail")
		}
		if sink.ReceivedCredentials() || len(sink.Requests()) != 0 {
			t.Fatalf("the second server got %+v", sink.Requests())
		}
	})
}

func TestRegister(t *testing.T) {
	o := newEnv(t, mockserver.Options{Flavor: mockserver.Official}, mockserver.AccountConfig{})
	err := login.Register(context.Background(), o.deps, testEmail, o.acct.ClientID(), pw(t, "wrong-secret"))
	mustAs[*api.ErrIncorrectAPIKey](t, err)
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	// Vaultwarden gives a generic 400 for a wrong key, as rbw sees it.
	err = login.Register(context.Background(), e.deps, testEmail, e.acct.ClientID(), pw(t, "wrong-secret"))
	mustAs[*api.ErrRequestFailed](t, err)
	if err := login.Register(context.Background(), e.deps, testEmail, e.acct.ClientID(), pw(t, e.acct.ClientSecret())); err != nil {
		t.Fatal(err)
	}
}

func TestSyncStoresEveryFolder(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	e.acct.AddFolder("empty-folder")
	e.acct.AddLogin("one", "u", "p")
	e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: "two", Folder: "used", Login: &seed.Login{Username: "u"}})
	d, _ := seedDB(t, e)
	v, _, err := login.Establish(context.Background(), e.deps, d, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	var got []string
	for _, f := range d.Folders {
		n, err := v.Decrypt(f.Name, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(n))
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"empty-folder", "used"}) {
		t.Fatalf("folders %v", got)
	}
	if err := d.Verify(v); err != nil {
		t.Fatal(err)
	}
}

// The tokens are outside the db MAC: an attacker can put the tokens of another account into the db.
func TestSyncWithOtherAccountTokensRefused(t *testing.T) {
	e, d, v := syncEnv(t)
	other := e.srv.AddAccount(mockserver.AccountConfig{Email: "mallory@example.com", Password: "mallory-pw", KDF: fastKDF})
	other.AddLogin("planted", "evil", "evil-pw")
	e.refresh()
	sb, err := login.Login(context.Background(), e.deps, "mallory@example.com", pw(t, "mallory-pw"))
	if err != nil {
		t.Fatal(err)
	}
	db2 := login.NewDBFromSession(sb)
	if db2.AccessToken == nil || db2.RefreshToken == nil {
		t.Fatal("the other account has no tokens")
	}
	before := snapshot(t, d)
	d.AccessToken, d.RefreshToken = db2.AccessToken, db2.RefreshToken

	for name, fn := range map[string]func() error{
		"Sync": func() error { _, err := login.Sync(context.Background(), e.deps, d, v); return err },
		"SyncAuthoritative": func() error {
			_, err := login.SyncAuthoritative(context.Background(), e.deps, d, v)
			return err
		},
	} {
		if err := fn(); !errors.Is(err, login.ErrAccountKeyChanged) {
			t.Fatalf("%s: got %v", name, err)
		}
		if snapshot(t, d) != before {
			t.Fatalf("%s: the db changed", name)
		}
	}
}
