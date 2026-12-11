package login_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// forgedVault returns a vault that an attacker prepared through the db file: the private key and the key of the
// organization are keys that the attacker knows.
func forgedVault(t *testing.T) (*env, *db.DB, *mockserver.Org, *seed.KeyPair, seed.Key) {
	t.Helper()
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	e.acct.AddLogin("github", "octo", "pw1")
	org := e.acct.AddOrg("acme")
	org.AddLogin("acme-item", "u", "p")
	d, _ := seedDB(t, e)
	v, _, err := login.Establish(context.Background(), e.deps, d, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	v.Destroy()
	kp, err := seed.NewKeyPair(e.acct.UserKey())
	if err != nil {
		t.Fatal(err)
	}
	evil, err := seed.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := seed.ParsePublicKey(kp.PublicB64)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := seed.EncryptRSA(pub, evil.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	d.ProtectedPrivateKey = &kp.EncryptedPrivate
	d.ProtectedOrgKeys = map[string]string{org.ID(): wrapped}
	return e, d, org, kp, evil
}

func TestSyncAuthoritativeReplacesForgedKeys(t *testing.T) {
	e, d, org, _, evil := forgedVault(t)
	v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	cs, err := v.Encrypt([]byte("before"), org.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.DecryptString(evil, cs); err != nil {
		t.Fatalf("the forged vault must use the attacker org key: %v", err)
	}
	if _, err := login.Sync(context.Background(), e.deps, d, v); !errors.Is(err, login.ErrBadServerKeys) {
		t.Fatalf("Sync with a forged vault: got %v, want ErrBadServerKeys", err)
	}
	if _, err := login.SyncAuthoritative(context.Background(), e.deps, d, v); err != nil {
		t.Fatal(err)
	}
	cs, err = v.Encrypt([]byte("after"), org.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := seed.DecryptString(org.Key(), cs); err != nil || got != "after" {
		t.Fatalf("encrypt must use the real org key: %q %v", got, err)
	}
	if d.Verify(v) != nil {
		t.Fatal("the db is not sealed")
	}
	if got := d.ProtectedOrgKeys[org.ID()]; got != e.acct.Org0Key() {
		t.Fatal("the stored org key is not the key of the server")
	}
	if *d.ProtectedPrivateKey == "" || strings.Contains(*d.ProtectedPrivateKey, "forged") {
		t.Fatal("private key")
	}
	v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatalf("unlock of the new db: %v", err)
	}
	v2.Destroy()
}

func TestSyncAuthoritativeBadPrivateKeyKeepsEverything(t *testing.T) {
	e, d, org, _, evil := forgedVault(t)
	v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	before := snapshot(t, d)
	bad, err := seed.EncryptBytes(e.acct.UserKey(), []byte("not a pkcs8 key"))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Fault(mockserver.SyncSet("profile.privateKey", bad).On("GET", "/api/sync"))
	if _, err := login.SyncAuthoritative(context.Background(), e.deps, d, v); !errors.Is(err, login.ErrBadServerKeys) {
		t.Fatalf("got %v", err)
	}
	if snapshot(t, d) != before {
		t.Fatal("the db changed")
	}
	cs, err := v.Encrypt([]byte("x"), org.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.DecryptString(evil, cs); err != nil {
		t.Fatal("the vault changed its keys on an error")
	}
}

func TestSyncAuthoritativeAccountKeyChangedAndLocked(t *testing.T) {
	e, d, _, _, _ := forgedVault(t)
	v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	fake := "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	e.srv.Fault(mockserver.SyncSet("profile.key", fake).On("GET", "/api/sync"))
	if _, err := login.SyncAuthoritative(context.Background(), e.deps, d, v); !errors.Is(err, login.ErrAccountKeyChanged) {
		t.Fatalf("got %v", err)
	}
	e.srv.ClearFaults()
	if _, err := login.SyncAuthoritative(context.Background(), e.deps, d, nil); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("nil vault: got %v", err)
	}
}

func TestSyncAuthoritativeSkipsUndecryptableOrgKey(t *testing.T) {
	e, d, org, _, _ := forgedVault(t)
	v, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	e.srv.Fault(mockserver.SyncOrgKeyUndecryptable().On("GET", "/api/sync"))
	warns, err := login.SyncAuthoritative(context.Background(), e.deps, d, v)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warns, func(s string) bool { return strings.Contains(s, org.ID()) && strings.Contains(s, "skipped") }) {
		t.Fatalf("warnings: %v", warns)
	}
	if _, ok := d.ProtectedOrgKeys[org.ID()]; ok {
		t.Fatal("no old key may stay in the db")
	}
	if _, err := v.Encrypt([]byte("x"), org.ID()); !errors.Is(err, keys.ErrOrgKeyUnavailable) {
		t.Fatalf("got %v", err)
	}
}
