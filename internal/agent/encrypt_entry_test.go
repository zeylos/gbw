package agent_test

import (
	"testing"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func itemKeyOf(t *testing.T, e *env, wrapped string, parent seed.Key) seed.Key {
	t.Helper()
	raw, err := seed.DecryptBytes(parent, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	k, err := seed.KeyFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEncryptForEntryItemKey(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("keyed")
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "new-pw", EntryID: en.ID})
	if r.Type != ipc.RespEncrypt {
		t.Fatalf("%+v", r)
	}
	ik := itemKeyOf(t, e, *en.Key, e.acct.UserKey())
	if got, err := seed.DecryptString(ik, r.Cipherstring); err != nil || got != "new-pw" {
		t.Fatalf("the item key must decrypt the result: %q %v", got, err)
	}
	if _, err := seed.DecryptString(e.acct.UserKey(), r.Cipherstring); err == nil {
		t.Fatal("encrypted with the user key")
	}
}

func TestEncryptForEntryWithoutItemKeyUsesUserKey(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("github")
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: en.ID})
	if got, err := seed.DecryptString(e.acct.UserKey(), r.Cipherstring); err != nil || got != "x" {
		t.Fatalf("%+v %q %v", r, got, err)
	}
}

func TestEncryptForEntryOrg(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("org-item")
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "o", EntryID: en.ID})
	if got, err := seed.DecryptString(e.org.Key(), r.Cipherstring); err != nil || got != "o" {
		t.Fatalf("%+v %q %v", r, got, err)
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "o", EntryID: en.ID, OrgID: "other"}), "does not match the entry")
}

func TestEncryptForEntryRefusals(t *testing.T) {
	e := newEnv(t)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: "nope"}), "failed to find encryption keys in in-memory state")
	e.login()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: "nope"}), "does not know this entry")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: "nope"}), "failed to find encryption keys in in-memory state")
}

func TestEncryptForEntryOrgRefusedUnverified(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("org-item")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.forgeKeys()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: en.ID}), "not verified")
}

func TestEncryptForEntryItemKeyRefusedOffline(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh := e.entry("github")
	e.restart()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: gh.ID}), "offline mode")
	if r := e.do(ipc.Action{Type: ipc.ActionStatus}); !r.Status.Untrusted || !r.Status.Offline || r.Status.Unverified {
		t.Fatalf("status must report offline mode: %+v", r)
	}
}

// TestUntrustedItemKeyLaunderRefused covers a cache that holds an item key that the attacker knows. The agent must
// not encrypt a new secret under it.
func TestUntrustedItemKeyLaunderRefused(t *testing.T) {
	e := newEnv(t).loggedIn()
	known := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: known})
	if r.Type != ipc.RespEncrypt {
		t.Fatalf("%+v", r)
	}
	gh := e.entry("github")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	d := e.loadDB()
	for i := range d.Entries {
		if d.Entries[i].ID == gh.ID {
			wrapped := r.Cipherstring
			d.Entries[i].Key = &wrapped
		}
	}
	e.saveDB(d)
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	enc := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "user-new-secret", EntryID: gh.ID})
	isErr(t, enc, "not verified")
	k, err := seed.KeyFromBytes([]byte(known))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := seed.DecryptString(k, enc.Cipherstring); err == nil {
		t.Fatalf("laundered: the attacker key decrypts the new secret: %q", got)
	}
}
