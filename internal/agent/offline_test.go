package agent_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// noPlaintext fails the test when a response holds one of the secrets.
func noPlaintext(t *testing.T, label string, r ipc.Response, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if r.Plaintext == s {
			t.Errorf("%s: BYPASS, the plaintext %q came back without the master password", label, s)
		}
	}
}

// bypassDB makes a db in which the flagged password sits in an unprotected role of an unflagged entry, a
// fake entry carries the item key of a flagged entry, and a folder carries a flagged note.
func (e *env) bypassDB() (careful, keyed db.Entry) {
	e.t.Helper()
	careful, keyed = e.entry("careful"), e.entry("keyed")
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionLock}))
	d := e.loadDB()
	for i := range d.Entries {
		if d.Entries[i].ID == e.ids["github"] {
			d.Entries[i].Login.Username = careful.Login.Password
		}
	}
	d.Entries = append(d.Entries, db.Entry{ID: "fake", Type: keyed.Type, Login: &db.Login{}, Key: keyed.Key, OrgID: keyed.OrgID, Name: *keyed.Login.Password})
	d.Folders = append(d.Folders, db.Folder{ID: "f", Name: *careful.Notes})
	e.saveDB(d)
	return careful, keyed
}

func (e *env) bypassRequests(c *ipc.Conn, careful, keyed db.Entry) (r1, r2, r3 ipc.Response) {
	r1 = e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, EntryID: e.ids["github"]})
	r2 = e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *keyed.Login.Password, EntryID: "fake"})
	r3 = e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Notes})
	return
}

func TestUnverifiedRoleBypassServerError(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful, keyed := e.bypassDB()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	n := e.prompts()
	r1, r2, r3 := e.bypassRequests(&ipc.Conn{}, careful, keyed)
	noPlaintext(t, "r1", r1, "careful-pw")
	noPlaintext(t, "r2", r2, "keyed-pw")
	noPlaintext(t, "r3", r3, "careful notes")
	for _, r := range []ipc.Response{r1, r2, r3} {
		isErr(t, r, textUnverifiedPart)
	}
	if e.prompts() != n {
		t.Error("an unverified cache prompted")
	}
}

func TestUnverifiedRoleBypassGarbageTokens(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful, keyed := e.bypassDB()
	d := e.loadDB()
	bad := "garbage"
	d.AccessToken, d.RefreshToken = &bad, &bad
	e.saveDB(d)
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	n := e.prompts()
	r1, r2, r3 := e.bypassRequests(&ipc.Conn{}, careful, keyed)
	noPlaintext(t, "r1", r1, "careful-pw")
	noPlaintext(t, "r2", r2, "keyed-pw")
	noPlaintext(t, "r3", r3, "careful notes")
	for _, r := range []ipc.Response{r1, r2, r3} {
		isErr(t, r, textUnverifiedPart)
	}
	if e.prompts() != n {
		t.Error("an unverified cache prompted")
	}
}

// putReprompt turns the reprompt flag of an entry on at the server.
func (e *env) putReprompt(name string) {
	e.t.Helper()
	c := e.acct.Cipher(e.ids[name])
	c["reprompt"] = 1
	c["encryptedFor"] = e.acct.ID()
	body, _ := json.Marshal(c)
	rq, _ := http.NewRequest("PUT", e.srv.URL()+"/api/ciphers/"+e.ids[name], bytes.NewReader(body))
	rq.Header.Set("Authorization", "Bearer "+*e.loadDB().AccessToken)
	rq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(rq)
	if err != nil || resp.StatusCode != 200 {
		e.t.Fatalf("put: %v %v", err, resp)
	}
}

// rollbackSetup returns the old sealed db, taken before the user turns on the flag of "github" and the agent syncs.
func (e *env) rollbackSetup() []byte {
	e.t.Helper()
	old, err := os.ReadFile(e.dbPath())
	if err != nil {
		e.t.Fatal(err)
	}
	e.putReprompt("github")
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if !bool(e.loadDB().Entries[indexOf(e, "github")].MasterPasswordReprompt) {
		e.t.Fatal("flag not synced")
	}
	return old
}

// The old file has a valid MAC, so the agent runs in offline mode: the old flags apply until a sync succeeds.
func TestSealedDBRollbackSameProcess(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh := e.entry("github")
	old := e.rollbackSetup()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if err := os.WriteFile(e.dbPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if d := len(e.srv.RequestsTo("GET", "/api/sync")) - syncs; d < 1 || d > 2 {
		t.Fatalf("a rolled back db must force a sync: %d sync requests, want 1 (2 with a retry)", d)
	}
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; !st.Offline || st.Unverified || !st.Untrusted {
		t.Fatalf("%+v", st)
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.pin.Cancel()
	isErr(t, e.decrypt(*gh.Login.Password), "pinentry cancelled")
}

func TestKnownLimitOfflineModeHidesAFlagFromARestoredOldDB(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh := e.entry("github")
	old := e.rollbackSetup()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if err := os.WriteFile(e.dbPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	base := e.prompts()
	if r := e.decrypt(*gh.Login.Password); r.Type != ipc.RespDecrypt || r.Error != "" || e.prompts() != base {
		t.Fatal("known limit: an old db with a valid MAC and no flag reads without a prompt while the sync fails")
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.pin.Cancel()
	isErr(t, e.decrypt(*gh.Login.Password), "pinentry cancelled")
}

func TestSealedDBRollbackAfterRestart(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh := e.entry("github")
	old := e.rollbackSetup()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if err := os.WriteFile(e.dbPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if d := len(e.srv.RequestsTo("GET", "/api/sync")) - syncs; d < 1 || d > 2 {
		t.Fatalf("no remembered digest after a restart: the unlock must sync: %d sync requests, want 1 (2 with a retry)", d)
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.pin.Cancel()
	isErr(t, e.decrypt(*gh.Login.Password), "pinentry cancelled")
}

// offlineEnv unlocks an agent in offline mode: the db has a valid MAC, this process did not save it, the server fails.
func offlineEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t).loggedIn()
	e.restart()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	return e
}

func TestOfflineModeReadsNeedNoExtraPrompt(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh, careful, keyed, org := e.entry("github"), e.entry("careful"), e.entry("keyed"), e.entry("org-item")
	e.restart()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; !st.Offline || st.Unverified || !st.Untrusted {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(e.logs.text(), "offline mode") {
		t.Fatalf("log: %q", e.logs.text())
	}
	base := e.prompts()
	c := &ipc.Conn{}
	free := []struct {
		cs   string
		hint []string
		want string
	}{
		{gh.Name, nil, "github"},
		{*gh.Login.Username, nil, "octo"},
		{*gh.Folder, nil, "work"},
		{*gh.Login.Password, nil, testSecret},
		{*org.Login.Password, hintOf(org), "org-pw"},
		{*careful.Login.Username, nil, "careful-user"},
		{*keyed.Login.Username, hintOf(keyed), "keyed-user"},
	}
	for _, d := range free {
		a := ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: d.cs, NoPrompt: true}
		if len(d.hint) > 0 {
			a.EntryKey = d.hint[0]
		}
		if len(d.hint) > 1 {
			a.OrgID = d.hint[1]
		}
		if r := e.doOn(c, a); r.Plaintext != d.want {
			t.Errorf("%q: %+v", d.want, r)
		}
	}
	if e.prompts() != base {
		t.Fatal("offline mode prompted for an unflagged value")
	}
	isErr(t, e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, NoPrompt: true}), ipc.RepromptRequiredText)
	e.pin.Cancel()
	isErr(t, e.decryptOn(c, *careful.Login.Password), "pinentry cancelled")
	if e.prompts() != base+1 {
		t.Fatal("a flagged entry must ask for the master password in offline mode")
	}
	e.cooldown()
	e.pin.Pin(testPassword)
	if r := e.decryptOn(&ipc.Conn{}, *keyed.Login.Password, hintOf(keyed)...); r.Plaintext != "keyed-pw" {
		t.Fatalf("%+v", r)
	}
}

func TestOfflineModeRefusesWritesUntilSync(t *testing.T) {
	e := offlineEnv(t)
	gh := e.entry("github")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", OrgID: e.org.ID()}), "offline mode")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: gh.ID}), "offline mode")
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x"})
	if r.Type != ipc.RespEncrypt {
		t.Fatalf("encrypt without an org must work: %+v", r)
	}
	if got, err := seed.DecryptString(e.acct.UserKey(), r.Cipherstring); err != nil || got != "x" {
		t.Fatalf("%q %v", got, err)
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if !strings.Contains(e.logs.text(), "offline mode ended") {
		t.Fatalf("log: %q", e.logs.text())
	}
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; st.Offline || st.Unverified || st.Untrusted {
		t.Fatalf("%+v", st)
	}
	for _, a := range []ipc.Action{
		{Type: ipc.ActionEncrypt, Plaintext: "x", OrgID: e.org.ID()},
		{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: gh.ID},
	} {
		if r := e.do(a); r.Type != ipc.RespEncrypt {
			t.Fatalf("write after the sync: %+v", r)
		}
	}
}

func TestUnverifiedCacheDecryptsNothingUntilSync(t *testing.T) {
	e := newEnv(t).loggedIn()
	gh := e.entry("github")
	own := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "mine"}).Cipherstring
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	d := e.loadDB()
	d.MAC = ""
	e.saveDB(d)
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; !st.Unverified || st.Offline || !st.Untrusted {
		t.Fatalf("%+v", st)
	}
	n := e.prompts()
	for _, cs := range []string{gh.Name, *gh.Folder, *gh.Login.Password, own} {
		r := e.decrypt(cs)
		if r.Error != "the local cache is not verified and the server is not reachable; run `gbw sync` when the server is reachable" {
			t.Fatalf("%+v", r)
		}
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", OrgID: e.org.ID()}), "not verified")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: gh.ID}), "not verified")
	if e.prompts() != n {
		t.Fatal("an unverified cache prompted")
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; st.Unverified || st.Offline || st.Untrusted {
		t.Fatalf("%+v", st)
	}
	if r := e.decrypt(*gh.Login.Password); r.Plaintext != testSecret {
		t.Fatalf("%+v", r)
	}
}

func TestStatusOnlineHasNoOfflineFlags(t *testing.T) {
	e := newEnv(t).loggedIn()
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; st.Offline || st.Unverified || st.Untrusted {
		t.Fatalf("%+v", st)
	}
}

// forgeKeys does what an attacker with the db file and the encrypt action can do: a private key that the attacker
// knows, and an organization key that is wrapped to it.
func (e *env) forgeKeys() seed.Key {
	e.t.Helper()
	kp, err := seed.NewKeyPair(e.acct.UserKey())
	if err != nil {
		e.t.Fatal(err)
	}
	evil, err := seed.NewKey()
	if err != nil {
		e.t.Fatal(err)
	}
	pub, err := seed.ParsePublicKey(kp.PublicB64)
	if err != nil {
		e.t.Fatal(err)
	}
	wrapped, err := seed.EncryptRSA(pub, evil.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	d := e.loadDB()
	d.ProtectedPrivateKey = &kp.EncryptedPrivate
	d.ProtectedOrgKeys = map[string]string{e.org.ID(): wrapped}
	d.MAC = ""
	e.saveDB(d)
	return evil
}

func TestForgedKeysOnlineAreReplacedBySyncKeys(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	evil := e.forgeKeys()
	// a locked sync keeps the key material of the file and must not make it trusted
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if !strings.Contains(*e.loadDB().ProtectedPrivateKey, "2.") || len(e.loadDB().ProtectedOrgKeys) != 1 {
		t.Fatal("test setup")
	}
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if d := len(e.srv.RequestsTo("GET", "/api/sync")) - syncs; d < 1 || d > 2 {
		t.Fatalf("unlock must sync: %d sync requests, want 1 (2 with a retry)", d)
	}
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "for the org", OrgID: e.org.ID()})
	if r.Type != ipc.RespEncrypt {
		t.Fatalf("%+v", r)
	}
	if got, err := seed.DecryptString(e.org.Key(), r.Cipherstring); err != nil || got != "for the org" {
		t.Fatalf("the org key of the server must be used: %q %v", got, err)
	}
	if _, err := seed.DecryptString(evil, r.Cipherstring); err == nil {
		t.Fatal("encrypted with the key of the attacker")
	}
	if got := e.loadDB().ProtectedOrgKeys[e.org.ID()]; got != e.acct.Org0Key() {
		t.Fatal("the db keeps the forged org key")
	}
	// the org entry reads with the real key and needs no prompt (trusted, unflagged)
	n := e.prompts()
	org := e.entry("org-item")
	if r := e.decryptOn(&ipc.Conn{}, *org.Login.Password, hintOf(org)...); r.Plaintext != "org-pw" || e.prompts() != n {
		t.Fatalf("%+v", r)
	}
}

func TestForgedKeysUnverifiedEncryptForOrgRefused(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.forgeKeys()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "secret", OrgID: e.org.ID()}), "not verified")
	// the forged keys do not become trusted by themselves: a later good sync replaces them
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "secret", OrgID: e.org.ID()})
	if got, err := seed.DecryptString(e.org.Key(), r.Cipherstring); err != nil || got != "secret" {
		t.Fatalf("%+v %q %v", r, got, err)
	}
}

func TestLockedSyncDoesNotSetDigest(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.acct.AddLogin("late", "u", "p")
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	// offline unlock after a locked sync: the file has no MAC, so the cache is unverified
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	isErr(t, e.decrypt(e.loadDB().Entries[0].Name), textUnverifiedPart)
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; !st.Unverified {
		t.Fatalf("%+v", st)
	}
}
