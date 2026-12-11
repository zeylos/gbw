package agent_test

import (
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

const repromptDesc = "Accessing this entry requires the master password"

func descOf(name string) string { return "Entry:     " + name + "\n\n" + repromptDesc }

func (e *env) loggedIn() *env {
	e.t.Helper()
	e.login()
	return e
}

func (e *env) prompts() int { return len(e.pin.PinRequests()) }

func TestRepromptPromptsAndApproval(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("careful")
	c := &ipc.Conn{}
	// unprotected role: no prompt
	n := e.prompts()
	if r := e.decryptOn(c, *en.Login.Username); r.Plaintext != "careful-user" {
		t.Fatalf("%+v", r)
	}
	if e.prompts() != n {
		t.Fatal("username prompted")
	}
	e.pin.Pin(testPassword)
	if r := e.decryptOn(c, *en.Login.Password); r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
	reqs := e.pin.PinRequests()[n:]
	if len(reqs) != 1 || reqs[0].Prompt != "Master Password" || reqs[0].Desc != descOf("careful") || reqs[0].Error != "" || !reqs[0].Grab {
		t.Fatalf("%+v", reqs)
	}
	// same entry, same connection: no second prompt for any protected field
	for _, cs := range []string{*en.Login.TOTP, *en.Notes, *en.Fields[0].Value, *en.Fields[1].Value, en.History[0].Password} {
		if r := e.decryptOn(c, cs); r.Type != ipc.RespDecrypt {
			t.Fatalf("%+v", r)
		}
	}
	if e.prompts() != n+1 {
		t.Fatalf("approval not kept: %d prompts", e.prompts()-n)
	}
}

func TestRepromptApprovalIsPerConnectionAndPerEntry(t *testing.T) {
	e := newEnv(t).loggedIn()
	a, b := &ipc.Conn{}, &ipc.Conn{}
	x, y := e.entry("careful"), e.entry("careful2")
	e.pin.Pin(testPassword)
	if r := e.decryptOn(a, *x.Login.Password); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	n := e.prompts()
	// connection B: prompts again, and refuses without the password
	e.pin.Cancel()
	isErr(t, e.decryptOn(b, *x.Login.Password), "pinentry cancelled")
	if e.prompts() != n+1 {
		t.Fatal("connection B did not prompt")
	}
	// entry Y on connection A: prompts
	e.pin.Cancel()
	isErr(t, e.decryptOn(a, *y.Login.Password), "pinentry cancelled")
	if e.prompts() != n+2 {
		t.Fatal("entry Y did not prompt")
	}
	// the earlier approval still holds for X on A
	if r := e.decryptOn(a, *x.Login.TOTP); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	if e.prompts() != n+2 {
		t.Fatal("approval lost")
	}
}

func TestRepromptDoesNotSurviveLock(t *testing.T) {
	e := newEnv(t).loggedIn()
	c := &ipc.Conn{}
	en := e.entry("careful")
	e.pin.Pin(testPassword)
	if r := e.decryptOn(c, *en.Login.Password); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	e.lockAndUnlock()
	n := e.prompts()
	e.pin.Cancel()
	isErr(t, e.decryptOn(c, *en.Login.Password), "pinentry cancelled")
	if e.prompts() != n+1 {
		t.Fatal("approval survived the lock")
	}
}

func TestRepromptFailures(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("careful")
	c := &ipc.Conn{}
	n := e.prompts()
	e.pin.Pin("x1", "x2", "x3")
	isErr(t, e.decryptOn(c, *en.Login.Password), "failed to unlock database: Password is incorrect. Try again.")
	reqs := e.pin.PinRequests()[n:]
	if len(reqs) != 3 || reqs[1].Error != "Password is incorrect. Try again. (attempt 2/3)" || reqs[2].Error != "Password is incorrect. Try again. (attempt 3/3)" {
		t.Fatalf("%+v", reqs)
	}
	// the refusal holds for the connection: the next field of this entry does not prompt again
	isErr(t, e.decryptOn(c, *en.Login.TOTP), "failed to unlock database: Password is incorrect. Try again.")
	if e.prompts() != n+3 {
		t.Fatal("a refused entry prompted again")
	}
	// a new connection may try again, and the agent is still unlocked
	e.cooldown()
	e.pin.Pin("bad", testPassword)
	if r := e.decrypt(*en.Login.Password); r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	e.cooldown()
	e.pin.Cancel()
	isErr(t, e.decrypt(*en.Login.Password), "failed to read password from pinentry: pinentry cancelled")
}

func TestRepromptUsesRealDerivation(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("careful")
	// the password of another account, the email and the bytes differ by one rune
	e.pin.Pin(testPassword+"x", strings.ToUpper(testPassword), "")
	isErr(t, e.decrypt(*en.Login.Password), "Password is incorrect. Try again.")
}

func TestRepromptScope(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful, card, ident := e.entry("careful"), e.entry("card"), e.entry("ident")
	type tc struct {
		name   string
		cs     *string
		prompt bool
	}
	hist := careful.History[0].Password
	cases := []tc{
		{"name", &careful.Name, false}, {"username", careful.Login.Username, false}, {"uri", careful.Login.URIs[0].URI, false},
		{"folder", nil, false},
		{"password", careful.Login.Password, true}, {"totp", careful.Login.TOTP, true}, {"notes", careful.Notes, true},
		{"field name", careful.Fields[0].Name, true}, {"field value", careful.Fields[0].Value, true},
		{"hidden field name", careful.Fields[1].Name, true}, {"hidden field value", careful.Fields[1].Value, true}, {"history", &hist, true},
		{"card name", &card.Name, false}, {"card brand", card.Card.Brand, false},
		{"card holder", card.Card.CardholderName, true}, {"card number", card.Card.Number, true}, {"card code", card.Card.Code, true},
		{"card month", card.Card.ExpMonth, true}, {"card year", card.Card.ExpYear, true},
		{"identity first name", ident.Identity.FirstName, false}, {"identity last name", ident.Identity.LastName, false},
		{"identity email", ident.Identity.Email, true},
	}
	for _, c := range cases {
		if c.cs == nil {
			continue
		}
		before := e.prompts()
		conn := &ipc.Conn{}
		if c.prompt {
			e.pin.Pin(testPassword)
		}
		r := e.decryptOn(conn, *c.cs)
		if r.Type != ipc.RespDecrypt {
			t.Errorf("%s: %+v", c.name, r)
			continue
		}
		got := e.prompts() - before
		if c.prompt && got != 1 || !c.prompt && got != 0 {
			t.Errorf("%s: %d prompts, want prompt=%v", c.name, got, c.prompt)
		}
	}
}

func TestFoldersNeverPrompt(t *testing.T) {
	e := newEnv(t).loggedIn()
	d := e.loadDB()
	names := map[string]bool{}
	for _, f := range d.Folders {
		r := e.decrypt(f.Name)
		if r.Type != ipc.RespDecrypt {
			t.Fatalf("%+v", r)
		}
		names[r.Plaintext] = true
	}
	if !names["work"] || !names["empty-folder"] {
		t.Fatalf("folders %v", names)
	}
	if e.prompts() != 1 {
		t.Fatalf("a folder prompted: %d", e.prompts())
	}
}

func TestItemKeyAndKeyMaterialRefused(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("keyed")
	if en.Key == nil {
		t.Fatal("no item key")
	}
	isErr(t, e.decrypt(*en.Key), "does not return item keys")
	isErr(t, e.decryptOn(&ipc.Conn{}, *en.Key, *en.Key), "does not return item keys")
	d := e.loadDB()
	isErr(t, e.decrypt(*d.ProtectedKey), "does not know this value")
	isErr(t, e.decrypt(*d.ProtectedPrivateKey), "does not know this value")
	for _, k := range d.ProtectedOrgKeys {
		isErr(t, e.decrypt(k), "does not know this value")
	}
	// the item key must not come out even after a successful reprompt
	e.pin.Pin(testPassword)
	c := &ipc.Conn{}
	if r := e.decryptOn(c, *en.Login.Password, *en.Key); r.Plaintext != "keyed-pw" {
		t.Fatalf("%+v", r)
	}
	isErr(t, e.decryptOn(c, *en.Key), "does not return item keys")
}

func TestUnknownCipherstringRefused(t *testing.T) {
	e := newEnv(t).loggedIn()
	crafted, err := seed.EncryptString(e.acct.UserKey(), "attacker chosen")
	if err != nil {
		t.Fatal(err)
	}
	isErr(t, e.decrypt(crafted), "does not know this value")
	// not even with the item key of an entry as a hint
	en := e.entry("keyed")
	isErr(t, e.decryptOn(&ipc.Conn{}, crafted, *en.Key), "does not know this value")
	// a string that the agent encrypted is allowed
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "mine"})
	if got := e.decrypt(r.Cipherstring); got.Plaintext != "mine" {
		t.Fatalf("%+v", got)
	}
	// with an entry key it is not
	isErr(t, e.decryptOn(&ipc.Conn{}, r.Cipherstring, *en.Key), "does not know this value")
}

func TestOwnEncryptSetIsBounded(t *testing.T) {
	e := newEnv(t).loggedIn()
	first := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "first"}).Cipherstring
	for i := 0; i < 4100; i++ {
		e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x"})
	}
	isErr(t, e.decrypt(first), "does not know this value")
}

func TestRequestHintsCannotChangeKeys(t *testing.T) {
	e := newEnv(t).loggedIn()
	keyed, github, orgItem := e.entry("keyed"), e.entry("github"), e.entry("org-item")
	// another entry key than the indexed one
	other, err := seed.EncryptString(e.acct.UserKey(), "other key")
	if err != nil {
		t.Fatal(err)
	}
	isErr(t, e.decryptOn(&ipc.Conn{}, *keyed.Login.Username, other), "does not match the entry")
	isErr(t, e.decryptOn(&ipc.Conn{}, *github.Login.Username, *keyed.Key), "does not match the entry")
	// an organization id for a personal entry, and a wrong one for an organization entry
	isErr(t, e.decryptOn(&ipc.Conn{}, *github.Login.Username, "", "some-org"), "does not match the entry")
	isErr(t, e.decryptOn(&ipc.Conn{}, *orgItem.Login.Username, "", "other-org"), "does not match the entry")
	// the right hints work, and a missing hint is replaced by the indexed value
	if r := e.decryptOn(&ipc.Conn{}, *keyed.Login.Username, *keyed.Key); r.Plaintext != "keyed-user" {
		t.Fatalf("%+v", r)
	}
	if r := e.decrypt(*keyed.Login.Username); r.Plaintext != "keyed-user" {
		t.Fatalf("%+v", r)
	}
}

// shareCipherstring makes the server send one cipherstring in two places: the password of "careful" (flagged) is
// also the username of "github" (not flagged).
func (e *env) shareCipherstring() (shared string) {
	e.t.Helper()
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		var carefulPW string
		ciphers := doc["ciphers"].([]any)
		for _, c := range ciphers {
			m := c.(map[string]any)
			if m["id"] == e.ids["careful"] {
				carefulPW = m["login"].(map[string]any)["password"].(string)
			}
		}
		for _, c := range ciphers {
			m := c.(map[string]any)
			if m["id"] == e.ids["github"] {
				m["login"].(map[string]any)["username"] = carefulPW
			}
		}
		shared = carefulPW
	}).On("GET", "/api/sync"))
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.srv.ClearFaults()
	return shared
}

func TestSharedCipherstringHintCannotLowerProtection(t *testing.T) {
	e := newEnv(t).loggedIn()
	e.shareCipherstring()
	careful := e.entry("careful")
	cs := *careful.Login.Password
	for _, hint := range []string{e.ids["github"], e.ids["careful"], "", "does-not-exist"} {
		e.cooldown()
		c := &ipc.Conn{}
		n := e.prompts()
		e.pin.Cancel()
		r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs, EntryID: hint})
		isErr(t, r, "pinentry cancelled")
		if e.prompts() != n+1 {
			t.Fatalf("hint %q: no prompt", hint)
		}
	}
	// after one approval the approval belongs to the flagged entry, and the hint chooses the key
	c := &ipc.Conn{}
	e.pin.Pin(testPassword)
	r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs, EntryID: e.ids["github"]})
	if r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
	n := e.prompts()
	if r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs, EntryID: e.ids["careful"]}); r.Plaintext != "careful-pw" || e.prompts() != n {
		t.Fatalf("approved entry prompted again: %+v", r)
	}
	// no_prompt gives the error, never the plaintext
	isErr(t, e.doOn(&ipc.Conn{}, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs, EntryID: e.ids["github"], NoPrompt: true}), ipc.RepromptRequiredText)
}

func TestEntryIDHintCannotLowerProtection(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.pin.Cancel()
	r := e.doOn(&ipc.Conn{}, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, EntryID: e.ids["github"]})
	isErr(t, r, "pinentry cancelled")
	e.cooldown()
	e.pin.Cancel()
	r = e.doOn(&ipc.Conn{}, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, EntryID: "does-not-exist"})
	isErr(t, r, "pinentry cancelled")
}

// flipFlag edits the reprompt flag of an entry in the db file, as an attacker with file access can.
func (e *env) flipFlag(name string, v bool) {
	e.t.Helper()
	d := e.loadDB()
	id := e.ids[name]
	for i := range d.Entries {
		if d.Entries[i].ID == id {
			d.Entries[i].MasterPasswordReprompt = db.Reprompt(v)
		}
	}
	e.saveDB(d)
}

func TestDBFlagFlipWhileLockedIsUndone(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("careful")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.flipFlag("careful", false)
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if d := len(e.srv.RequestsTo("GET", "/api/sync")) - syncs; d < 1 || d > 2 {
		t.Fatalf("a bad MAC must force a sync"+": %d sync requests, want 1 (2 with a retry)", d)
	}
	if !bool(e.loadDB().Entries[indexOf(e, "careful")].MasterPasswordReprompt) {
		t.Fatal("the sync did not restore the flag")
	}
	n := e.prompts()
	e.pin.Cancel()
	isErr(t, e.decrypt(*en.Login.Password), "pinentry cancelled")
	if e.prompts() != n+1 {
		t.Fatal("the flipped flag worked")
	}
}

func indexOf(e *env, name string) int {
	id := e.ids[name]
	for i, en := range e.loadDB().Entries {
		if en.ID == id {
			return i
		}
	}
	return -1
}

func TestDBFlagFlipWithBadMACIsUnverified(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful, github := e.entry("careful"), e.entry("github")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.flipFlag("careful", false)
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if !strings.Contains(e.logs.text(), "sync at unlock failed") || !strings.Contains(e.logs.text(), "not verified") {
		t.Fatalf("log: %q", e.logs.text())
	}
	n := e.prompts()
	for _, cs := range []string{*careful.Login.Password, *github.Login.Password, *github.Login.Username, github.Name} {
		isErr(t, e.decrypt(cs), textUnverifiedPart)
	}
	if e.prompts() != n {
		t.Fatal("an unverified cache prompted")
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if !strings.Contains(e.logs.text(), "the local cache is verified now") {
		t.Fatalf("log: %q", e.logs.text())
	}
	if r := e.decrypt(*github.Login.Password); r.Plaintext != testSecret || e.prompts() != n {
		t.Fatalf("still unverified after a good sync: %+v", r)
	}
	e.pin.Cancel()
	isErr(t, e.decrypt(*careful.Login.Password), "pinentry cancelled")
}

func TestDBEntrySwapIsNotTrusted(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	d := e.loadDB()
	var gi, ci int
	for i, en := range d.Entries {
		switch en.ID {
		case e.ids["github"]:
			gi = i
		case e.ids["careful"]:
			ci = i
		}
	}
	d.Entries[gi].Login.Password = d.Entries[ci].Login.Password
	e.saveDB(d)
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	isErr(t, e.decrypt(*d.Entries[ci].Login.Password), textUnverifiedPart)
}

func TestUnlockSealedDBOfThisProcessTrusts(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if len(e.srv.RequestsTo("GET", "/api/sync")) != syncs {
		t.Fatal("unlock synced although the MAC and the digest of this process agree")
	}
	n := e.prompts()
	if r := e.decrypt(*e.entry("github").Login.Password); r.Plaintext != testSecret {
		t.Fatalf("%+v", r)
	}
	if e.prompts() != n {
		t.Fatal("trusted index prompted for an unflagged entry")
	}
}

func TestUnlockWithMACOnlySyncs(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.restart() // the db has a good MAC, but this process never saved it
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if d := len(e.srv.RequestsTo("GET", "/api/sync")) - syncs; d < 1 || d > 2 {
		t.Fatalf("a valid MAC without the digest of this process must force a sync"+": %d sync requests, want 1 (2 with a retry)", d)
	}
	n := e.prompts()
	if r := e.decrypt(*e.entry("github").Login.Password); r.Plaintext != testSecret || e.prompts() != n {
		t.Fatalf("the sync must give a trusted index: %+v", r)
	}
	syncs = len(e.srv.RequestsTo("GET", "/api/sync"))
	// the next unlock of the same process needs no sync
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if len(e.srv.RequestsTo("GET", "/api/sync")) != syncs {
		t.Fatal("the second unlock synced")
	}
}

func TestNoPromptNeverPrompts(t *testing.T) {
	e := newEnv(t).loggedIn()
	en := e.entry("careful")
	c := &ipc.Conn{}
	n := e.prompts()
	r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *en.Login.Password, NoPrompt: true})
	isErr(t, r, ipc.RepromptRequiredText)
	r = e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *en.Notes, NoPrompt: true})
	isErr(t, r, ipc.RepromptRequiredText)
	// unprotected fields work, and an approval that exists is used
	if r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *en.Login.Username, NoPrompt: true}); r.Plaintext != "careful-user" {
		t.Fatalf("%+v", r)
	}
	if e.prompts() != n {
		t.Fatal("no_prompt prompted")
	}
	e.pin.Pin(testPassword)
	if r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *en.Login.Password}); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	if r := e.doOn(c, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *en.Notes, NoPrompt: true}); r.Plaintext != "careful notes" {
		t.Fatalf("%+v", r)
	}
}
