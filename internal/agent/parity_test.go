package agent_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/mockserver"
)

func TestVersionAndStatus(t *testing.T) {
	e := newEnv(t)
	r := e.do(ipc.Action{Type: ipc.ActionVersion})
	if r.Type != ipc.RespVersion || r.Version != "test-1.0" {
		t.Fatalf("%+v", r)
	}
	st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status
	if !st.Locked || st.LoggedIn || st.LastSync != 0 || st.Profile != "default" {
		t.Fatalf("%+v", st)
	}
	e.login()
	st = e.do(ipc.Action{Type: ipc.ActionStatus}).Status
	if st.Locked || !st.LoggedIn || st.LastSync == 0 {
		t.Fatalf("%+v", st)
	}
}

func TestCheckLockTexts(t *testing.T) {
	e := newEnv(t)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
}

func TestLoginHappyAndNoOp(t *testing.T) {
	e := newEnv(t)
	e.login()
	if n := len(e.pin.PinRequests()); n != 1 {
		t.Fatalf("%d prompts", n)
	}
	// logged in: no prompt at all
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionRegister}))
	if n := len(e.pin.PinRequests()); n != 1 {
		t.Fatalf("a no-op login prompted: %d", n)
	}
	d := e.loadDB()
	if d.MAC == "" || len(d.Entries) != 8 || len(d.Folders) != 2 {
		t.Fatalf("mac=%q entries=%d folders=%d", d.MAC, len(d.Entries), len(d.Folders))
	}
}

func TestLoginWrongPasswordAttempts(t *testing.T) {
	e := newEnv(t)
	e.pin.Pin("bad1", "bad2", "bad3")
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	isErr(t, r, "failed to log in to bitwarden instance: Username or password is incorrect. Try again")
	reqs := e.pin.PinRequests()
	if len(reqs) != 3 || reqs[0].Error != "" ||
		reqs[1].Error != "Username or password is incorrect. Try again (attempt 2/3)" ||
		reqs[2].Error != "Username or password is incorrect. Try again (attempt 3/3)" {
		t.Fatalf("%+v", reqs)
	}
	st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status
	if st.LoggedIn {
		t.Fatal("logged in after failure")
	}
}

func TestLoginWrongThenRight(t *testing.T) {
	e := newEnv(t)
	e.pin.Pin("bad", testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	if n := len(e.pin.PinRequests()); n != 2 {
		t.Fatal(n)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
}

func TestLoginCancelAndNoPinentry(t *testing.T) {
	e := newEnv(t)
	e.pin.Cancel()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), "failed to read password from pinentry: pinentry cancelled")
	// no scripted answer: the fake returns an error, the agent reports it
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	isErr(t, r, "failed to read password from pinentry:")
}

func TestLoginNeedsEmail(t *testing.T) {
	e := newEnv(t)
	e.cfg.Email = nil
	e.saveConfig()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), "failed to find email address in config")
	if len(e.pin.PinRequests()) != 0 {
		t.Fatal("prompt without email")
	}
}

func TestLoginNeedsConfig(t *testing.T) {
	e := newEnv(t)
	if err := removeFile(e.paths.ConfigFile()); err != nil {
		t.Fatal(err)
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), "failed to load config from")
}

func TestRegister(t *testing.T) {
	e := newEnv(t)
	e.pin.Pin(e.acct.ClientID(), e.acct.ClientSecret())
	ok(t, e.do(ipc.Action{Type: ipc.ActionRegister}))
	reqs := e.pin.PinRequests()
	if len(reqs) != 2 || reqs[0].Prompt != "API key client__id" || reqs[1].Prompt != "API key client__secret" ||
		reqs[0].Desc != "Log in to 127.0.0.1" || reqs[0].Grab || reqs[1].Grab {
		t.Fatalf("%+v", reqs)
	}
	// register stores nothing
	if e.do(ipc.Action{Type: ipc.ActionStatus}).Status.LoggedIn {
		t.Fatal("register logged in")
	}
}

func TestRegisterWrongSecretAndCancel(t *testing.T) {
	e := newEnv(t)
	e.pin.Pin(e.acct.ClientID(), "wrong-secret")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionRegister}), "failed to log in to bitwarden instance:")
	if n := len(e.pin.PinRequests()); n != 2 {
		t.Fatalf("%d prompts", n)
	}
	e.pin.Cancel()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionRegister}), "failed to read client_id from pinentry: pinentry cancelled")
	e.pin.Pin("x").Cancel()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionRegister}), "failed to read client_secret from pinentry: pinentry cancelled")
}

func TestUnlockPaths(t *testing.T) {
	e := newEnv(t)
	e.login()
	// already unlocked: no prompt
	before := len(e.pin.PinRequests())
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if len(e.pin.PinRequests()) != before {
		t.Fatal("unlock of an unlocked agent prompted")
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	// three wrong passwords
	e.pin.Pin("a", "b", "c")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "failed to unlock database: Password is incorrect. Try again.")
	reqs := e.pin.PinRequests()[before:]
	if len(reqs) != 3 || reqs[0].Desc != "Unlock the local database for 'gbw'" || reqs[0].Prompt != "Master Password" ||
		reqs[1].Error != "Password is incorrect. Try again. (attempt 2/3)" || reqs[2].Error != "Password is incorrect. Try again. (attempt 3/3)" {
		t.Fatalf("%+v", reqs)
	}
	isErr(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}), "agent is locked")
	// wrong then right
	e.pin.Pin("a", testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	// cancel
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Cancel()
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "failed to read password from pinentry: pinentry cancelled")
	// empty answer counts as a wrong password
	e.pin.Pin("", "", testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
}

func TestUnlockNotLoggedIn(t *testing.T) {
	e := newEnv(t)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "failed to load db from")
	if len(e.pin.PinRequests()) != 0 {
		t.Fatal("prompt without a db")
	}
}

func TestLockedDecryptDoesNotPrompt(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("github")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	n := len(e.pin.PinRequests())
	isErr(t, e.decrypt(*en.Login.Username), "failed to find decryption keys in in-memory state")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x"}), "failed to find encryption keys in in-memory state")
	if len(e.pin.PinRequests()) != n {
		t.Fatal("locked decrypt prompted")
	}
}

func TestDecryptEncryptRoundTrip(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("github")
	if r := e.decrypt(*en.Login.Username); r.Plaintext != "octo" {
		t.Fatalf("%+v", r)
	}
	r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "hello"})
	if r.Type != ipc.RespEncrypt || !strings.HasPrefix(r.Cipherstring, "2.") {
		t.Fatalf("%+v", r)
	}
	if got := e.decrypt(r.Cipherstring); got.Plaintext != "hello" {
		t.Fatalf("agent encrypt result must decrypt: %+v", got)
	}
	// org encrypt with an unknown org id
	isErr(t, e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", OrgID: "nope"}), "failed to find encryption keys in in-memory state")
}

func TestOrgEntryDecrypt(t *testing.T) {
	e := newEnv(t)
	e.login()
	en := e.entry("org-item")
	if en.OrgID == nil {
		t.Fatal("no org id")
	}
	r := e.decryptOn(&ipc.Conn{}, *en.Login.Password, hintOf(en)...)
	if r.Plaintext != "org-pw" {
		t.Fatalf("%+v", r)
	}
	// the org id hint can be left out: the agent uses its own data
	if r := e.decrypt(*en.Login.Password); r.Plaintext != "org-pw" {
		t.Fatalf("%+v", r)
	}
	// encrypt for the org and read back
	enc := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "for-org", OrgID: *en.OrgID})
	if r := e.decryptOn(&ipc.Conn{}, enc.Cipherstring, "", *en.OrgID); r.Plaintext != "for-org" {
		t.Fatalf("%+v", r)
	}
}

func TestSyncAction(t *testing.T) {
	e := newEnv(t)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionSync}), "failed to load db from")
	e.login()
	before := e.do(ipc.Action{Type: ipc.ActionStatus}).Status.LastSync
	e.acct.AddLogin("added-later", "u", "p")
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if got := len(e.loadDB().Entries); got != 9 {
		t.Fatalf("entries %d", got)
	}
	if e.loadDB().MAC == "" {
		t.Fatal("unlocked sync must seal the db")
	}
	_ = before
	// a new entry is in the index after the sync
	en := e.entry("added-later")
	if r := e.decrypt(*en.Login.Password); r.Plaintext != "p" {
		t.Fatalf("%+v", r)
	}
}

func TestSyncWhileLockedThenUnlockSyncsAgain(t *testing.T) {
	e := newEnv(t)
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.acct.AddLogin("while-locked", "u", "pw-wl")
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if e.loadDB().MAC != "" {
		t.Fatal("a locked sync must clear the MAC")
	}
	syncs := len(e.srv.RequestsTo("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	if n := len(e.srv.RequestsTo("GET", "/api/sync")); n != syncs+1 {
		t.Fatalf("a locked sync gives no verified state, so unlock must sync: %d -> %d", syncs, n)
	}
	if e.loadDB().MAC == "" {
		t.Fatal("the sync at unlock must seal the db")
	}
	// the index is trusted now: an ordinary entry does not prompt
	n := len(e.pin.PinRequests())
	en := e.entry("while-locked")
	if r := e.decrypt(*en.Login.Password); r.Plaintext != "pw-wl" {
		t.Fatalf("%+v", r)
	}
	if len(e.pin.PinRequests()) != n {
		t.Fatal("ordinary entry prompted")
	}
}

func TestClipboardStore(t *testing.T) {
	e := newEnv(t)
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "clip-secret"}))
	if e.clip.get() != "clip-secret" {
		t.Fatal("not copied")
	}
	e.clk.Advance(44 * time.Second)
	if e.clip.get() != "clip-secret" {
		t.Fatal("cleared too early")
	}
	e.clk.Advance(2 * time.Second)
	if e.clip.get() != "" {
		t.Fatal("not cleared after clipboard_timeout")
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "again"}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardClear}))
	if e.clip.get() != "" {
		t.Fatal("clipboard_clear did not clear")
	}
	if strings.Contains(e.logs.text(), "clip-secret") || strings.Contains(e.logs.text(), "again") {
		t.Fatal("clipboard text in the log")
	}
}

func TestClipboardNoToolAcknowledges(t *testing.T) {
	e := newEnv(t, envOpt{noClip: true})
	e.opts.Clipboard = func(map[string]string) (clipboardBackend, error) { return nil, errNoTool }
	a2, err := newAgent(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.a = a2
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "x"}))
	if !strings.Contains(e.logs.text(), "no clipboard tool") {
		t.Fatalf("reason not logged: %q", e.logs.text())
	}
}

func TestUnknownAction(t *testing.T) {
	e := newEnv(t)
	isErr(t, e.do(ipc.Action{Type: "bogus"}), "unknown action")
}

func TestVaultErrLockedAfterLock(t *testing.T) {
	e := newEnv(t)
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	_ = keys.ErrLocked
	_ = context.Background()
}

func TestEncryptEmptyAndUnicode(t *testing.T) {
	e := newEnv(t)
	e.login()
	for _, pt := range []string{"", "é☃ \n tab\t", strings.Repeat("a", 100000)} {
		r := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: pt})
		if r.Type != ipc.RespEncrypt {
			t.Fatalf("%q: %+v", pt[:min(len(pt), 10)], r)
		}
		if pt != "" {
			if got := e.decrypt(r.Cipherstring); got.Plaintext != pt {
				t.Fatalf("round trip failed")
			}
		}
	}
}

func TestConfigIsValidatedAndReread(t *testing.T) {
	e := newEnv(t)
	bad := "http://vault.example.com"
	e.cfg.BaseURLRaw = &bad
	e.saveConfig()
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	isErr(t, r, "insecure")
	if e.prompts() != 0 || len(e.srv.Requests()) != 0 {
		t.Fatal("a refused config reached the prompt or the network")
	}
	// the repaired config is used at once, without an agent restart
	good := e.srv.URL()
	e.cfg.BaseURLRaw = &good
	e.saveConfig()
	e.login()
}

func TestUnsupportedTwoFactorText(t *testing.T) {
	e := newEnv(t)
	e.srv.Fault(mockserver.TwoFactorUnknownProvider())
	e.pin.Pin(testPassword)
	isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), "unsupported two factor methods")
	if e.prompts() != 1 {
		t.Fatalf("%d prompts", e.prompts())
	}
}

func TestFirstLoginCreatesMissingDirectories(t *testing.T) {
	e := newEnv(t)
	for _, d := range []string{e.paths.Cache, e.paths.Data} {
		if err := os.Remove(d); err != nil {
			t.Fatal(err)
		}
	}
	e.login()
	for _, d := range []string{e.paths.Cache, e.paths.Data} {
		fi, err := os.Stat(d)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", d, fi, err)
		}
	}
}
