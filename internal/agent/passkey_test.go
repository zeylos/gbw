package agent_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/webauthn"
)

const (
	keyPIN    = "123456"
	pinPrompt = "Security key PIN"
)

// swapEnum lets a test change the connected keys while the agent runs.
type swapEnum struct {
	cur atomic.Pointer[softauthn.Enumerator]
}

func (s *swapEnum) Devices() ([]ctaphid.DeviceInfo, error) { return s.cur.Load().Devices() }

type pkEnv struct {
	*env
	key  *softauthn.Key
	enum *swapEnum
	cred []byte
}

func pkKeyConfig() softauthn.Config {
	return softauthn.Config{Algorithms: []int{softauthn.ES256}, PIN: keyPIN, HMACSecret: true, ResidentKey: true,
		PinUvAuthToken: true, PINProtocols: []int{2, 1}, Versions: []string{"FIDO_2_0", "FIDO_2_1"}}
}

func registerPasskey(t testing.TB, e *env, key *softauthn.Key, rpID, userName string) *softauthn.Credential {
	t.Helper()
	h, err := key.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	input := sha256.Sum256([]byte("passwordless-login"))
	res, err := softauthn.RegisterPasskey(context.Background(), ch, softauthn.RegisterPasskeyRequest{RPID: rpID, RPName: "Vault",
		UserID: e.acct.UserHandle(), UserName: userName, DisplayName: "PK", Algs: []int{softauthn.ES256},
		ClientDataJSON: []byte("{}"), PIN: keyPIN, PRFInput: input[:]})
	if err != nil {
		t.Fatal(err)
	}
	e.acct.AddPasskey(mockserver.PasskeyConfig{Name: "Key", CredentialID: res.CredentialID,
		COSEPublicKey: key.Credentials()[0].COSEKey(), PRFOutput: res.PRFOutput})
	return key.Credentials()[0]
}

// newPKEnv makes an agent in passkey mode on a server with one passkey that has vault encryption.
func newPKEnv(t testing.TB, style mockserver.PasskeyStyle, edit ...func(*envOpt)) *pkEnv {
	t.Helper()
	o := envOpt{srvOpt: mockserver.Options{PasskeyStyle: style}}
	for _, f := range edit {
		f(&o)
	}
	e := newEnv(t, o)
	rpID, origin := e.srv.PasskeyRP()
	pk := &pkEnv{env: e, key: softauthn.New(pkKeyConfig()), enum: &swapEnum{}}
	pk.enum.cur.Store(softauthn.NewEnumerator(pk.key))
	pk.cred = registerPasskey(t, e, pk.key, rpID, testEmail).ID
	e.cfg.UnlockMethodRaw = config.UnlockPasskey
	e.cfg.WebAuthnOriginRaw = &origin
	e.cfg.ClipboardTimeout = 0
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: pk.enum, Poll: 10 * time.Millisecond})
	e.restart()
	return pk
}

func eachStyle(t *testing.T, f func(t *testing.T, style mockserver.PasskeyStyle)) {
	for name, st := range map[string]mockserver.PasskeyStyle{"vaultwarden": mockserver.PasskeyStyleVaultwarden, "official": mockserver.PasskeyStyleOfficial} {
		t.Run(name, func(t *testing.T) { f(t, st) })
	}
}

func (p *pkEnv) pkLogin() {
	p.t.Helper()
	p.pin.Pin(keyPIN)
	ok(p.t, p.do(ipc.Action{Type: ipc.ActionLogin}))
}

func (p *pkEnv) pkUnlock() {
	p.t.Helper()
	p.pin.Pin(keyPIN)
	ok(p.t, p.do(ipc.Action{Type: ipc.ActionUnlock}))
}

// onlyKeyPrompts fails when a dialogue was not the PIN dialogue of the security key.
func (p *pkEnv) onlyKeyPrompts() {
	p.t.Helper()
	for _, r := range p.pin.PinRequests() {
		if r.Prompt != pinPrompt {
			p.t.Fatalf("a dialogue with the prompt %q opened in passkey mode", r.Prompt)
		}
	}
}

func (p *pkEnv) noDB() {
	p.t.Helper()
	if p.hasDB() {
		p.t.Fatalf("a db exists: %v", p.cacheFiles())
	}
}

func TestPasskeyLoginSavesNoPasswordMaterial(t *testing.T) {
	eachStyle(t, func(t *testing.T, st mockserver.PasskeyStyle) {
		p := newPKEnv(t, st)
		p.pkLogin()
		d := p.loadDB()
		if d.UnlockMethod != "passkey" || d.RPID == "" || len(d.PRFOptions) != 1 || d.ProtectedKey != nil || d.KDF != nil || d.ProtectedPrivateKey == nil {
			t.Fatalf("unexpected db: %+v", d)
		}
		raw, err := os.ReadFile(p.dbPath())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{p.acct.ProtectedKey(), testPassword, `"iterations":5000`, "masterPasswordUnlock"} {
			if strings.Contains(string(raw), m) {
				t.Errorf("the db file holds the master password material %.20q", m)
			}
		}
		if p.prompts() != 1 || len(p.pin.MessageRequests()) != 1 || p.key.PINRetries() != 8 {
			t.Fatalf("prompts %d, touch messages %d, retries %d", p.prompts(), len(p.pin.MessageRequests()), p.key.PINRetries())
		}
		req := p.pin.PinRequests()[0]
		for _, want := range []string{"Profile:   gbw", "Server:    127.0.0.1", "Site:      ", "Key:       ", "8 remaining", "Log in to"} {
			if !strings.Contains(req.Desc, want) {
				t.Errorf("the PIN dialogue lacks %q:\n%s", want, req.Desc)
			}
		}
		if strings.Contains(req.Desc, "WARNING") {
			t.Error("a warning at 8 attempts")
		}
		p.onlyKeyPrompts()
		if p.pin.Dismissed() != 1 {
			t.Error("the touch message stayed open")
		}
		if r := p.decrypt(*p.entry("github").Login.Username); r.Plaintext != "octo" {
			t.Fatalf("%+v", r)
		}
	})
}

func TestPasskeyLockUnlockOffline(t *testing.T) {
	eachStyle(t, func(t *testing.T, st mockserver.PasskeyStyle) {
		p := newPKEnv(t, st)
		p.pkLogin()
		en := p.entry("github")
		p.restart()
		ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
		if !p.locked() {
			t.Fatal("not locked")
		}
		p.srv.Close()
		n := p.prompts()
		p.pkUnlock()
		if p.prompts() != n+1 {
			t.Fatalf("%d dialogues for one unlock", p.prompts()-n)
		}
		if !strings.Contains(p.logs.text(), "offline mode") {
			t.Fatalf("no offline log: %s", p.logs.text())
		}
		if r := p.decrypt(*en.Login.Username); r.Plaintext != "octo" {
			t.Fatalf("%+v", r)
		}
		isErr(t, p.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "x", EntryID: p.ids["github"]}), "offline mode")
		p.onlyKeyPrompts()
	})
}

func TestPasskeyUnlockSyncedAfterLogin(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	p.pkUnlock()
	if strings.Contains(p.logs.text(), "syncing now") {
		t.Fatalf("the unlock synced again: %s", p.logs.text())
	}
	p.restart()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	p.pkUnlock()
	if !strings.Contains(p.logs.text(), "syncing now") {
		t.Fatal("a new process must sync at unlock")
	}
}

func TestPasskeyWrongPINOneAttempt(t *testing.T) {
	eachStyle(t, func(t *testing.T, st mockserver.PasskeyStyle) {
		p := newPKEnv(t, st)
		p.pkLogin()
		ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
		n := p.prompts()
		p.pin.Pin("000000", keyPIN)
		isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "wrong PIN, 7 attempts remain")
		if p.prompts() != n+1 {
			t.Fatalf("a second dialogue opened: %d", p.prompts()-n)
		}
		if p.key.PINRetries() != 7 {
			t.Fatalf("retries %d, want 7", p.key.PINRetries())
		}
		if !p.locked() {
			t.Fatal("unlocked after a wrong PIN")
		}
		ok(t, p.do(ipc.Action{Type: ipc.ActionUnlock}))
		if p.key.PINRetries() != 8 {
			t.Fatalf("a right PIN must reset the counter: %d", p.key.PINRetries())
		}
		p.onlyKeyPrompts()
	})
}

func TestPasskeyWarningAndBlockedKey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	for i := 0; i < 8; i++ {
		p.pin.Pin("000000")
		r := p.do(ipc.Action{Type: ipc.ActionUnlock})
		if r.Type != ipc.RespError || !strings.Contains(r.Error, "wrong PIN") && !(i == 7 && strings.Contains(r.Error, "blocked")) {
			t.Fatalf("attempt %d: %+v", i, r)
		}
		p.key.Reconnect()
	}
	if p.key.PINRetries() != 0 {
		t.Fatalf("retries %d", p.key.PINRetries())
	}
	reqs := p.pin.PinRequests()
	if strings.Contains(reqs[1].Desc, "WARNING") || !strings.Contains(reqs[len(reqs)-1].Desc, "WARNING") {
		t.Fatalf("the warning must show at 3 attempts or fewer:\n%s\n%s", reqs[1].Desc, reqs[len(reqs)-1].Desc)
	}
	if !strings.Contains(reqs[len(reqs)-1].Desc, "1 remaining") {
		t.Fatalf("%s", reqs[len(reqs)-1].Desc)
	}
	n := p.prompts()
	p.pin.Pin(keyPIN)
	isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "blocked")
	if p.prompts() != n {
		t.Fatal("a dialogue opened for a blocked key")
	}
}

func TestPasskeyNoKeyAndNoPIN(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.enum.cur.Store(softauthn.NewEnumerator())
	n := p.prompts()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "security key")
	if p.prompts() != n {
		t.Fatal("a dialogue opened without a key")
	}
	p.noDB()
	nopin := softauthn.New(softauthn.Config{Algorithms: []int{softauthn.ES256}, HMACSecret: true, ResidentKey: true, PINSupported: true,
		PinUvAuthToken: true, PINProtocols: []int{2}, Versions: []string{"FIDO_2_1"}})
	p.enum.cur.Store(softauthn.NewEnumerator(nopin))
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "PIN")
	if p.prompts() != n || nopin.ClientPINCalls() != 0 {
		t.Fatal("a dialogue or a PIN command for a key without PIN")
	}
	two := softauthn.New(pkKeyConfig())
	p.enum.cur.Store(softauthn.NewEnumerator(p.key, two))
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "connect only one security key")
	if p.prompts() != n {
		t.Fatal("a dialogue opened with two keys")
	}
}

func TestPasskeyCancelledPIN(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	asserts := p.key.RequestsOf("getAssertion")
	p.pin.Cancel()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "cancelled")
	p.noDB()
	if p.key.PINRetries() != 8 || p.key.RequestsOf("getAssertion") != asserts {
		t.Fatal("a cancel must not cost an attempt")
	}
}

func TestPasskeyTouchCancel(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	k := softauthn.New(func() softauthn.Config { c := pkKeyConfig(); c.NeverTouch = true; return c }())
	p.enum.cur.Store(softauthn.NewEnumerator(k))
	k.AddResidentCredential(p.loadDB().RPID, softauthn.ES256, softauthn.User{ID: []byte("u"), Name: testEmail}, true).ID = p.cred
	p.pin.Pin(keyPIN)
	before := len(p.pin.MessageRequests())
	go func() {
		for i := 0; i < 500 && len(p.pin.MessageRequests()) == before; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		p.pin.CancelMessage(before)
	}()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "cancel")
	if !p.locked() {
		t.Fatal("unlocked")
	}
}

func TestPasskeyRepromptThroughTheKey(t *testing.T) {
	eachStyle(t, func(t *testing.T, st mockserver.PasskeyStyle) {
		p := newPKEnv(t, st)
		p.pkLogin()
		careful := p.entry("careful")
		n := p.prompts()
		p.pin.Pin(keyPIN)
		c := &ipc.Conn{}
		if r := p.decryptOn(c, *careful.Login.Password); r.Plaintext != "careful-pw" {
			t.Fatalf("%+v", r)
		}
		reqs := p.pin.PinRequests()[n:]
		if len(reqs) != 1 || reqs[0].Prompt != pinPrompt || !strings.HasPrefix(reqs[0].Desc, "Entry:     careful\n") ||
			!strings.Contains(reqs[0].Desc, "requires your security key and its PIN") || strings.Contains(reqs[0].Desc, "master password") {
			t.Fatalf("%+v", reqs)
		}
		if r := p.decryptOn(c, *careful.Notes); r.Plaintext != "careful notes" || p.prompts() != n+1 {
			t.Fatalf("second decrypt on the connection prompted: %+v", r)
		}
		p.onlyKeyPrompts()
	})
}

func TestPasskeyRepromptNoPromptText(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	careful := p.entry("careful")
	r := p.do(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, NoPrompt: true})
	isErr(t, r, ipc.RepromptRequiredKeyText)
}

func TestPasskeyRepromptWrongPINCountsForBackoff(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	careful := p.entry("careful")
	for i := 0; i < 3; i++ {
		p.key.Reconnect()
		p.pin.Pin("000000")
		r := p.decryptOn(&ipc.Conn{}, *careful.Login.Password)
		isErr(t, r, "wrong PIN")
	}
	n := p.prompts()
	p.pin.Pin(keyPIN)
	isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "too many cancelled or failed security key prompts")
	if p.prompts() != n {
		t.Fatal("a dialogue opened during the pause")
	}
	p.clk.Advance(31 * time.Second)
	if r := p.decryptOn(&ipc.Conn{}, *careful.Login.Password); r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
}

func TestPasskeyRepromptCancelCountsForBackoff(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	careful := p.entry("careful")
	for i := 0; i < 3; i++ {
		p.pin.Cancel()
		isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "cancel")
	}
	isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "try again in")
}

func TestPasskeyRepromptDifferentKey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	careful := p.entry("careful")
	other := softauthn.New(pkKeyConfig())
	other.AddResidentCredential(p.loadDB().RPID, softauthn.ES256, softauthn.User{ID: []byte("u"), Name: testEmail}, true).ID = p.cred
	p.enum.cur.Store(softauthn.NewEnumerator(other))
	p.pin.Pin(keyPIN)
	r := p.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	if r.Type != ipc.RespError || r.Plaintext != "" {
		t.Fatalf("a different key with the same credential id approved the reprompt: %+v", r)
	}
	n := p.prompts()
	p.pin.Pin(keyPIN)
	p.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	p.pin.Pin(keyPIN)
	p.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "try again in")
	if p.prompts() != n+2 {
		t.Fatalf("%d dialogues", p.prompts()-n)
	}
}

func TestPasskeySSHFlaggedKey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	s := addSSH(t, p.env, 1)
	p.pkLogin()
	p.start()
	cl, _ := p.sshClient()
	n := p.prompts()
	p.pin.Pin(keyPIN)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatal(err)
	}
	reqs := p.pin.PinRequests()[n:]
	if len(reqs) != 1 || reqs[0].Prompt != pinPrompt || !strings.HasPrefix(reqs[0].Desc, "Entry:     ssh-ed\n") {
		t.Fatalf("%+v", reqs)
	}
	cl2, _ := p.sshClient()
	p.pin.Pin("000000")
	if _, err := cl2.Sign(pubOf(t, s.ed), []byte("y")); err == nil {
		t.Fatal("signed with a wrong PIN")
	}
	p.onlyKeyPrompts()
}

func TestPasskeySSHLockedUnlocksWithKey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleOfficial)
	s := addSSH(t, p.env, 0)
	p.pkLogin()
	p.start()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	cl, _ := p.sshClient()
	p.pin.Pin(keyPIN)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatal(err)
	}
	p.onlyKeyPrompts()
}

func TestPasskeyModeSwitchPasswordToPasskey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.cfg.UnlockMethodRaw = config.UnlockPassword
	p.saveConfig()
	p.login()
	p.cfg.UnlockMethodRaw = config.UnlockPasskey
	p.saveConfig()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	n := p.prompts()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "logged out")
	p.noDB()
	if p.prompts() != n {
		t.Fatal("a dialogue opened")
	}
	p.pkLogin()
	if p.loadDB().UnlockMethod != "passkey" {
		t.Fatal("not a passkey db")
	}
}

func TestPasskeyModeSwitchPasskeyToPassword(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	p.cfg.UnlockMethodRaw = config.UnlockPassword
	p.saveConfig()
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "logged out")
	p.noDB()
	p.login()
	if d := p.loadDB(); d.UnlockMethod != "" || d.KDF == nil {
		t.Fatalf("%+v", d)
	}
}

func TestPasskeyModeSwitchAtLoginAndSync(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.cfg.UnlockMethodRaw = config.UnlockPassword
	p.saveConfig()
	p.login()
	p.cfg.UnlockMethodRaw = config.UnlockPasskey
	p.saveConfig()
	p.pkLogin()
	if !p.loadDB().Passkey() {
		t.Fatal("the login did not replace the password db")
	}
	p.cfg.UnlockMethodRaw = config.UnlockPassword
	p.saveConfig()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionSync}), "logged out")
	p.noDB()
}

func TestPasskeyAccountEmailMismatchSavesNothing(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	bob := "bob@example.com"
	p.cfg.Email = &bob
	p.saveConfig()
	rpID, _ := p.srv.PasskeyRP()
	k := softauthn.New(pkKeyConfig())
	p.enum.cur.Store(softauthn.NewEnumerator(k))
	registerPasskey(t, p.env, k, rpID, bob)
	p.pin.Pin(keyPIN)
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "not the account of this profile")
	p.noDB()
	if _, err := p.state(); err == nil {
		t.Error("a session file exists")
	}
	if !p.locked() {
		t.Fatal("unlocked")
	}
}

func TestPasskeyServerWithoutPasskeySupport(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	base := len(p.key.Requests())
	p.srv.Fault(mockserver.HTTPStatus(http.StatusNotFound).On("GET", "/identity/accounts/webauthn/assertion-options"))
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "the server does not support passkey login")
	if p.prompts() != 0 || len(p.key.Requests()) != base {
		t.Fatal("device I/O before the server check")
	}
	p.noDB()
}

func TestPasskeySSOConflict(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	sso := "org"
	p.cfg.SSOID = &sso
	p.saveConfig()
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "unlock_method passkey does not work with sso_id")
	isErr(t, p.do(ipc.Action{Type: ipc.ActionUnlock}), "unlock_method passkey does not work with sso_id")
	if p.prompts() != 0 {
		t.Fatal("a dialogue opened")
	}
}

func TestPasskeyHostileRPIDOpensNothing(t *testing.T) {
	e := newEnv(t, envOpt{srvOpt: mockserver.Options{PasskeyRPID: "accounts.google.com", PasskeyOrigin: "https://accounts.google.com"}})
	key := softauthn.New(pkKeyConfig())
	rp, origin := e.srv.WebAuthnOrigin()
	registerPasskey(t, e, key, rp, testEmail)
	e.cfg.UnlockMethodRaw = config.UnlockPasskey
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	opens, base := key.Opens(), len(key.Requests())
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(key), Poll: 10 * time.Millisecond})
	e.restart()
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	isErr(t, r, "webauthn_origin")
	if e.prompts() != 0 || key.Opens() != opens {
		t.Fatalf("device or dialogue used: prompts %d", e.prompts())
	}
	if len(key.Requests()) != base {
		t.Fatalf("the key got a request after the registration: %+v", key.Requests()[base:])
	}
	if e.hasDB() {
		t.Fatal("db saved")
	}
}

func TestPasskeyUnverifiedCache(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	careful := p.entry("careful")
	ok(t, p.do(ipc.Action{Type: ipc.ActionLock}))
	d := p.loadDB()
	d.MAC = ""
	p.saveDB(d)
	p.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	p.pkUnlock()
	n := p.prompts()
	isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "not verified")
	if p.prompts() != n {
		t.Fatal("an unverified cache prompted")
	}
}

func TestPasskeyLogoutTimeoutThenLoginWithKey(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden, func(o *envOpt) {
		o.cfgEdit = func(c *config.Config) { c.LogoutTimeout = 600; c.ClipboardTimeout = 0 }
	})
	p.cfg.LogoutTimeout = 600
	p.saveConfig()
	p.start()
	p.pkLogin()
	p.clk.Advance(601 * time.Second)
	p.wantLoggedOut()
	n := p.prompts()
	p.pkLogin()
	if p.prompts() != n+1 || p.locked() || !p.hasDB() {
		t.Fatalf("a new login: %d dialogues, locked %v", p.prompts()-n, p.locked())
	}
	ok(t, p.do(ipc.Action{Type: ipc.ActionUnlock}))
	if p.prompts() != n+1 {
		t.Fatal("the unlock after the login opened a dialogue")
	}
	p.onlyKeyPrompts()
}

func TestPasskeyPlatformWithoutKeyTransport(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	defer agent.SetPasskeyPlatform(false)()
	base := len(p.key.Requests())
	isErr(t, p.do(ipc.Action{Type: ipc.ActionLogin}), "does not support security keys")
	if p.prompts() != 0 || len(p.key.Requests()) != base {
		t.Fatal("device or dialogue used")
	}
}

func TestPasskeyRegisterStaysAsToday(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pin.Pin(p.acct.ClientID(), p.acct.ClientSecret())
	ok(t, p.do(ipc.Action{Type: ipc.ActionRegister}))
	for _, r := range p.pin.PinRequests() {
		if r.Prompt == "Master Password" || r.Prompt == pinPrompt {
			t.Fatalf("prompt %q", r.Prompt)
		}
	}
}

func TestPasskeySyncKeepsTheDBShape(t *testing.T) {
	eachStyle(t, func(t *testing.T, st mockserver.PasskeyStyle) {
		p := newPKEnv(t, st)
		p.pkLogin()
		before := p.loadDB().PRFOptions
		ok(t, p.do(ipc.Action{Type: ipc.ActionSync}))
		d := p.loadDB()
		if d.ProtectedKey != nil || d.KDF != nil || len(d.PRFOptions) != 1 || d.PRFOptions[0] != before[0] || d.MAC == "" {
			t.Fatalf("%+v", d)
		}
		if p.prompts() != 1 {
			t.Fatal("a sync opened a dialogue")
		}
	})
}

func TestPasskeyNoPRFOptionAfterSyncLogsOut(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	p.srv.Fault(mockserver.SyncSet("userDecryption.webAuthnPrfOptions", []any{}))
	isErr(t, p.do(ipc.Action{Type: ipc.ActionSync}), "logged out")
	p.noDB()
	if !p.locked() {
		t.Fatal("still unlocked")
	}
}

func TestPasskeyAccountKeyChangeAfterSyncLogsOut(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	p.pkLogin()
	p.srv.Fault(mockserver.SyncSet("profile.privateKey", p.acct.ProtectedKey()))
	r := p.do(ipc.Action{Type: ipc.ActionSync})
	if r.Type != ipc.RespError || !strings.Contains(r.Error, "logged out") {
		t.Fatalf("%+v", r)
	}
	p.noDB()
}

func TestPasswordLoginWithAlwaysUvKeyAsksOnePIN(t *testing.T) {
	k := softauthn.New(softauthn.Config{Algorithms: []int{softauthn.ES256}, PIN: keyPIN, AlwaysUv: true, PinUvAuthToken: true,
		PINProtocols: []int{2}, Versions: []string{"FIDO_2_1"}})
	c := k.AddCredential("localhost", 0)
	e := newEnv(t, envOpt{tf: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}, VerifySignature: softauthn.VerifyFunc(k)}}})
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	e.pin.Pin(testPassword, keyPIN)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	reqs := e.pin.PinRequests()
	if len(reqs) != 2 || reqs[0].Prompt != "Master Password" || reqs[1].Prompt != pinPrompt {
		t.Fatalf("%+v", reqs)
	}
	if !strings.Contains(reqs[1].Desc, "Log in to") {
		t.Fatalf("%s", reqs[1].Desc)
	}
}

func TestPasswordLoginWithAlwaysUvTouchCancelEndsTheWait(t *testing.T) {
	k := softauthn.New(softauthn.Config{Algorithms: []int{softauthn.ES256}, PIN: keyPIN, AlwaysUv: true, PinUvAuthToken: true,
		PINProtocols: []int{2}, Versions: []string{"FIDO_2_1"}, NeverTouch: true})
	c := k.AddCredential("localhost", 0)
	e := newEnv(t, envOpt{tf: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}, VerifySignature: softauthn.VerifyFunc(k)}}})
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	e.pin.Pin(testPassword, keyPIN)
	go func() {
		for i := 0; i < 1000 && len(e.pin.MessageRequests()) < 2; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		e.pin.CancelMessage(1)
	}()
	done := make(chan ipc.Response, 1)
	go func() { done <- e.do(ipc.Action{Type: ipc.ActionLogin}) }()
	select {
	case r := <-done:
		if r.Type != ipc.RespError {
			t.Fatalf("%+v", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the Cancel button of the touch message did not end the wait")
	}
}
