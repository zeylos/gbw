package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type sshSeed struct {
	e          *env
	edID       string
	rsaID      string
	ed, rsaKey *seed.SSHKey
}

// addSSH adds an Ed25519 and an RSA key to the vault of the server.
func addSSH(t testing.TB, e *env, reprompt int) *sshSeed {
	t.Helper()
	ed, err := seed.Ed25519Key()
	if err != nil {
		t.Fatal(err)
	}
	rk, err := seed.RSAKey3072()
	if err != nil {
		t.Fatal(err)
	}
	s := &sshSeed{e: e, ed: ed, rsaKey: rk}
	s.edID = e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-ed", Reprompt: reprompt, SSHKey: ed})
	s.rsaID = e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-rsa", Reprompt: reprompt, SSHKey: rk})
	return s
}

func pubOf(t testing.TB, k *seed.SSHKey) ssh.PublicKey {
	t.Helper()
	p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) sshClient() (agent.ExtendedAgent, net.Conn) {
	e.t.Helper()
	c, err := net.DialTimeout("unix", e.paths.SSHSocket(), 5*time.Second)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return agent.NewClient(c), c
}

func TestSSHListAndSign(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	e.start()
	fi, err := os.Lstat(e.paths.SSHSocket())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("ssh socket: %v %v", fi, err)
	}
	cl, _ := e.sshClient()
	ks, err := cl.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, k := range ks {
		got[string(k.Blob)] = true
	}
	if len(ks) != 2 || !got[string(pubOf(t, s.ed).Marshal())] || !got[string(pubOf(t, s.rsaKey).Marshal())] {
		t.Fatalf("list: %d keys", len(ks))
	}
	data := []byte("sign me")
	sig, err := cl.Sign(pubOf(t, s.ed), data)
	if err != nil || pubOf(t, s.ed).Verify(data, sig) != nil {
		t.Fatalf("ed25519: %v", err)
	}
	if _, err := cl.SignWithFlags(pubOf(t, s.rsaKey), data, 0); err == nil {
		t.Fatal("signed with SHA-1 ssh-rsa")
	}
	for flags, want := range map[agent.SignatureFlags]string{agent.SignatureFlagRsaSha256: "rsa-sha2-256", agent.SignatureFlagRsaSha512: "rsa-sha2-512"} {
		sig, err := cl.SignWithFlags(pubOf(t, s.rsaKey), data, flags)
		if err != nil || sig.Format != want || pubOf(t, s.rsaKey).Verify(data, sig) != nil {
			t.Fatalf("rsa flags %d: %v", flags, err)
		}
	}
	// A second list and sign do not repeat the Ed25519 warning.
	cl.List()
	cl.Sign(pubOf(t, s.ed), data)
	if n := strings.Count(e.logs.text(), `key "ssh-ed" uses Ed25519`); n != 1 {
		t.Errorf("%d warnings\n%s", n, e.logs.text())
	}
	if strings.Contains(e.logs.text(), "PRIVATE KEY") || strings.Contains(e.logs.text(), `key "ssh-rsa" uses`) {
		t.Errorf("log: %s", e.logs.text())
	}
	if _, err := cl.Sign(pubOf(t, seedOther(t)), data); err == nil {
		t.Error("signed with a key that is not in the vault")
	}
	// The unprotected list needed no master password.
	if e.prompts() != 1 {
		t.Errorf("%d prompts", e.prompts())
	}
}

func seedOther(t testing.TB) *seed.SSHKey {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	return &seed.SSHKey{PrivateKey: string(pem.EncodeToMemory(blk)), PublicKey: string(ssh.MarshalAuthorizedKey(sp))}
}

func TestSSHRepromptPerConnection(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 1)
	e.login()
	e.start()
	pub := pubOf(t, s.ed)
	cl, _ := e.sshClient()
	n := e.prompts()
	if _, err := cl.List(); err != nil || e.prompts() != n {
		t.Fatalf("list must not prompt: %v", err)
	}
	e.pin.Pin(testPassword)
	if _, err := cl.Sign(pub, []byte("a")); err != nil {
		t.Fatal(err)
	}
	reqs := e.pin.PinRequests()[n:]
	if len(reqs) != 1 || !strings.HasPrefix(reqs[0].Desc, "Entry:     ssh-ed\nRequester: ") || !strings.Contains(reqs[0].Desc, "(pid ") || !strings.HasSuffix(reqs[0].Desc, "\n\n"+repromptDesc) {
		t.Fatalf("%+v", reqs)
	}
	if _, err := cl.Sign(pub, []byte("b")); err != nil || e.prompts() != n+1 {
		t.Fatalf("second sign on the connection prompted: %v", err)
	}
	// The other entry on the same connection asks again.
	e.pin.Pin(testPassword)
	if _, err := cl.SignWithFlags(pubOf(t, s.rsaKey), []byte("c"), agent.SignatureFlagRsaSha256); err != nil || e.prompts() != n+2 {
		t.Fatalf("other entry: %v %d", err, e.prompts()-n)
	}
	// A second connection asks again; a cancel gives a failure.
	cl2, _ := e.sshClient()
	e.pin.Cancel()
	if _, err := cl2.Sign(pub, []byte("d")); err == nil {
		t.Fatal("signed after a cancel")
	}
	if e.prompts() != n+3 {
		t.Fatalf("connection 2 did not prompt: %d", e.prompts()-n)
	}
	e.pin.Pin(testPassword)
	if _, err := cl2.Sign(pub, []byte("e")); err == nil {
		t.Fatal("the refusal must hold for the connection")
	}
	cl3, _ := e.sshClient()
	e.pin.Pin(testPassword)
	if _, err := cl3.Sign(pub, []byte("f")); err != nil {
		t.Fatal(err)
	}
}

func TestSSHLockedUnlockPrompt(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.pin.Pin(testPassword)
	r := e.a.Handle(context.Background(), &ipc.Conn{}, ipc.Request{TTY: "/dev/pts/7", Env: map[string]string{"DISPLAY": ":9"}, Action: ipc.Action{Type: ipc.ActionLogin}})
	if r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.start()
	cl, _ := e.sshClient()
	n := e.prompts()
	e.pin.Cancel()
	if _, err := cl.List(); err == nil {
		t.Fatal("list worked after a cancelled unlock")
	}
	reqs := e.pin.PinRequests()[n:]
	if len(reqs) != 1 || reqs[0].TTY != "/dev/pts/7" || reqs[0].Env["DISPLAY"] != ":9" || !strings.Contains(reqs[0].Desc, "Unlock") {
		t.Fatalf("%+v", reqs)
	}
	if r := e.do(ipc.Action{Type: ipc.ActionCheckLock}); r.Type != ipc.RespError {
		t.Fatal("agent is unlocked after a cancel")
	}
	e.pin.Pin(testPassword)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatalf("sign after unlock: %v", err)
	}
	if r := e.do(ipc.Action{Type: ipc.ActionCheckLock}); r.Type != ipc.RespAck {
		t.Fatal("agent still locked")
	}
}

func TestSSHOfflineMode(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.restart()
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.start()
	cl, _ := e.sshClient()
	n := e.prompts()
	if ks, err := cl.List(); err != nil || len(ks) != 2 {
		t.Fatalf("list in offline mode: %v", err)
	}
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if e.prompts() != n {
		t.Errorf("%d prompts, want 0", e.prompts()-n)
	}
}

func TestSSHUnverifiedCacheSignsNothing(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	d := e.loadDB()
	d.MAC = ""
	e.saveDB(d)
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.start()
	cl, _ := e.sshClient()
	n := e.prompts()
	if _, err := cl.List(); err == nil {
		t.Fatal("list worked with an unverified cache")
	}
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err == nil {
		t.Fatal("sign worked with an unverified cache")
	}
	cs := ""
	for _, en := range e.loadDB().Entries {
		if en.ID == s.edID {
			cs = *en.SSHKey.PrivateKey
		}
	}
	isErr(t, e.decrypt(cs), textUnverifiedPart)
	if e.prompts() != n {
		t.Errorf("%d prompts, want 0", e.prompts()-n)
	}
	e.srv.ClearFaults()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	cl2, _ := e.sshClient()
	if _, err := cl2.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatalf("sign after a good sync: %v", err)
	}
}

func TestSSHBadStoredKeys(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	enc, err := ssh.MarshalPrivateKeyWithPassphrase(ed25519Priv(t), "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	other := seedOther(t)
	e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "bad-pub", SSHKey: &seed.SSHKey{PrivateKey: other.PrivateKey, PublicKey: "not a public key"}})
	encPub := seedOther(t)
	e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "enc-priv", SSHKey: &seed.SSHKey{PrivateKey: string(pem.EncodeToMemory(enc)), PublicKey: encPub.PublicKey}})
	junk := seedOther(t)
	e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "junk-priv", SSHKey: &seed.SSHKey{PrivateKey: "junk", PublicKey: junk.PublicKey}})
	e.login()
	e.start()
	cl, _ := e.sshClient()
	ks, err := cl.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 4 {
		t.Fatalf("%d keys, want 4 (the malformed public key is skipped)", len(ks))
	}
	if !strings.Contains(e.logs.text(), "does not parse") {
		t.Errorf("no skip line:\n%s", e.logs.text())
	}
	if _, err := cl.Sign(pubOf(t, junk), []byte("x")); err == nil {
		t.Error("junk private key signed")
	}
	if _, err := cl.Sign(pubOf(t, encPub), []byte("x")); err == nil {
		t.Error("encrypted private key signed")
	}
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Errorf("good key after bad ones: %v", err)
	}
	if strings.Contains(e.logs.text(), "PRIVATE KEY") || strings.Contains(e.logs.text(), `"junk"`) {
		t.Errorf("key material in log:\n%s", e.logs.text())
	}
}

func ed25519Priv(t testing.TB) ed25519.PrivateKey {
	_, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSSHLockDuringSignatures(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	e.start()
	pub := pubOf(t, s.rsaKey)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.DialTimeout("unix", e.paths.SSHSocket(), 10*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(20 * time.Second))
			sig, err := agent.NewClient(c).SignWithFlags(pub, []byte("d"), agent.SignatureFlagRsaSha256)
			if err == nil && pub.Verify([]byte("d"), sig) != nil {
				t.Errorf("a bad signature came back")
			}
		}(i)
		if i == 20 {
			ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
		}
	}
	wg.Wait()
	e.pin.Cancel()
	e.pin.Cancel()
}

func TestSSHSocketStartFailureStopsAgent(t *testing.T) {
	e := newEnv(t)
	ln, err := net.Listen("unix", e.paths.SSHSocket())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	err = e.a.Serve(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ssh agent socket") {
		t.Fatalf("serve: %v", err)
	}
	if _, err := os.Lstat(e.paths.Socket()); err == nil {
		t.Error("main socket stays")
	}
}

func TestSSHSocketRemovedAtQuit(t *testing.T) {
	e := newEnv(t)
	e.start()
	ok(t, e.do(ipc.Action{Type: ipc.ActionQuit}))
	select {
	case <-e.done:
		e.cancel = nil
	case <-time.After(5 * time.Second):
		t.Fatal("no stop")
	}
	if _, err := os.Lstat(e.paths.SSHSocket()); err == nil {
		t.Error("ssh socket stays")
	}
}

func TestSSHLogHasNoPrivateKey(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	cl.List()
	cl.SignWithFlags(pubOf(t, s.rsaKey), []byte("x"), agent.SignatureFlagRsaSha256)
	lines := strings.Split(strings.TrimSpace(s.rsaKey.PrivateKey), "\n")
	for _, l := range lines[1 : len(lines)-1] {
		if strings.Contains(e.logs.text(), l) {
			t.Fatal("private key text in log")
		}
	}
}
