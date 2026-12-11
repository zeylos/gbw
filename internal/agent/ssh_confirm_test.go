package agent_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/testutil/seed"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func (e *env) setSSHConfig(confirm, weakRSA bool) {
	e.cfg.SSHConfirm, e.cfg.AllowWeakSSHRSA = confirm, weakRSA
	e.saveConfig()
}

func TestSSHConfirmYesSigns(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.setSSHConfig(true, false)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	e.pin.Confirms(true)
	pub := pubOf(t, s.ed)
	if _, err := cl.Sign(pub, []byte("a")); err != nil {
		t.Fatal(err)
	}
	reqs := e.pin.ConfirmRequests()
	if len(reqs) != 1 {
		t.Fatalf("%d dialogues, want 1", len(reqs))
	}
	d := reqs[0].Desc
	for _, want := range []string{"Key:         ssh-ed", "Fingerprint: " + ssh.FingerprintSHA256(pub), "Requester:   ", "(pid "} {
		if !strings.Contains(d, want) {
			t.Errorf("description lacks %q:\n%s", want, d)
		}
	}
}

func TestSSHConfirmNamedProfileShowsProfileLine(t *testing.T) {
	e := newEnv(t, envOpt{profile: "work"})
	s := addSSH(t, e, 0)
	e.setSSHConfig(true, false)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	e.pin.Confirms(true)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("a")); err != nil {
		t.Fatal(err)
	}
	if d := e.pin.ConfirmRequests()[0].Desc; !strings.Contains(d, "'gbw-work'") {
		t.Fatalf("no profile in:\n%s", d)
	}
}

func TestSSHConfirmNoRefusesBeforeAnyDecrypt(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 1)
	e.setSSHConfig(true, false)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	n := e.prompts()
	e.pin.Confirms(false)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("a")); err == nil {
		t.Fatal("signed after a refusal")
	}
	if e.prompts() != n {
		t.Fatal("a password dialogue ran after the refusal: the key was read")
	}
	if len(e.pin.ConfirmRequests()) != 1 {
		t.Fatal("no confirmation dialogue")
	}
	if strings.Contains(e.logs.text(), "BEGIN") {
		t.Fatal("key text in the log")
	}
}

func TestSSHConfirmBeforeReprompt(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 1)
	e.setSSHConfig(true, false)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	n := e.prompts()
	e.pin.Confirms(true).Pin(testPassword)
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("a")); err != nil {
		t.Fatal(err)
	}
	if len(e.pin.ConfirmRequests()) != 1 || e.prompts() != n+1 {
		t.Fatalf("confirm %d, password %d", len(e.pin.ConfirmRequests()), e.prompts()-n)
	}
}

func TestSSHConfirmOffMeansNoDialogue(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("a")); err != nil {
		t.Fatal(err)
	}
	if len(e.pin.ConfirmRequests()) != 0 {
		t.Fatal("a dialogue ran with ssh_confirm false")
	}
}

func TestSSHConfirmFollowsConfigWithoutRestart(t *testing.T) {
	e := newEnv(t)
	s := addSSH(t, e, 0)
	e.login()
	e.start()
	cl, _ := e.sshClient()
	pub := pubOf(t, s.ed)
	if _, err := cl.Sign(pub, []byte("a")); err != nil {
		t.Fatal(err)
	}
	e.setSSHConfig(true, false)
	e.pin.Confirms(false)
	if _, err := cl.Sign(pub, []byte("b")); err == nil {
		t.Fatal("signed with ssh_confirm true and a refusal")
	}
}

func rsa2048Key(t testing.TB) *seed.SSHKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &seed.SSHKey{PrivateKey: string(pem.EncodeToMemory(blk)), PublicKey: string(ssh.MarshalAuthorizedKey(pub))}
}

func TestSSHWeakRSAPolicyFollowsConfig(t *testing.T) {
	e := newEnv(t)
	weak := rsa2048Key(t)
	e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-weak", SSHKey: weak})
	e.login()
	e.start()
	cl, _ := e.sshClient()
	pub := pubOf(t, weak)
	if ks, err := cl.List(); err != nil || len(ks) != 0 {
		t.Fatalf("weak key listed by default: %d %v", len(ks), err)
	}
	if _, err := cl.SignWithFlags(pub, []byte("a"), agent.SignatureFlagRsaSha256); err == nil {
		t.Fatal("signed with a weak key by default")
	}
	e.setSSHConfig(false, true)
	if ks, err := cl.List(); err != nil || len(ks) != 1 {
		t.Fatalf("weak key not listed with allow_weak_ssh_rsa: %d %v", len(ks), err)
	}
	if _, err := cl.SignWithFlags(pub, []byte("b"), agent.SignatureFlagRsaSha256); err != nil {
		t.Fatal(err)
	}
	e.setSSHConfig(false, false)
	if ks, err := cl.List(); err != nil || len(ks) != 0 {
		t.Fatalf("weak key still listed after the config change: %d %v", len(ks), err)
	}
}
