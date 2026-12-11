//go:build oracle

package sshagent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	gbwagent "github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/pinentry/pinentrytest"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/test/diff"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestOracleParity(t *testing.T) {
	root, err := diff.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	tool := diff.RBW(root)
	for _, p := range []string{tool.Bin, tool.AgentBin} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("oracle binary missing: %v", err)
		}
	}
	t.Run("mock", func(t *testing.T) {
		pw := "mock master password"
		srv := mockserver.New(t, mockserver.Options{})
		acct := srv.AddAccount(mockserver.AccountConfig{Email: "alice@example.com", Password: pw, KDF: seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}})
		ed, _ := seed.Ed25519Key()
		rk, _ := seed.RSAKey3072()
		rk2, _ := seed.RSAKey3072()
		for _, k := range []*seed.SSHKey{ed, rk, rk2} {
			k.PrivateKey = wrap70(k.PrivateKey)
		}
		acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-ed25519", SSHKey: ed})
		acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-rsa3072", SSHKey: rk})
		acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "ssh-rsa3072-b", SSHKey: rk2})
		parity(t, root, tool, srv.URL(), "alice@example.com", pw, true)
	})
	t.Run("live", func(t *testing.T) {
		if err := diff.ServerAlive(diff.DefaultBaseURL); err != nil {
			t.Skipf("no Vaultwarden: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(root, "test", "fixture", "seed.json"))
		if err != nil {
			t.Skip(err)
		}
		var res seed.Result
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		var alice *seed.Account
		for i := range res.Accounts {
			if res.Accounts[i].Name == "alice" {
				alice = &res.Accounts[i]
			}
		}
		if alice == nil {
			t.Skip("no alice in the seed")
		}
		parity(t, root, tool, diff.DefaultBaseURL, alice.Email, alice.MasterPassword, false)
	})
}

func TestMain(m *testing.M) {
	mockserver.SetPortRange(19900, 19939)
	os.Exit(m.Run())
}

func parity(t *testing.T, root string, tool diff.Tool, baseURL, email, password string, strict bool) {
	pin, err := diff.BuildFakePinentry(root, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	r, err := diff.NewRunner(diff.RunnerOptions{Tool: tool, Email: email, Password: password,
		BaseURL: baseURL, Pinentry: pin, Configure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, args := range [][]string{{"login"}, {"unlock"}, {"sync"}} {
		if out, err := r.Exec(args, nil, nil, "ok"); err != nil || out.Exit != 0 {
			t.Skipf("rbw %v failed (is the server seeded?): %v %s", args, err, out.Stderr)
		}
	}
	rbwSock := filepath.Join(r.Dir, "run", "rbw", "ssh-agent-socket")

	root2, err := os.MkdirTemp("", "gbo")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root2)
	paths := dirs.Paths{Config: filepath.Join(root2, "c"), Cache: filepath.Join(root2, "k"), Data: filepath.Join(root2, "d"), Runtime: filepath.Join(root2, "r")}
	for _, p := range []string{paths.Config, paths.Cache, paths.Data, paths.Runtime} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	em, base := email, baseURL
	cfg.Email, cfg.BaseURLRaw = &em, &base
	pe := "pinentry-fake"
	cfg.Pinentry = pe
	if err := config.Save(paths, cfg); err != nil {
		t.Fatal(err)
	}
	fake := &pinentrytest.Fake{}
	ga, err := gbwagent.New(gbwagent.Options{Paths: paths, Version: "test", Log: t.Logf,
		NewPinentry: func(string) pinentry.Runner { return fake }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ga.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	select {
	case <-ga.Ready():
	case err := <-done:
		t.Fatal(err)
	}
	fake.Pin(password)
	if r := ga.Handle(ctx, &ipc.Conn{}, ipc.Request{Env: map[string]string{}, Action: ipc.Action{Type: ipc.ActionLogin}}); r.Type != ipc.RespAck {
		t.Fatalf("gbw login: %+v", r)
	}
	gbwSock := paths.SSHSocket()

	connect := func(sock string) agent.ExtendedAgent {
		c, err := net.DialTimeout("unix", sock, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(60 * time.Second))
		return agent.NewClient(c)
	}
	rb, gb := connect(rbwSock), connect(gbwSock)

	text := func(ks []*agent.Key) []string {
		var out []string
		for _, k := range ks {
			pk, err := ssh.ParsePublicKey(k.Blob)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(ssh.MarshalAuthorizedKey(pk))+"|"+k.Comment)
		}
		sort.Strings(out)
		return out
	}
	rk, err := rb.List()
	if err != nil {
		t.Fatalf("rbw list: %v", err)
	}
	gk, err := gb.List()
	if err != nil {
		t.Fatalf("gbw list: %v", err)
	}
	rt, gt := text(rk), text(gk)
	if len(rt) < 2 {
		t.Fatalf("rbw lists %d keys", len(rt))
	}
	if len(rt) != len(gt) {
		t.Fatalf("rbw lists %d keys, gbw %d", len(rt), len(gt))
	}
	for i := range rt {
		if rt[i] != gt[i] {
			t.Errorf("list entry %d differs:\nrbw %q\ngbw %q", i, rt[i], gt[i])
		}
	}

	defer func() {
		if t.Failed() {
			logs, _ := filepath.Glob(filepath.Join(r.Dir, "*", "rbw", "*"))
			for _, l := range logs {
				if b, err := os.ReadFile(l); err == nil && len(b) < 4000 {
					t.Logf("%s:\n%s", l, b)
				}
			}
		}
	}()
	data := []byte("oracle parity data")
	for _, k := range gk {
		pk, _ := ssh.ParsePublicKey(k.Blob)
		for _, flags := range []agent.SignatureFlags{0, agent.SignatureFlagRsaSha256, agent.SignatureFlagRsaSha512, agent.SignatureFlagRsaSha256 | agent.SignatureFlagRsaSha512} {
			rs, rerr := rb.SignWithFlags(pk, data, flags)
			gs, gerr := gb.SignWithFlags(pk, data, flags)
			if !strict && rerr != nil {
				t.Logf("%s flags %d: rbw cannot sign (%v); gbw %v", pk.Type(), flags, rerr, gerr)
				continue
			}
			if (rerr == nil) != (gerr == nil) {
				t.Errorf("%s flags %d: rbw err %v, gbw err %v", pk.Type(), flags, rerr, gerr)
				continue
			}
			if rerr != nil {
				continue
			}
			if rs.Format != gs.Format || !bytes.Equal(rs.Blob, gs.Blob) {
				t.Errorf("%s flags %d: signatures differ (rbw %s verify %v, gbw %s verify %v)", pk.Type(), flags,
					rs.Format, pk.Verify(data, rs), gs.Format, pk.Verify(data, gs))
			} else if err := pk.Verify(data, gs); err != nil {
				t.Errorf("%s flags %d: identical signature does not verify: %v", pk.Type(), flags, err)
			}
		}
	}
}

// wrap70 breaks the base64 body at 70 columns, as OpenSSH does. The ssh-key crate of rbw refuses lines of 64.
func wrap70(pem string) string {
	lines := strings.Split(strings.TrimSpace(pem), "\n")
	body := strings.Join(lines[1:len(lines)-1], "")
	var b strings.Builder
	b.WriteString(lines[0] + "\n")
	for len(body) > 70 {
		b.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	b.WriteString(body + "\n" + lines[len(lines)-1] + "\n")
	return b.String()
}
