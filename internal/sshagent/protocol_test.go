package sshagent

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestListAndSign(t *testing.T) {
	ed := newEd25519(t, "e1", "my ed")
	rk := newRSA(t, "r1", "my rsa", 3072)
	f := newFake(ed, rk)
	path, _ := startServer(t, f, nil)
	cl, _ := dialClient(t, path)

	ks, err := cl.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 2 {
		t.Fatalf("got %d keys", len(ks))
	}
	for i, k := range []testKey{ed, rk} {
		if !bytes.Equal(ks[i].Blob, k.pub.Marshal()) || ks[i].Format != k.pub.Type() || ks[i].Comment != "" {
			t.Errorf("key %d differs: %+v", i, ks[i])
		}
	}
	data := []byte("data to sign")
	sig, err := cl.Sign(ed.pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != "ssh-ed25519" || ed.pub.Verify(data, sig) != nil {
		t.Errorf("bad ed25519 signature %q", sig.Format)
	}
	cases := []struct {
		flags agent.SignatureFlags
		want  string
	}{
		{agent.SignatureFlagRsaSha256, "rsa-sha2-256"},
		{agent.SignatureFlagRsaSha512, "rsa-sha2-512"},
		{agent.SignatureFlagRsaSha256 | agent.SignatureFlagRsaSha512, "rsa-sha2-512"},
	}
	for _, c := range cases {
		sig, err := cl.SignWithFlags(rk.pub, data, c.flags)
		if err != nil {
			t.Fatalf("flags %d: %v", c.flags, err)
		}
		if sig.Format != c.want {
			t.Errorf("flags %d: format %q, want %q", c.flags, sig.Format, c.want)
		}
		if err := rk.pub.Verify(data, sig); err != nil {
			t.Errorf("flags %d: %v", c.flags, err)
		}
	}
	// The SHA-1 signature is refused, with no flag and with only the reserved flag.
	for _, flags := range []agent.SignatureFlags{0, agent.SignatureFlagReserved} {
		if sig, err := cl.SignWithFlags(rk.pub, data, flags); err == nil {
			t.Errorf("flags %d: signed with %q, want a refusal", flags, sig.Format)
		}
	}
	if !strings.Contains(f.logText(), "refused an ssh-rsa (SHA-1) signature") {
		t.Errorf("no log line for the refusal: %q", f.logText())
	}
	// A flag on an Ed25519 key is ignored, as in rbw.
	if sig, err := cl.SignWithFlags(ed.pub, data, agent.SignatureFlagRsaSha512); err != nil || ed.pub.Verify(data, sig) != nil {
		t.Errorf("ed25519 with flag: %v", err)
	}
	if f.touches == 0 {
		t.Error("Touch was not called")
	}
}

func TestUnsupportedOperations(t *testing.T) {
	ed := newEd25519(t, "e1", "k")
	path, _ := startServer(t, newFake(ed), nil)
	cl, _ := dialClient(t, path)
	if err := cl.RemoveAll(); err == nil {
		t.Error("RemoveAll worked")
	}
	if err := cl.Remove(ed.pub); err == nil {
		t.Error("Remove worked")
	}
	if err := cl.Lock([]byte("x")); err == nil {
		t.Error("Lock worked")
	}
	if err := cl.Unlock([]byte("x")); err == nil {
		t.Error("Unlock worked")
	}
	if err := cl.Add(agent.AddedKey{PrivateKey: ed.priv}); err == nil {
		t.Error("Add worked")
	}
	if _, err := cl.Extension("session-bind@openssh.com", []byte{1}); err == nil {
		t.Error("Extension worked")
	}
	if _, err := cl.Signers(); err != nil {
		// Signers lists, then builds signers that fail on use: listing itself works.
		t.Errorf("Signers: %v", err)
	}
	// The connection is still usable.
	if ks, err := cl.List(); err != nil || len(ks) != 1 {
		t.Errorf("list after refusals: %v", err)
	}
}

func TestUnknownKeyFails(t *testing.T) {
	ed := newEd25519(t, "e1", "k")
	other := newEd25519(t, "e2", "other")
	f := newFake(ed)
	path, _ := startServer(t, f, nil)
	cl, _ := dialClient(t, path)
	if _, err := cl.Sign(other.pub, []byte("x")); err == nil {
		t.Fatal("signed with an unknown key")
	}
	if f.pkCalls != 0 {
		t.Error("the private key of another entry was requested")
	}
}

func TestPrivateKeyErrors(t *testing.T) {
	ed := newEd25519(t, "e1", "k")
	other := newEd25519(t, "e2", "o")
	enc, err := ssh.MarshalPrivateKeyWithPassphrase(ed.priv, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey := newECDSA(t, "c1", "ec")
	cases := map[string][]byte{
		"garbage":    []byte("not a key"),
		"encrypted":  pemBytes(enc),
		"mismatch":   other.pem,
		"empty":      nil,
		"ecdsa":      ecdsaKey.pem,
		"truncated":  ed.pem[:len(ed.pem)/2],
		"nul bytes":  bytes.Repeat([]byte{0}, 300),
		"pem header": []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n"),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(ed)
			f.pems["e1"] = p
			if name == "ecdsa" {
				f.keys[0].PublicKey = ecdsaKey.pub
			}
			path, _ := startServer(t, f, nil)
			cl, _ := dialClient(t, path)
			pub := f.keys[0].PublicKey
			if _, err := cl.Sign(pub, []byte("x")); err == nil {
				t.Fatal("signature despite a bad key")
			}
			if ks, err := cl.List(); err != nil || len(ks) != 1 {
				t.Errorf("connection unusable after the error: %v", err)
			}
			if strings.Contains(f.logText(), "BEGIN") {
				t.Error("key text in log")
			}
		})
	}
}

func TestBackendErrorGivesFailure(t *testing.T) {
	ed := newEd25519(t, "e1", "k")
	f := newFake(ed)
	f.keysErr = errTest
	path, _ := startServer(t, f, nil)
	cl, _ := dialClient(t, path)
	if _, err := cl.List(); err == nil {
		t.Error("list worked")
	}
	f.keysErr = nil
	f.pkErr = errTest
	if _, err := cl.Sign(ed.pub, []byte("x")); err == nil {
		t.Error("sign worked")
	}
}

func TestEd25519WarningOnce(t *testing.T) {
	ed := newEd25519(t, "e1", "my \"ed\"\nkey")
	ed2 := newEd25519(t, "e2", "second")
	rk := newRSA(t, "r1", "rsa", 3072)
	f := newFake(ed, ed2, rk)
	path, _ := startServer(t, f, nil)
	for i := 0; i < 3; i++ {
		cl, _ := dialClient(t, path)
		if _, err := cl.List(); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.Sign(ed.pub, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	n1 := strings.Count(f.logText(), `key "my 'ed' key" uses Ed25519`)
	n2 := strings.Count(f.logText(), `key "second" uses Ed25519`)
	if n1 != 1 || n2 != 1 || strings.Contains(f.logText(), "rsa") {
		t.Errorf("warnings: %d %d\n%s", n1, n2, f.logText())
	}
	want := `ssh: key "second" uses Ed25519, an elliptic curve algorithm that the NSA advisory of December 2026 flags; plan a change to another key type`
	if !strings.Contains(f.logText(), want) {
		t.Errorf("warning text differs:\n%s", f.logText())
	}
}

func TestLogHasNoKeyMaterial(t *testing.T) {
	ed := newEd25519(t, "e1", "k")
	rk := newRSA(t, "r1", "r", 3072)
	f := newFake(ed, rk)
	path, _ := startServer(t, f, nil)
	cl, c := dialClient(t, path)
	cl.List()
	cl.Sign(ed.pub, []byte("x"))
	c.Write([]byte{0, 0, 0, 5, 13, 1, 2, 3, 4})
	body := string(rk.pem[bytes.IndexByte(rk.pem, '\n')+1:])
	for _, l := range strings.Split(f.logText(), "\n") {
		if len(l) > 200 || strings.Contains(l, body[:40]) {
			t.Errorf("suspicious log line: %q", l)
		}
	}
}
