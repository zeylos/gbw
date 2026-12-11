package sshagent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestRSASizeBoundaries(t *testing.T) {
	cases := []struct {
		bits              int
		okDefault, okWeak bool
	}{
		{1024, false, false},
		{2048, false, true},
		{3071, false, true},
		{3072, true, true},
		{4096, true, true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint("bits_", tc.bits), func(t *testing.T) {
			rk := newRSA(t, "r1", "my rsa", tc.bits)
			f := newFake(rk)
			path, _ := startServer(t, f, nil)
			for _, weak := range []bool{false, true} {
				f.setWeakRSA(weak)
				want := tc.okDefault
				if weak {
					want = tc.okWeak
				}
				cl, _ := dialClient(t, path)
				ks, err := cl.List()
				if err != nil {
					t.Fatal(err)
				}
				if (len(ks) == 1) != want {
					t.Fatalf("weak=%v: listed %d keys, want listed=%v", weak, len(ks), want)
				}
				sig, err := cl.SignWithFlags(rk.pub, []byte("data"), agent.SignatureFlagRsaSha256)
				if want {
					if err != nil || rk.pub.Verify([]byte("data"), &ssh.Signature{Format: ssh.KeyAlgoRSASHA256, Blob: sig.Blob}) != nil {
						t.Fatalf("weak=%v: sign failed: %v", weak, err)
					}
				} else if err == nil {
					t.Fatalf("weak=%v: sign worked", weak)
				}
			}
		})
	}
}

func TestWeakRSARefusedBeforePrivateKeyRead(t *testing.T) {
	rk := newRSA(t, "r1", "my rsa", 2048)
	f := newFake(rk)
	path, _ := startServer(t, f, nil)
	cl, _ := dialClient(t, path)
	if _, err := cl.SignWithFlags(rk.pub, []byte("x"), agent.SignatureFlagRsaSha256); err == nil {
		t.Fatal("sign worked")
	}
	if f.pkCalls != 0 {
		t.Fatalf("private key read %d times", f.pkCalls)
	}
}

func TestWeakRSAWarningOnce(t *testing.T) {
	small := newRSA(t, "r1", "small \"rsa\"", 2048)
	tiny := newRSA(t, "r2", "tiny", 1024)
	f := newFake(small, tiny)
	path, _ := startServer(t, f, nil)
	for i := 0; i < 3; i++ {
		cl, _ := dialClient(t, path)
		if _, err := cl.List(); err != nil {
			t.Fatal(err)
		}
		cl.SignWithFlags(small.pub, []byte("x"), agent.SignatureFlagRsaSha256)
	}
	log := f.logText()
	if n := strings.Count(log, `key "small 'rsa'" is an RSA key of 2048 bits`); n != 1 {
		t.Errorf("small key: %d lines\n%s", n, log)
	}
	if n := strings.Count(log, `key "tiny" is an RSA key of 1024 bits`); n != 1 {
		t.Errorf("tiny key: %d lines\n%s", n, log)
	}
	if !strings.Contains(log, "allow_weak_ssh_rsa") {
		t.Errorf("no hint for the 2048 bit key\n%s", log)
	}
	if strings.Contains(strings.SplitAfter(log, `key "tiny"`)[1], "allow_weak_ssh_rsa") {
		t.Errorf("hint for a key that the option cannot accept\n%s", log)
	}
}

func TestSHA1RefusedBeforePrivateKeyRead(t *testing.T) {
	rk := newRSA(t, "r1", "r", 3072)
	f := newFake(rk)
	c := &confirmBackend{fakeBackend: f, answer: true}
	path, _ := startServer(t, c, nil)
	cl, _ := dialClient(t, path)
	if _, err := cl.Sign(rk.pub, []byte("x")); err == nil {
		t.Fatal("sign worked")
	}
	if f.pkCalls != 0 || c.calls != 0 {
		t.Fatalf("private key reads %d, confirm calls %d", f.pkCalls, c.calls)
	}
}

func TestConfirmHookCalledBeforePrivateKeyRead(t *testing.T) {
	ed := newEd25519(t, "e1", "my \x1b[31med")
	c := &confirmBackend{fakeBackend: newFake(ed), answer: true}
	path, _ := startServer(t, c, nil)
	cl, _ := dialClient(t, path)
	sig, err := cl.Sign(ed.pub, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ed.pub.Verify([]byte("x"), sig); err != nil {
		t.Fatal(err)
	}
	if c.calls != 1 || c.pkCallsAtConfirm != 0 || c.pkCalls != 1 {
		t.Fatalf("confirm calls %d, key reads at confirm %d, key reads %d", c.calls, c.pkCallsAtConfirm, c.pkCalls)
	}
	if c.print != ssh.FingerprintSHA256(ed.pub) || strings.ContainsRune(c.name, 0x1b) || !strings.Contains(c.name, "my") {
		t.Fatalf("name %q fingerprint %q", c.name, c.print)
	}
	if c.peer.PID != os.Getpid() || c.peer.UID != os.Geteuid() {
		t.Fatalf("peer %+v", c.peer)
	}
}

func TestConfirmHookRefusal(t *testing.T) {
	cases := []struct {
		name   string
		answer bool
		err    error
	}{
		{"false", false, nil},
		{"error", true, errors.New("dialogue failed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ed := newEd25519(t, "e1", "my ed")
			c := &confirmBackend{fakeBackend: newFake(ed), answer: tc.answer, err: tc.err}
			path, _ := startServer(t, c, nil)
			cl, _ := dialClient(t, path)
			if _, err := cl.Sign(ed.pub, []byte("x")); err == nil {
				t.Fatal("sign worked")
			}
			if c.pkCalls != 0 {
				t.Fatalf("private key read %d times", c.pkCalls)
			}
			if n := strings.Count(c.logText(), `signature for key "my ed" not confirmed`); n != 1 {
				t.Fatalf("%d log lines\n%s", n, c.logText())
			}
			if strings.Contains(c.logText(), "dialogue failed") {
				t.Fatal("hook error text in the log")
			}
		})
	}
}

func TestNoConfirmHook(t *testing.T) {
	ed := newEd25519(t, "e1", "my ed")
	f := newFake(ed)
	path, _ := startServer(t, f, nil)
	cl, _ := dialClient(t, path)
	sig, err := cl.Sign(ed.pub, []byte("x"))
	if err != nil || ed.pub.Verify([]byte("x"), sig) != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.logText(), "not confirmed") {
		t.Fatal(f.logText())
	}
}

func TestConfirmHookNotCalledForListOrUnknownKey(t *testing.T) {
	ed := newEd25519(t, "e1", "a")
	other := newEd25519(t, "e2", "b")
	c := &confirmBackend{fakeBackend: newFake(ed), answer: true}
	path, _ := startServer(t, c, nil)
	cl, _ := dialClient(t, path)
	cl.List()
	cl.Sign(other.pub, []byte("x"))
	if c.calls != 0 {
		t.Fatalf("%d confirm calls", c.calls)
	}
}
