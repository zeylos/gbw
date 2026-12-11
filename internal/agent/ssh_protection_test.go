package agent_test

import (
	"log"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// copySSHKey makes the server send entry dst with the SSH key cipherstrings of entry src.
func copySSHKey(e *env, src, dst string) {
	e.t.Helper()
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		var from map[string]any
		for _, c := range doc["ciphers"].([]any) {
			if m := c.(map[string]any); m["id"] == src {
				from = m["sshKey"].(map[string]any)
			}
		}
		for _, c := range doc["ciphers"].([]any) {
			if m := c.(map[string]any); m["id"] == dst {
				k := m["sshKey"].(map[string]any)
				k["privateKey"], k["publicKey"] = from["privateKey"], from["publicKey"]
			}
		}
	}).On("GET", "/api/sync"))
	ok(e.t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.srv.ClearFaults()
}

func TestSSHSharedPrivateKeyNeedsReprompt(t *testing.T) {
	e := newEnv(t)
	decoy := e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "decoy", SSHKey: seedOther(t)})
	s := addSSH(t, e, 1)
	e.login()
	e.start()
	copySSHKey(e, s.edID, decoy)
	cl, _ := e.sshClient()
	n := e.prompts()
	e.pin.Cancel()
	if _, err := cl.Sign(pubOf(t, s.ed), []byte("x")); err == nil {
		t.Fatal("signature with a flagged private key and no password")
	}
	if e.prompts() != n+1 {
		t.Fatalf("%d prompts, want 1", e.prompts()-n)
	}
	e.pin.Pin(testPassword)
	cl2, _ := e.sshClient()
	if _, err := cl2.Sign(pubOf(t, s.ed), []byte("x")); err != nil {
		t.Fatal(err)
	}
}

// TestSSHAndDecryptAgree checks that the SSH path and the decrypt action decide the same for one index state.
func TestSSHAndDecryptAgree(t *testing.T) {
	cases := []struct {
		name     string
		reprompt int
		share    bool
		offline  bool
		prompts  int
	}{
		{"unflagged", 0, false, false, 0},
		{"flagged", 1, false, false, 1},
		{"flagged and shared with an unflagged entry", 1, true, false, 1},
		{"unflagged and offline", 0, false, true, 0},
		{"flagged and offline", 1, false, true, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			decoy := ""
			if tc.share {
				decoy = e.acct.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: "decoy", SSHKey: seedOther(t)})
			}
			s := addSSH(t, e, tc.reprompt)
			e.login()
			if tc.offline {
				ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
				e.restart()
				e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
				e.pin.Pin(testPassword)
				ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
			}
			e.start()
			if tc.share {
				copySSHKey(e, s.edID, decoy)
			}
			cs := ""
			for _, en := range e.loadDB().Entries {
				if en.ID == s.edID {
					cs = *en.SSHKey.PrivateKey
				}
			}

			n := e.prompts()
			e.pin.Cancel()
			r := e.doOn(&ipc.Conn{}, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs})
			decryptPrompts, decryptFailed := e.prompts()-n, r.Type == ipc.RespError

			cl, _ := e.sshClient()
			n = e.prompts()
			e.pin.Cancel()
			_, err := cl.Sign(pubOf(t, s.ed), []byte("x"))
			sshPrompts, sshFailed := e.prompts()-n, err != nil

			if decryptPrompts != sshPrompts || decryptFailed != sshFailed {
				t.Fatalf("decrypt: %d prompts, failed %v; ssh: %d prompts, failed %v", decryptPrompts, decryptFailed, sshPrompts, sshFailed)
			}
			if decryptPrompts != tc.prompts {
				t.Fatalf("%d prompts, want %d", decryptPrompts, tc.prompts)
			}
		})
	}
}

func TestStandardLogGoesThroughSanitiser(t *testing.T) {
	e := newEnv(t)
	e.start()
	log.Printf("agent: bad key \x1b[2J\x07 text\nsecond line")
	text := e.logs.text()
	if !strings.Contains(text, "log: agent: bad key") {
		t.Fatalf("the standard log did not reach the agent log: %q", text)
	}
	for _, c := range []string{"\x1b", "\x07"} {
		if strings.Contains(text, c) {
			t.Fatalf("control character %q in the log: %q", c, text)
		}
	}
}
