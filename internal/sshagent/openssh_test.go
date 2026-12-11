package sshagent

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSSHKeygenSignVerify signs through the agent with the OpenSSH tool and verifies with the same tool.
func TestSSHKeygenSignVerify(t *testing.T) {
	kg, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is absent")
	}
	for name, k := range map[string]testKey{
		"ed25519": newEd25519(t, "e", "ed"),
		"rsa":     newRSA(t, "r", "rsa", 3072),
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := startServer(t, newFake(k), nil)
			dir := t.TempDir()
			pubFile := filepath.Join(dir, "key.pub")
			pubLine := strings.TrimSpace(string(marshalAuthorized(k)))
			os.WriteFile(pubFile, []byte(pubLine+"\n"), 0o644)
			msg := filepath.Join(dir, "msg")
			os.WriteFile(msg, []byte("hello agent"), 0o644)
			env := append(os.Environ(), "SSH_AUTH_SOCK="+path)
			cmd := exec.Command(kg, "-Y", "sign", "-f", pubFile, "-n", "test", msg)
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sign: %v\n%s", err, out)
			}
			allowed := filepath.Join(dir, "allowed")
			os.WriteFile(allowed, []byte("me "+pubLine+"\n"), 0o644)
			data, _ := os.ReadFile(msg)
			v := exec.Command(kg, "-Y", "verify", "-f", allowed, "-I", "me", "-n", "test", "-s", msg+".sig")
			v.Stdin = bytes.NewReader(data)
			if out, err := v.CombinedOutput(); err != nil {
				t.Fatalf("verify: %v\n%s", err, out)
			}
			bad := exec.Command(kg, "-Y", "verify", "-f", allowed, "-I", "me", "-n", "test", "-s", msg+".sig")
			bad.Stdin = strings.NewReader("other data")
			if err := bad.Run(); err == nil {
				t.Error("verify accepted other data")
			}
		})
	}
}
