package sshagent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"
)

var _ = ssh.Marshal

func pemBytes(b *pem.Block) []byte { return pem.EncodeToMemory(b) }

func newECDSA(t testing.TB, id, name string) testKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeKey(t, id, name, &k.PublicKey, k)
}

func marshalAuthorized(k testKey) []byte { return ssh.MarshalAuthorizedKey(k.pub) }
