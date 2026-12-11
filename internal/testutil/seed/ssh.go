package seed

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

func sshItem(signer any, pub any, comment string) (*SSHKey, error) {
	block, err := ssh.MarshalPrivateKey(signer, comment)
	if err != nil {
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &SSHKey{
		PrivateKey:     string(pem.EncodeToMemory(block)),
		PublicKey:      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		KeyFingerprint: ssh.FingerprintSHA256(sshPub),
	}, nil
}

// Ed25519Key returns a key that is the same on every run.
func Ed25519Key() (*SSHKey, error) {
	seed := sha256.Sum256([]byte("gbw-seed-ed25519"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return sshItem(priv, priv.Public(), "gbw-seed-ed25519")
}

// RSAKey3072 returns a new key on every run.
func RSAKey3072() (*SSHKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	return sshItem(priv, &priv.PublicKey, "gbw-seed-rsa3072")
}
