package keys_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/zeylos/gbw/internal/keys"
)

func TestVaultMAC(t *testing.T) {
	f := newFixture(t)
	v, err := keys.Unlock(f.stretched, f.protKey, f.protPriv, map[string]string{"org1": f.protOrg})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("canonical db bytes")

	// Reference: one-block HKDF-Expand written out by hand.
	step := hmac.New(sha256.New, f.userSeed.Mac)
	step.Write([]byte("gbw db mac v1\x01"))
	ref := hmac.New(sha256.New, step.Sum(nil))
	ref.Write(data)
	want := ref.Sum(nil)

	got, err := v.MAC(data)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(got, want) {
		t.Fatalf("MAC mismatch\n got %x\nwant %x", got, want)
	}
	other, _ := v.MAC([]byte("other"))
	if hmac.Equal(got, other) {
		t.Fatal("different data gave the same MAC")
	}
	empty, err := v.MAC(nil)
	if err != nil || len(empty) != sha256.Size {
		t.Fatalf("empty data: %x %v", empty, err)
	}

	v.Destroy()
	if _, err := v.MAC(data); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("after Destroy: %v", err)
	}
	var nilVault *keys.Vault
	if _, err := nilVault.MAC(data); !errors.Is(err, keys.ErrLocked) {
		t.Fatalf("nil vault: %v", err)
	}
}
