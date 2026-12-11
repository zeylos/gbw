package keys_test

import (
	"errors"
	"testing"

	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
)

func TestNewVaultOpensChainWithGivenUserKey(t *testing.T) {
	f := newFixture(t)
	user, err := lockedUser(f)
	if err != nil {
		t.Fatal(err)
	}
	v, err := keys.NewVault(user, f.protPriv, map[string]string{"org": f.protOrg, "bad": "4.AAAA"})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Destroy()
	enc, err := v.Encrypt([]byte("hello"), "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Decrypt(enc, nil, "")
	if err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := v.Encrypt([]byte("x"), "org"); err != nil {
		t.Fatalf("org key: %v", err)
	}
	if s := v.SkippedOrgs(); len(s) != 1 || s[0] != "bad" {
		t.Fatalf("skipped %v", s)
	}
}

func TestNewVaultDestroysUserKeyOnError(t *testing.T) {
	f := newFixture(t)
	user, err := lockedUser(f)
	if err != nil {
		t.Fatal(err)
	}
	v, err := keys.NewVault(user, "garbage", nil)
	if v != nil || !errors.Is(err, keys.ErrCorruptVault) {
		t.Fatalf("%v %v", v, err)
	}
	if err := user.With(func(_, _ []byte) error { return nil }); !errors.Is(err, locked.ErrDestroyed) {
		t.Fatalf("the user key lives on: %v", err)
	}
}

func lockedUser(f fixture) (keys.Keys, error) {
	b, err := locked.FromBytes(f.userSeed.Bytes())
	if err != nil {
		return keys.Keys{}, err
	}
	return keys.NewKeys(b)
}

func TestSameUserKey(t *testing.T) {
	f := newFixture(t)
	user, _ := lockedUser(f)
	v, err := keys.NewVault(user, f.protPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := lockedUser(f)
	defer same.Destroy()
	if !v.SameUserKey(same) {
		t.Fatal("equal keys differ")
	}
	other, _ := newKeys(t)
	defer other.Destroy()
	if v.SameUserKey(other) {
		t.Fatal("different keys are equal")
	}
	// A key that differs only in the MAC half or only in the AES half.
	for _, pos := range []int{0, 63} {
		b := append([]byte(nil), f.userSeed.Bytes()...)
		b[pos] ^= 1
		buf, _ := locked.FromBytes(b)
		k, _ := keys.NewKeys(buf)
		if v.SameUserKey(k) {
			t.Errorf("a key that differs at byte %d is equal", pos)
		}
		k.Destroy()
	}
	if v.SameUserKey(keys.Keys{}) {
		t.Fatal("the zero key is equal")
	}
	var nilVault *keys.Vault
	if nilVault.SameUserKey(same) {
		t.Fatal("nil vault")
	}
	v.Destroy()
	if v.SameUserKey(same) {
		t.Fatal("destroyed vault")
	}
}
