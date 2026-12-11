package kdf_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func u(v uint32) *uint32 { return &v }

func contents(t testing.TB, b *locked.Buffer) []byte {
	t.Helper()
	var out []byte
	if err := b.With(func(p []byte) error { out = bytes.Clone(p); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func keyPair(t testing.TB, k keys.Keys) (enc, mac []byte) {
	t.Helper()
	if err := k.With(func(e, m []byte) error {
		enc, mac = bytes.Clone(e), bytes.Clone(m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return enc, mac
}

// Expected values: Python hashlib.pbkdf2_hmac for the master key and the
// password hash, HMAC-SHA256(master key, info || 0x01) for the one-block
// HKDF-Expand output.
var pbkdf2Vectors = []struct {
	pw, email string
	it        uint32
	mk, ph    string
	enc, mac  string
}{
	{"p4ssw0rd", "  Nobody@Example.com ", 5000,
		"13886a60996de3464194ee27f0b21a21b63e5c29f4d5ca23e51ba666356f7baa",
		"af9085451fa7f4d408f1ae76e4563ed013d1d0718e8d5257d1c47528432720ea",
		"5be64d196fc5e705d395017a027b881cfcbb3ebcbd823661f8dd55c59dfe2119",
		"8522167ed9fd12a52b89ad3d679055ab48c72501c3387ba3a6916c82036d8046"},
	{"correct horse", "User@Test.ORG", 6000,
		"bc5165ef90284977d4edca9644069263a1ea3a1667ac21ffb0989c79727e691e",
		"1a0031a0d42fca709bbe144916ed8c81109e06874fd54be6c865d6485ab7c076",
		"454836326fa1fe832c99c427c03cf5f1a2065105e7f3ddd2864777af777249cb",
		"63c939d68fef7c9422a1b502ea182ef5a754d84bca7df3d361cccad860511c69"},
	{"Pässwörd ☃", "x@y.z", 5001,
		"c749702b8125b922df13cd07966b18f6e91ab40c5d3a35e1f883db266fec2c0c",
		"3377529d0300a51f008a12ee242a7471004224e5714233af6344f697a929dea3",
		"4a508449b0e08f05d5be5873fb02ac192fb6cf7b743a211bed940b116747af3d",
		"795365b6c082036560bc5d529b152c6d238957b7507760038fd1f67b3765f91b"},
}

// Expected values: `openssl kdf ARGON2ID` (OpenSSL 3.6) with salt = SHA-256(lowercased email).
var argonVectors = []struct {
	pw, email string
	t, m, p   uint32
	mk        string
}{
	{"p4ssw0rd", "  Nobody@Example.com ", 2, 16, 2, "3d1ea328c5cc8211d89f68470a13727f5eef8c876c0604c12ed0f097af866292"},
	{"hunter2", "a@b.co", 3, 16, 1, "4a3e204bf25a5e80427f3bb89c03df0bb79b805f1cc89024c92e5c4a673a2f8d"},
	{"Pässwörd ☃", "Z@Z.org", 2, 32, 3, "66e259911960ca465ba4058f389b8a876173726e8134909820a70fc19a39e54c"},
}

func TestPBKDF2Vectors(t *testing.T) {
	for _, v := range pbkdf2Vectors {
		mk, err := kdf.MasterKey([]byte(v.pw), v.email, kdf.Params{Type: kdf.PBKDF2, Iterations: v.it}, false)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(contents(t, mk)) != v.mk {
			t.Fatalf("master key %x", contents(t, mk))
		}
		ph, err := kdf.PasswordHash(mk, []byte(v.pw))
		if err != nil || hex.EncodeToString(contents(t, ph)) != v.ph {
			t.Fatalf("hash %v", err)
		}
		ph.Destroy()
		st, err := kdf.Stretch(mk)
		if err != nil {
			t.Fatal(err)
		}
		enc, mac := keyPair(t, st)
		if hex.EncodeToString(enc) != v.enc || hex.EncodeToString(mac) != v.mac {
			t.Fatal("stretch mismatch")
		}
		st.Destroy()
		mk.Destroy()
	}
}

func TestArgon2Vectors(t *testing.T) {
	for _, v := range argonVectors {
		mk, err := kdf.MasterKey([]byte(v.pw), v.email, kdf.Params{Type: kdf.Argon2id, Iterations: v.t, Memory: u(v.m), Parallelism: u(v.p)}, false)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(contents(t, mk)) != v.mk {
			t.Fatalf("master key %x", contents(t, mk))
		}
		mk.Destroy()
	}
}

func TestCrossCheckWithSeed(t *testing.T) {
	sk := seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}
	want, _ := seed.MasterKey("pw", "A@b.c", sk)
	mk, err := kdf.MasterKey([]byte("pw"), "A@b.c", kdf.Params{Type: kdf.PBKDF2, Iterations: 5000}, false)
	if err != nil || hex.EncodeToString(contents(t, mk)) != hex.EncodeToString(want) {
		t.Fatal("PBKDF2 differs from seed")
	}
	wantHash, _ := seed.MasterPasswordHash(want, "pw")
	ph, _ := kdf.PasswordHash(mk, []byte("pw"))
	if base64.StdEncoding.EncodeToString(contents(t, ph)) != wantHash {
		t.Fatal("hash differs from seed")
	}
	wantKey, _ := seed.StretchKey(want)
	st, _ := kdf.Stretch(mk)
	if enc, mac := keyPair(t, st); !bytes.Equal(enc, wantKey.Enc) || !bytes.Equal(mac, wantKey.Mac) {
		t.Fatal("stretch differs from seed")
	}
	wantA, _ := seed.MasterKey("pw", "A@b.c", seed.KDF{Type: seed.KDFArgon2id, Iterations: 2, Memory: 16, Parallelism: 2})
	a, err := kdf.MasterKey([]byte("pw"), " a@B.c", kdf.Params{Type: kdf.Argon2id, Iterations: 2, Memory: u(16), Parallelism: u(2)}, false)
	if err != nil || hex.EncodeToString(contents(t, a)) != hex.EncodeToString(wantA) {
		t.Fatal("Argon2id differs from seed")
	}
}

func TestValidate(t *testing.T) {
	a := func(it, m, p uint32) kdf.Params {
		return kdf.Params{Type: kdf.Argon2id, Iterations: it, Memory: u(m), Parallelism: u(p)}
	}
	pb := func(it uint32) kdf.Params { return kdf.Params{Type: kdf.PBKDF2, Iterations: it} }
	tests := []struct {
		name  string
		p     kdf.Params
		weak  bool
		want  error
		field string
	}{
		{"pbkdf2 min", pb(kdf.PBKDF2MinIterations), false, nil, ""},
		{"pbkdf2 below min", pb(kdf.PBKDF2MinIterations - 1), false, kdf.ErrWeakKDF, "iterations"},
		{"pbkdf2 below min weak", pb(kdf.PBKDF2MinIterations - 1), true, nil, ""},
		{"pbkdf2 one weak", pb(1), true, nil, ""},
		{"pbkdf2 zero", pb(0), false, kdf.ErrInvalidKDF, "iterations"},
		{"pbkdf2 zero weak", pb(0), true, kdf.ErrInvalidKDF, "iterations"},
		{"pbkdf2 max", pb(kdf.PBKDF2MaxIterations), false, nil, ""},
		{"pbkdf2 above max", pb(kdf.PBKDF2MaxIterations + 1), false, kdf.ErrKDFTooExpensive, "iterations"},
		{"pbkdf2 above max weak", pb(kdf.PBKDF2MaxIterations + 1), true, kdf.ErrKDFTooExpensive, "iterations"},
		{"pbkdf2 huge", pb(1<<32 - 1), true, kdf.ErrKDFTooExpensive, "iterations"},
		{"argon min", a(kdf.Argon2MinIterations, kdf.Argon2MinMemoryMiB, 1), false, nil, ""},
		{"argon max", a(10, 1024, 16), false, nil, ""},
		{"argon iter one", a(1, 64, 4), false, kdf.ErrWeakKDF, "iterations"},
		{"argon iter one weak", a(1, 64, 4), true, nil, ""},
		{"argon iter two", a(2, 64, 4), false, nil, ""},
		{"argon iter zero", a(0, 64, 4), false, kdf.ErrInvalidKDF, "iterations"},
		{"argon iter zero weak", a(0, 64, 4), true, kdf.ErrInvalidKDF, "iterations"},
		{"argon iter above", a(11, 64, 4), false, kdf.ErrKDFTooExpensive, "iterations"},
		{"argon iter above weak", a(11, 64, 4), true, kdf.ErrKDFTooExpensive, "iterations"},
		{"argon mem below", a(3, 14, 4), false, kdf.ErrWeakKDF, "memory"},
		{"argon mem 15", a(3, 15, 4), false, nil, ""},
		{"argon mem below weak", a(3, 14, 4), true, nil, ""},
		{"argon mem zero weak", a(3, 0, 4), true, kdf.ErrInvalidKDF, "memory"},
		{"argon mem above", a(3, 1025, 4), false, kdf.ErrKDFTooExpensive, "memory"},
		{"argon mem above weak", a(3, 1025, 4), true, kdf.ErrKDFTooExpensive, "memory"},
		{"argon mem overflow", a(3, 1<<22, 4), true, kdf.ErrKDFTooExpensive, "memory"},
		{"argon mem max uint32", a(3, 1<<32-1, 4), true, kdf.ErrKDFTooExpensive, "memory"},
		{"argon par zero", a(3, 64, 0), true, kdf.ErrInvalidKDF, "parallelism"},
		{"argon par above", a(3, 64, 17), false, kdf.ErrKDFTooExpensive, "parallelism"},
		{"argon par 256", a(3, 64, 256), true, kdf.ErrKDFTooExpensive, "parallelism"},
		{"argon nil memory", kdf.Params{Type: kdf.Argon2id, Iterations: 3, Parallelism: u(2)}, true, kdf.ErrInvalidKDF, "memory"},
		{"argon nil parallelism", kdf.Params{Type: kdf.Argon2id, Iterations: 3, Memory: u(64)}, true, kdf.ErrInvalidKDF, "parallelism"},
		{"argon both nil", kdf.Params{Type: kdf.Argon2id, Iterations: 3}, false, kdf.ErrInvalidKDF, "memory"},
		{"unknown type", kdf.Params{Type: 2, Iterations: 600000}, true, kdf.ErrInvalidKDF, "type"},
		{"negative type", kdf.Params{Type: -1, Iterations: 600000}, true, kdf.ErrInvalidKDF, "type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.p.Validate(tc.weak)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("error %q does not name %q", err, tc.field)
			}
		})
	}
}

func TestArgonIterationsErrorHint(t *testing.T) {
	err := kdf.Params{Type: kdf.Argon2id, Iterations: 1, Memory: u(64), Parallelism: u(4)}.Validate(false)
	for _, want := range []string{"allow_weak_kdf", "web vault under Settings, Security, Keys"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("error %v does not contain %q", err, want)
		}
	}
}

func TestMasterKeyRejectsUnsafeParams(t *testing.T) {
	bad := []struct {
		p    kdf.Params
		want error
	}{
		{kdf.Params{Type: kdf.PBKDF2}, kdf.ErrInvalidKDF},
		{kdf.Params{Type: kdf.PBKDF2, Iterations: kdf.PBKDF2MaxIterations + 1}, kdf.ErrKDFTooExpensive},
		{kdf.Params{Type: kdf.PBKDF2, Iterations: 1<<32 - 1}, kdf.ErrKDFTooExpensive},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 2}, kdf.ErrInvalidKDF},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 2, Memory: u(1 << 22), Parallelism: u(1)}, kdf.ErrKDFTooExpensive},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 2, Memory: u(0), Parallelism: u(1)}, kdf.ErrInvalidKDF},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 2, Memory: u(16), Parallelism: u(0)}, kdf.ErrInvalidKDF},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 2, Memory: u(16), Parallelism: u(256)}, kdf.ErrKDFTooExpensive},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 0, Memory: u(16), Parallelism: u(1)}, kdf.ErrInvalidKDF},
		{kdf.Params{Type: kdf.Argon2id, Iterations: 11, Memory: u(16), Parallelism: u(1)}, kdf.ErrKDFTooExpensive},
		{kdf.Params{Type: 7, Iterations: 5000}, kdf.ErrInvalidKDF},
	}
	for i, tc := range bad {
		for _, weak := range []bool{false, true} {
			if mk, err := kdf.MasterKey([]byte("x"), "a@b.c", tc.p, weak); !errors.Is(err, tc.want) || mk != nil {
				t.Fatalf("%d weak=%v: %v", i, weak, err)
			}
		}
	}
}

func TestMasterKeyEnforcesLowerLimits(t *testing.T) {
	weak := []kdf.Params{
		{Type: kdf.PBKDF2, Iterations: kdf.PBKDF2MinIterations - 1},
		{Type: kdf.Argon2id, Iterations: 1, Memory: u(kdf.Argon2MinMemoryMiB - 1), Parallelism: u(1)},
	}
	for i, p := range weak {
		if mk, err := kdf.MasterKey([]byte("x"), "a@b.c", p, false); !errors.Is(err, kdf.ErrWeakKDF) || mk != nil {
			t.Fatalf("%d: %v", i, err)
		}
		mk, err := kdf.MasterKey([]byte("x"), "a@b.c", p, true)
		if err != nil {
			t.Fatalf("%d allowWeak: %v", i, err)
		}
		mk.Destroy()
	}
}

func TestKeyLengthChecks(t *testing.T) {
	mk, _ := kdf.MasterKey([]byte("x"), "a@b.c", kdf.Params{Type: kdf.PBKDF2, Iterations: 1}, true)
	mk.Destroy()
	if _, err := kdf.Stretch(mk); !errors.Is(err, keys.ErrKeyLength) {
		t.Fatalf("destroyed key: %v", err)
	}
	if _, err := kdf.PasswordHash(nil, []byte("x")); !errors.Is(err, keys.ErrKeyLength) {
		t.Fatalf("nil key: %v", err)
	}
}

func TestErrorsDoNotLeakPassword(t *testing.T) {
	err := kdf.Params{Type: kdf.PBKDF2, Iterations: 1}.Validate(false)
	_, err2 := kdf.MasterKey([]byte("hunter2-secret"), "a@b.c", kdf.Params{Type: 9}, false)
	for _, e := range []error{err, err2} {
		if strings.Contains(e.Error(), "hunter2") {
			t.Fatal("leak")
		}
	}
}

// Expected values: Python 3 str.lower() (full Unicode lowercasing with the
// Final_Sigma rule, the same as JavaScript toLowerCase and Rust
// to_lowercase) after a trim of the JavaScript whitespace set (the
// ECMAScript WhiteSpace and LineTerminator code points: no U+0085, with
// U+FEFF). Generated by a separate Python script, not by Go.
var emailVectors = []struct{ in, want string }{
	{"User@Example.COM", "user@example.com"},
	{"  Nobody@Example.com ", "nobody@example.com"},
	{"\u0130stanbul@Example.com", "i\u0307stanbul@example.com"},
	{"I\u0307@x.org", "i\u0307@x.org"},
	{"\u039f\u0394\u039f\u03a3@x.gr", "\u03bf\u03b4\u03bf\u03c2@x.gr"},
	{"\u03a3@x.gr", "\u03c3@x.gr"},
	{"\u0391\u03a3\u0391@x.gr", "\u03b1\u03c3\u03b1@x.gr"},
	{"\u0391.\u03a3@x.gr", "\u03b1.\u03c2@x.gr"},
	{"\u0391\u03a3.\u0392@x.gr", "\u03b1\u03c3.\u03b2@x.gr"},
	{"\u0391\u03a3'\u0392@x.gr", "\u03b1\u03c3'\u03b2@x.gr"},
	{"1\u03a3@x.gr", "1\u03c3@x.gr"},
	{"\u03a3\u0391@x.gr", "\u03c3\u03b1@x.gr"},
	{"\ufeffA@b.c", "a@b.c"},
	{"\u0085A@b.c\u0085", "\u0085a@b.c\u0085"},
	{"\u00a0\u2003A@b.c\u3000", "a@b.c"},
	{"\u180eA@b.c", "\u180ea@b.c"},
	{"\u200bA@b.c", "\u200ba@b.c"},
	{"\u00c4\u00d6\u00dc@Stra\u00dfe.DE", "\u00e4\u00f6\u00fc@stra\u00dfe.de"},
	{"\u212aelvin@x.org", "kelvin@x.org"},
	{"\u0391\u03a3.@x.gr", "\u03b1\u03c2.@x.gr"},
	{"\u03a3\u03a3@x.gr", "\u03c3\u03c2@x.gr"},
	{"\u0391\u00ad\u03a3@x.gr", "\u03b1\u00ad\u03c2@x.gr"},
	{"\u1e9e@x.de", "\u00df@x.de"},
	{"\U0001d7ce\u03a3@x.gr", "\U0001d7ce\u03c3@x.gr"},
}

func TestNormalizeEmail(t *testing.T) {
	for _, v := range emailVectors {
		if got := kdf.NormalizeEmail(v.in); got != v.want {
			t.Errorf("NormalizeEmail(%q) = %q, want %q", v.in, got, v.want)
		}
	}
}

func TestMasterKeyUsesNormalizedEmail(t *testing.T) {
	p := kdf.Params{Type: kdf.PBKDF2, Iterations: 5000}
	a, err := kdf.MasterKey([]byte("pw"), " \u0391\u03a3@X.gr\ufeff", p, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := kdf.MasterKey([]byte("pw"), "\u03b1\u03c2@x.gr", p, false)
	c, _ := kdf.MasterKey([]byte("pw"), "\u03b1\u03c3@x.gr", p, false)
	if !bytes.Equal(contents(t, a), contents(t, b)) || bytes.Equal(contents(t, a), contents(t, c)) {
		t.Error("final sigma not applied to the salt")
	}
}

func TestPasswordHashInLockedMemory(t *testing.T) {
	mk, _ := kdf.MasterKey([]byte("pw"), "a@b.c", kdf.Params{Type: kdf.PBKDF2, Iterations: 5000}, false)
	defer mk.Destroy()
	ph, err := kdf.PasswordHash(mk, []byte("pw"))
	if err != nil || ph.Len() != 32 {
		t.Fatalf("hash: %v", err)
	}
	ph.Destroy()
}
