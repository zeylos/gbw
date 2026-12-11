package seed

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// The expected values come from Python hashlib.pbkdf2_hmac, checked with `openssl kdf PBKDF2`,
// and from HMAC-SHA256(masterKey, info || 0x01), which is the one-block HKDF-Expand output.
func TestMasterKeyKnownAnswer(t *testing.T) {
	kdf := KDF{Type: KDFPBKDF2, Iterations: 600000}
	mk, err := MasterKey("p4ssw0rd", "  Nobody@Example.com ", kdf)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(mk), "b8a14738db4ab1bfe146da8091f21c16c8c1a8bd9351b8045ad2224eac494985"; got != want {
		t.Fatalf("master key = %s, want %s", got, want)
	}
	h, err := MasterPasswordHash(mk, "p4ssw0rd")
	if err != nil {
		t.Fatal(err)
	}
	if want := "WluaXYfwNribybeGTMg2ZCEoLG40PX8rykclFVMG4HY="; h != want {
		t.Fatalf("hash = %s, want %s", h, want)
	}
	sk, err := StretchKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(sk.Enc), "253e592b16a8a336c3233662a196e760131fb474e4413f16a8071792c571a622"; got != want {
		t.Fatalf("enc = %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(sk.Mac), "196f9796342c0a57054a738d35bc67b3f1326f1a4ef38052c620f9c4a40e0968"; got != want {
		t.Fatalf("mac = %s, want %s", got, want)
	}
}

func TestArgon2idMasterKey(t *testing.T) {
	kdf := KDF{Type: KDFArgon2id, Iterations: 1, Memory: 8, Parallelism: 1}
	a, err := MasterKey("pw", "a@example.com", kdf)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := MasterKey("pw", "A@example.com", kdf)
	if len(a) != 32 || hex.EncodeToString(a) != hex.EncodeToString(b) {
		t.Fatal("Argon2id key must have 32 bytes and ignore email case")
	}
}

func TestCipherstringFormatAndRoundTrip(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^2\.([A-Za-z0-9+/=]+)\|([A-Za-z0-9+/=]+)\|([A-Za-z0-9+/=]+)$`)
	for _, pt := range []string{"", "a", "0123456789abcdef", "Café 日本語\nline2"} {
		cs, err := EncryptString(key, pt)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindStringSubmatch(cs)
		if m == nil {
			t.Fatalf("bad format: %s", cs)
		}
		iv, _ := base64.StdEncoding.DecodeString(m[1])
		ct, _ := base64.StdEncoding.DecodeString(m[2])
		mac, _ := base64.StdEncoding.DecodeString(m[3])
		if len(iv) != 16 || len(ct)%16 != 0 || len(ct) == 0 || len(mac) != 32 {
			t.Fatalf("bad sizes iv=%d ct=%d mac=%d", len(iv), len(ct), len(mac))
		}
		got, err := DecryptString(key, cs)
		if err != nil || got != pt {
			t.Fatalf("round trip %q: got %q, %v", pt, got, err)
		}
	}
}

func TestDecryptRejectsTamper(t *testing.T) {
	key, _ := NewKey()
	other, _ := NewKey()
	cs, _ := EncryptString(key, "secret")
	if _, err := DecryptString(other, cs); err == nil {
		t.Fatal("wrong key must fail")
	}
	parts := strings.Split(cs, "|")
	parts[1] = base64.StdEncoding.EncodeToString(make([]byte, 16))
	if _, err := DecryptString(key, strings.Join(parts, "|")); err == nil {
		t.Fatal("changed ciphertext must fail")
	}
}

func TestRSAAndKeyPair(t *testing.T) {
	uk, _ := NewKey()
	kp, err := NewKeyPair(uk)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(kp.PublicB64)
	if err != nil {
		t.Fatal(err)
	}
	orgKey, _ := NewKey()
	cs, err := EncryptRSA(pub, orgKey.Bytes())
	if err != nil || !strings.HasPrefix(cs, "4.") {
		t.Fatalf("EncryptRSA: %q, %v", cs, err)
	}
	raw, err := DecryptRSA(kp.Private, cs)
	if err != nil || hex.EncodeToString(raw) != hex.EncodeToString(orgKey.Bytes()) {
		t.Fatalf("DecryptRSA: %v", err)
	}
	if _, err := DecryptBytes(uk, kp.EncryptedPrivate); err != nil {
		t.Fatalf("private key decrypt: %v", err)
	}
}
