package ctap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/zeylos/gbw/internal/locked"
)

// Known answers: computed with Python hashlib and hmac and with the openssl command, not with this package.
const (
	katSharedV1  = "ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9"
	katHMACKey2  = "9eb685ea1bd795e05cbfbe28f0ef46f1b89ae3a73161c4d64d1181082e82db67"
	katAESKey2   = "e56b82398cbb09e2a1b546808a716befa7907d17976b72193c6f909413c73184"
	katCipherV1  = "a88f68ab593f9516367b0ee323f389ef788d38e6ec7c11cd32e644b080cbb083"
	katCipherV2  = "81b4aa805cb9346e92d1a1da239a5dead42da524202a63dda062093135750986"
	katAuthV1    = "5f3ce6695fa52545212e4d61f4a42942"
	katAuthV2    = "1001be86a67ef1c4e6f4e678260b2b7a58e7f06df9b8385319338d6a8b678e9c"
	katSaltAuth1 = "fdc7403630f0f5e953965f5a7b33a195"
	katSaltAuth2 = "b4da4b6cda2376777ae175d20a583805cefb6e8e1a6d512f2d1b75bdab293e34"
)

func seq(from byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

func katShared(t testing.TB, p PINProtocol) *locked.Buffer {
	t.Helper()
	z, err := locked.FromBytes(seq(1, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Destroy()
	s, err := newSharedSecret(p, z)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Destroy)
	return s
}

func bufBytes(t testing.TB, b *locked.Buffer) []byte {
	t.Helper()
	var out []byte
	if err := b.With(func(p []byte) error { out = bytes.Clone(p); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func fixedIV(t testing.TB) {
	old := ivSource
	t.Cleanup(func() { ivSource = old })
	ivSource = bytes.NewReader(seq(0, 16))
}

func TestSharedSecretV1KnownAnswer(t *testing.T) {
	if got := hex.EncodeToString(bufBytes(t, katShared(t, PINProtocol1))); got != katSharedV1 {
		t.Fatalf("got %s", got)
	}
}

func TestSharedSecretV2KnownAnswer(t *testing.T) {
	got := hex.EncodeToString(bufBytes(t, katShared(t, PINProtocol2)))
	if got != katHMACKey2+katAESKey2 {
		t.Fatalf("got %s", got)
	}
}

func TestSharedSecretRefusesUnknownProtocol(t *testing.T) {
	z, _ := locked.FromBytes(seq(1, 32))
	defer z.Destroy()
	for _, p := range []PINProtocol{0, 3} {
		if _, err := newSharedSecret(p, z); !errors.Is(err, ErrUnsupportedPINProtocol) {
			t.Errorf("%d: %v", p, err)
		}
	}
}

func TestEncryptV1KnownAnswer(t *testing.T) {
	s := bufBytes(t, katShared(t, PINProtocol1))
	ct, err := PINProtocol1.encrypt(s, seq(0xa0, 32))
	if err != nil || hex.EncodeToString(ct) != katCipherV1 {
		t.Fatalf("%v %x", err, ct)
	}
}

func TestEncryptV2KnownAnswer(t *testing.T) {
	fixedIV(t)
	s := bufBytes(t, katShared(t, PINProtocol2))
	ct, err := PINProtocol2.encrypt(s, seq(0xa0, 32))
	if err != nil || hex.EncodeToString(ct) != hex.EncodeToString(seq(0, 16))+katCipherV2 {
		t.Fatalf("%v %x", err, ct)
	}
}

func TestEncryptV2UsesNewIVEachTime(t *testing.T) {
	s := bufBytes(t, katShared(t, PINProtocol2))
	a, _ := PINProtocol2.encrypt(s, seq(0, 16))
	b, _ := PINProtocol2.encrypt(s, seq(0, 16))
	if bytes.Equal(a[:16], b[:16]) {
		t.Fatal("same IV twice")
	}
}

func TestEncryptRefusesPartialBlock(t *testing.T) {
	s := bufBytes(t, katShared(t, PINProtocol1))
	for _, n := range []int{0, 15, 17} {
		if _, err := PINProtocol1.encrypt(s, make([]byte, n)); err == nil {
			t.Errorf("%d bytes: no error", n)
		}
	}
}

func TestAuthenticateKnownAnswers(t *testing.T) {
	msg := seq(0x40, 32)
	s1 := bufBytes(t, katShared(t, PINProtocol1))
	if got := hex.EncodeToString(PINProtocol1.authenticate(PINProtocol1.hmacKey(s1), msg)); got != katAuthV1 {
		t.Errorf("v1 %s", got)
	}
	s2 := bufBytes(t, katShared(t, PINProtocol2))
	if got := hex.EncodeToString(PINProtocol2.authenticate(PINProtocol2.hmacKey(s2), msg)); got != katAuthV2 {
		t.Errorf("v2 %s", got)
	}
}

func TestDecryptRoundTripAndKnownAnswer(t *testing.T) {
	for _, tc := range []struct {
		p  PINProtocol
		in string
	}{{PINProtocol1, katCipherV1}, {PINProtocol2, hex.EncodeToString(seq(0, 16)) + katCipherV2}} {
		s := bufBytes(t, katShared(t, tc.p))
		out, err := tc.p.decrypt(s, unhex(t, tc.in))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bufBytes(t, out), seq(0xa0, 32)) {
			t.Errorf("protocol %d: wrong plaintext", tc.p)
		}
		out.Destroy()
	}
}

func TestDecryptRefusesBadLength(t *testing.T) {
	s1 := bufBytes(t, katShared(t, PINProtocol1))
	s2 := bufBytes(t, katShared(t, PINProtocol2))
	for _, n := range []int{0, 1, 15, 17, 4096} {
		if _, err := PINProtocol1.decrypt(s1, make([]byte, n)); !errors.Is(err, ErrBadCiphertext) {
			t.Errorf("v1 %d: %v", n, err)
		}
	}
	for _, n := range []int{0, 15, 16, 17, 31, 33, 4096} {
		if _, err := PINProtocol2.decrypt(s2, make([]byte, n)); !errors.Is(err, ErrBadCiphertext) {
			t.Errorf("v2 %d: %v", n, err)
		}
	}
}

func TestSelectPINProtocol(t *testing.T) {
	pin := map[string]bool{"clientPin": true}
	cases := []struct {
		name string
		info Info
		want PINProtocol
		err  error
	}{
		{"two first", Info{Options: pin, PinUvAuthProtocols: []uint{2, 1}}, 2, nil},
		{"two preferred over one", Info{Options: pin, PinUvAuthProtocols: []uint{1, 2}}, 2, nil},
		{"only one", Info{Options: pin, PinUvAuthProtocols: []uint{1}}, 1, nil},
		{"one and unknown", Info{Options: pin, PinUvAuthProtocols: []uint{7, 1}}, 1, nil},
		{"skips unknown", Info{Options: pin, PinUvAuthProtocols: []uint{7, 2}}, 2, nil},
		{"empty list", Info{Options: pin}, 1, nil},
		{"pin not set but supported", Info{Options: map[string]bool{"clientPin": false}}, 1, nil},
		{"only unknown", Info{Options: pin, PinUvAuthProtocols: []uint{3, 9}}, 0, ErrUnsupportedPINProtocol},
		{"no clientPin", Info{PinUvAuthProtocols: []uint{1}}, 0, ErrPINNotSupported},
	}
	for _, c := range cases {
		got, err := SelectPINProtocol(c.info)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %d %v", c.name, got, err)
		}
	}
}
