package ctap

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const (
	genX   = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
	genY   = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
	threeX = "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c"
	threeY = "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"
	// x coordinate of 6G, computed with an independent Python implementation of P-256.
	sixX = "b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func coseOf(t testing.TB, x, y string) COSEKey {
	var k COSEKey
	copy(k.X[:], unhex(t, x))
	copy(k.Y[:], unhex(t, y))
	return k
}

func fixedScalarKey(t testing.TB, scalar byte) {
	t.Helper()
	old := generateKey
	t.Cleanup(func() { generateKey = old })
	generateKey = func() (*ecdh.PrivateKey, error) {
		d := make([]byte, 32)
		d[31] = scalar
		return ecdh.P256().NewPrivateKey(d)
	}
}

func TestCOSEKeyEncodeGolden(t *testing.T) {
	got, err := EncodeCOSEKey(coseOf(t, genX, genY))
	if err != nil {
		t.Fatal(err)
	}
	want := "a5" + "0102" + "033818" + "2001" + "215820" + genX + "225820" + genY
	if hex.EncodeToString(got) != want {
		t.Fatalf("got %x\nwant %s", got, want)
	}
}

func TestCOSEKeyRoundTrip(t *testing.T) {
	k := coseOf(t, threeX, threeY)
	b, err := EncodeCOSEKey(k)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeCOSEKey(b)
	if err != nil || back != k {
		t.Fatalf("%v %+v", err, back)
	}
}

func TestSharedZKnownAnswer(t *testing.T) {
	fixedScalarKey(t, 2)
	k, err := newPlatformKey()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.pub.X[:]) != "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" {
		t.Fatalf("public x %x", k.pub.X)
	}
	z, err := k.sharedZ(coseOf(t, threeX, threeY))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Destroy()
	z.With(func(p []byte) error {
		if hex.EncodeToString(p) != sixX {
			t.Errorf("Z %x", p)
		}
		return nil
	})
}

func TestSharedZRefusesPointOffCurve(t *testing.T) {
	k, err := newPlatformKey()
	if err != nil {
		t.Fatal(err)
	}
	bad := coseOf(t, genX, genY)
	bad.Y[31] ^= 1
	if _, err := k.sharedZ(bad); !errors.Is(err, ErrBadKeyAgreement) {
		t.Fatalf("%v", err)
	}
	if _, err := k.sharedZ(COSEKey{}); !errors.Is(err, ErrBadKeyAgreement) {
		t.Fatalf("zero point: %v", err)
	}
}

func coseMap(t testing.TB, edit func(m map[int]any)) []byte {
	m := map[int]any{1: 2, 3: -25, -1: 1, -2: unhex(t, genX), -3: unhex(t, genY)}
	if edit != nil {
		edit(m)
	}
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeCOSEKeyRefuses(t *testing.T) {
	good := coseMap(t, nil)
	cases := map[string][]byte{
		"empty":           nil,
		"truncated":       good[:len(good)-3],
		"trailing":        append(bytes.Clone(good), 0),
		"oversized":       append(bytes.Clone(good), make([]byte, 200)...),
		"not a map":       {0x81, 0x01},
		"indefinite map":  append([]byte{0xbf}, append(bytes.Clone(good[1:]), 0xff)...),
		"off curve":       coseMap(t, func(m map[int]any) { y := unhex(t, genY); y[0] ^= 1; m[-3] = y }),
		"wrong kty":       coseMap(t, func(m map[int]any) { m[1] = 1 }),
		"wrong curve":     coseMap(t, func(m map[int]any) { m[-1] = 2 }),
		"short x":         coseMap(t, func(m map[int]any) { m[-2] = unhex(t, genX)[:31] }),
		"long y":          coseMap(t, func(m map[int]any) { m[-3] = append(unhex(t, genY), 0) }),
		"x is text":       coseMap(t, func(m map[int]any) { m[-2] = "text" }),
		"missing x":       coseMap(t, func(m map[int]any) { delete(m, -2) }),
		"missing y":       coseMap(t, func(m map[int]any) { delete(m, -3) }),
		"kty is text":     coseMap(t, func(m map[int]any) { m[1] = "x" }),
		"zero point":      coseMap(t, func(m map[int]any) { m[-2] = make([]byte, 32); m[-3] = make([]byte, 32) }),
		"duplicate key":   unhex(t, "a5"+"0102"+"0102"+"033818"+"2001"+"215820"+genX+"225820"+genY),
		"null instead":    {0xf6},
		"x is long array": coseMap(t, func(m map[int]any) { m[-2] = make([]int, 40) }),
	}
	for name, in := range cases {
		if _, err := DecodeCOSEKey(in); !errors.Is(err, ErrBadKeyAgreement) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeCOSEKeyIgnoresOtherEntries(t *testing.T) {
	for name, edit := range map[string]func(map[int]any){
		"alg is -7":      func(m map[int]any) { m[3] = -7 },
		"extra entry":    func(m map[int]any) { m[4] = 1; m[-9] = "x" },
		"no alg":         func(m map[int]any) { delete(m, 3) },
		"no kty and crv": func(m map[int]any) { delete(m, 1); delete(m, -1) },
		"alg is text":    func(m map[int]any) { m[3] = "x" },
	} {
		k, err := DecodeCOSEKey(coseMap(t, edit))
		if err != nil || k.X != [32]byte(unhex(t, genX)) || k.Y != [32]byte(unhex(t, genY)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzCOSEKey(f *testing.F) {
	f.Add(coseMap(f, nil))
	f.Add(coseMap(f, func(m map[int]any) { m[-3] = make([]byte, 32) }))
	f.Add([]byte{0xa5, 0x01, 0x02})
	f.Add([]byte{0xbf, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := DecodeCOSEKey(data)
		if err != nil {
			return
		}
		if !onCurve(k) {
			t.Fatal("accepted a point off the curve")
		}
		b, err := EncodeCOSEKey(k)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeCOSEKey(b)
		if err != nil || back != k {
			t.Fatalf("round trip: %v", err)
		}
	})
}
