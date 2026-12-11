package cipherstring_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"

	cs "github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

type testKey struct{ enc, mac []byte }

func (k testKey) With(fn func(enc, mac []byte) error) error { return fn(k.enc, k.mac) }

func contents(t testing.TB, b *locked.Buffer) []byte {
	t.Helper()
	var out []byte
	if err := b.With(func(p []byte) error { out = bytes.Clone(p); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func newKey(t testing.TB) testKey {
	t.Helper()
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return testKey{b[:32], b[32:]}
}

func seedKey(k testKey) seed.Key { return seed.Key{Enc: k.enc, Mac: k.mac} }

func loadKey(t testing.TB, name string) *rsa.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey)
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Static vectors: plaintext padded with PKCS7, encrypted with `openssl enc
// -aes-256-cbc -nopad`, MAC computed with Python hmac/hashlib over iv||ct.
var staticVectors = []struct {
	enc, mac, pt, cs string
}{
	{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283", "hello world",
		"2.yMnKy8zNzs/Q0dLT1NXW1w==|Y6+SlPhQc6yUiRO7wJWI4A==|bAG/pxikgMOdPGn3+9QNHk/cSl2eDb1FCjr2pA8Z9Es="},
	{"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "65666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384", "",
		"2.yMnKy8zNzs/Q0dLT1NXW1w==|hOZj4NSBnmIZdNAGLB+s8g==|UGOPaTbboVv9YwLEMXMr+iq5k11uK3WWnW586+dpiI4="},
	{"02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021", "666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485", "0123456789abcdef",
		"2.yMnKy8zNzs/Q0dLT1NXW1w==|DA+Ui5r4uBUc6VojG1BxHDP6SR50i9qCMpS9QYDE9xY=|gI0JaajFOeGh7l/7VBcjGvFgSo2OmufDO7VjLQ0DrMI="},
	{"030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122", "6768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283848586", strings.Repeat("x", 47),
		"2.yMnKy8zNzs/Q0dLT1NXW1w==|IKcTnYXiS9HcFz4H203KSBSl4Bl4K+7aIBKaTOAMijFFy1AeV0/1AmwF5bq/W3YZ|12yTgMExakzKSMg7m5PocMh44GDLX4ab0yiy5/SfFsQ="},
}

func TestStaticVectors(t *testing.T) {
	for i, v := range staticVectors {
		c, err := cs.Parse(v.cs)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		k := testKey{mustHex(v.enc), mustHex(v.mac)}
		pt, err := c.DecryptSymmetric(k)
		if err != nil || string(pt) != v.pt {
			t.Fatalf("%d: got %q, %v", i, pt, err)
		}
		if c.String() != v.cs {
			t.Fatalf("%d: String does not round trip", i)
		}
		buf, err := c.DecryptSymmetricLocked(k)
		if v.pt == "" {
			if !errors.Is(err, cs.ErrEmptyPlaintext) {
				t.Fatalf("%d: want ErrEmptyPlaintext, got %v", i, err)
			}
			continue
		}
		if err != nil || string(contents(t, buf)) != v.pt {
			t.Fatalf("%d: locked got %v", i, err)
		}
		buf.Destroy()
	}
}

func TestCrossCheckWithSeed(t *testing.T) {
	k := newKey(t)
	for _, n := range []int{0, 1, 15, 16, 17, 100, 4097} {
		pt := bytes.Repeat([]byte{'a'}, n)
		s, err := seed.EncryptBytes(seedKey(k), pt)
		if err != nil {
			t.Fatal(err)
		}
		c, err := cs.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.DecryptSymmetric(k)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: %v", n, err)
		}
		own, err := cs.EncryptSymmetric(k, pt)
		if err != nil {
			t.Fatal(err)
		}
		back, err := seed.DecryptBytes(seedKey(k), own.String())
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("seed cannot read own output n=%d: %v", n, err)
		}
	}
}

func TestRoundTripLocked(t *testing.T) {
	k := newKey(t)
	c, err := cs.EncryptSymmetric(k, []byte("secret data"))
	if err != nil {
		t.Fatal(err)
	}
	buf, err := c.DecryptSymmetricLocked(k)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Destroy()
	if string(contents(t, buf)) != "secret data" || buf.Len() != 11 {
		t.Fatal("wrong plaintext")
	}
	c2, _ := cs.EncryptSymmetric(k, []byte("secret data"))
	if c.Equal(c2) {
		t.Fatal("IV must be random")
	}
}

func TestAsymmetric(t *testing.T) {
	priv := loadKey(t, "rsa2048.pem")
	for _, ty := range []string{"4", "6"} {
		pt := []byte("a 64 byte secret............................................!!!!")
		ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, pt, nil) //nolint:gosec
		if err != nil {
			t.Fatal(err)
		}
		text := ty + "." + base64.StdEncoding.EncodeToString(ct)
		if ty == "6" {
			text += "|" + base64.StdEncoding.EncodeToString(make([]byte, 32))
		}
		c, err := cs.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		if c.IsSymmetric() || c.Type() != int(ty[0]-'0') {
			t.Fatal("wrong type")
		}
		buf, err := c.DecryptAsymmetric(priv)
		if err != nil || !bytes.Equal(contents(t, buf), pt) {
			t.Fatalf("type %s: %v", ty, err)
		}
		buf.Destroy()
		if !strings.HasPrefix(c.String(), "4.") || strings.Contains(c.String(), "|") {
			t.Fatalf("String must give type 4 with one part: %q", c.String())
		}
		c2, err := cs.Parse(c.String())
		if err != nil || c2.Type() != 4 || c2.String() != c.String() {
			t.Fatal("re-parse differs")
		}
		if _, err := c.DecryptSymmetric(newKey(t)); !errors.Is(err, cs.ErrWrongType) {
			t.Fatalf("want ErrWrongType, got %v", err)
		}
	}
	// Cross-check against the seed implementation.
	s, _ := seed.EncryptRSA(&priv.PublicKey, []byte("hello"))
	c, _ := cs.Parse(s)
	if buf, err := c.DecryptAsymmetric(priv); err != nil || string(contents(t, buf)) != "hello" {
		t.Fatalf("seed type 4: %v", err)
	}
	other := loadKey(t, "rsa1024.pem")
	if _, err := c.DecryptAsymmetric(other); !errors.Is(err, cs.ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := c.DecryptAsymmetric(nil); !errors.Is(err, cs.ErrKey) {
		t.Fatalf("nil key: %v", err)
	}
	sym, _ := cs.EncryptSymmetric(newKey(t), []byte("x"))
	if _, err := sym.DecryptAsymmetric(priv); !errors.Is(err, cs.ErrWrongType) {
		t.Fatalf("symmetric with RSA: %v", err)
	}
}

func TestParsePrivateKey(t *testing.T) {
	good := loadKey(t, "rsa2048.pem")
	der, _ := x509.MarshalPKCS8PrivateKey(good)
	if _, err := cs.ParsePrivateKey(der); err != nil {
		t.Fatal(err)
	}
	small, _ := x509.MarshalPKCS8PrivateKey(loadKey(t, "rsa1024.pem"))
	if _, err := cs.ParsePrivateKey(small); !errors.Is(err, cs.ErrKey) {
		t.Fatalf("1024 bits: %v", err)
	}
	for _, bad := range [][]byte{nil, {}, {0x30}, der[:len(der)/2], bytes.Repeat([]byte{0xff}, 100)} {
		if _, err := cs.ParsePrivateKey(bad); !errors.Is(err, cs.ErrKey) {
			t.Fatalf("bad DER: %v", err)
		}
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func good(t testing.TB) (string, testKey) {
	k := newKey(t)
	c, err := cs.EncryptSymmetric(k, []byte("some plaintext!!"))
	if err != nil {
		t.Fatal(err)
	}
	return c.String(), k
}

func TestParseNegative(t *testing.T) {
	iv, ct, mac := b64(make([]byte, 16)), b64(make([]byte, 16)), b64(make([]byte, 32))
	rsaPart := b64(make([]byte, 256))
	urlSafe := strings.NewReplacer("+", "-", "/", "_").Replace(b64(bytes.Repeat([]byte{0xfb, 0xff}, 8)))
	join := func(a ...string) string { return "2." + strings.Join(a, "|") }
	tests := []struct {
		name, in string
		want     error
	}{
		{"empty", "", cs.ErrInvalid},
		{"only type", "2.", cs.ErrInvalid},
		{"no dot", "2" + iv, cs.ErrInvalid},
		{"missing MAC", join(iv, ct), cs.ErrInvalid},
		{"one part", join(iv), cs.ErrInvalid},
		{"extra part", join(iv, ct, mac, mac), cs.ErrInvalid},
		{"empty parts", "2.||", cs.ErrInvalid},
		{"mac 0", join(iv, ct, ""), cs.ErrInvalid},
		{"mac 31", join(iv, ct, b64(make([]byte, 31))), cs.ErrInvalid},
		{"mac 33", join(iv, ct, b64(make([]byte, 33))), cs.ErrInvalid},
		{"iv 0", join("", ct, mac), cs.ErrInvalid},
		{"iv 15", join(b64(make([]byte, 15)), ct, mac), cs.ErrInvalid},
		{"iv 17", join(b64(make([]byte, 17)), ct, mac), cs.ErrInvalid},
		{"ct 0", join(iv, "", mac), cs.ErrInvalid},
		{"ct 15", join(iv, b64(make([]byte, 15)), mac), cs.ErrInvalid},
		{"ct 17", join(iv, b64(make([]byte, 17)), mac), cs.ErrInvalid},
		{"bad base64", join("!!!!", ct, mac), cs.ErrInvalid},
		{"url-safe base64", "2." + iv + "|" + urlSafe + "|" + mac, cs.ErrInvalid},
		{"unpadded base64", join(strings.TrimRight(iv, "="), ct, mac), cs.ErrInvalid},
		{"whitespace", join(iv, ct+" ", mac), cs.ErrInvalid},
		{"newline inside", join(iv[:4]+"\n"+iv[4:], ct, mac), cs.ErrInvalid},
		{"CRLF trailing", join(iv, ct, mac) + "\r\n", cs.ErrInvalid},
		{"trailing garbage", join(iv, ct, mac) + "x", cs.ErrInvalid},
		{"non-canonical trailing bits", join(iv, ct, b64(make([]byte, 32))[:42]+"B="), cs.ErrInvalid},
		{"extra dots", join(iv, ct, mac) + ".", cs.ErrInvalid},
		{"extra dots middle", "2." + iv + "." + ct + "|" + mac, cs.ErrInvalid},
		{"NUL", join(iv, ct, mac) + "\x00", cs.ErrInvalid},
		{"NUL in iv", join(iv[:4]+"\x00"+iv[5:], ct, mac), cs.ErrInvalid},
		{"2 MiB", "2." + strings.Repeat("A", 2<<20), cs.ErrInvalid},
		{"type -1", "-1." + iv, cs.ErrUnsupportedType},
		{"type full-width", "２." + iv, cs.ErrUnsupportedType},
		{"type 02", "02." + iv, cs.ErrUnsupportedType},
		{"type space", "2 ." + iv, cs.ErrUnsupportedType},
		{"type leading space", " 2." + iv, cs.ErrUnsupportedType},
		{"type 10", "10." + iv, cs.ErrUnsupportedType},
		{"type long", strings.Repeat("9", 5000) + "." + iv, cs.ErrUnsupportedType},
		{"type empty", "." + iv, cs.ErrUnsupportedType},
		{"type below 0", "/." + iv, cs.ErrUnsupportedType},
		{"type space char", " ." + iv, cs.ErrUnsupportedType},
		{"type tab", "\t." + iv, cs.ErrUnsupportedType},
		{"type NUL", "\x00." + iv, cs.ErrUnsupportedType},
		{"type letter", "a." + iv, cs.ErrUnsupportedType},
		{"type 7", "7." + iv, cs.ErrUnsupportedType},
		{"type 9", "9." + iv, cs.ErrUnsupportedType},
		{"type 0", "0." + iv, cs.ErrTooOld},
		{"type 1", "1." + iv, cs.ErrTooOld},
		{"type 3", "3." + iv, cs.ErrTooOld},
		{"type 5", "5." + iv, cs.ErrTooOld},
		{"type 4 empty", "4.", cs.ErrInvalid},
		{"type 4 bad base64", "4.@@@@", cs.ErrInvalid},
		{"type 4 extra dot", "4." + rsaPart + ".", cs.ErrInvalid},
		{"type 6 empty first", "6.|" + mac, cs.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := cs.Parse(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if c.Type() != 0 {
				t.Fatal("value must be zero on error")
			}
		})
	}
}

func TestParseLimitBoundary(t *testing.T) {
	if _, err := cs.Parse("2." + strings.Repeat("A", cs.MaxInputLen)); !errors.Is(err, cs.ErrInvalid) {
		t.Fatal("over limit must fail")
	}
}

func TestMissingMACRejectedEverywhere(t *testing.T) {
	s, k := good(t)
	parts := strings.Split(s, "|")
	stripped := strings.Join(parts[:2], "|")
	if _, err := cs.Parse(stripped); !errors.Is(err, cs.ErrInvalid) {
		t.Fatalf("stripped MAC accepted: %v", err)
	}
	var zero cs.CipherString
	if _, err := zero.DecryptSymmetric(k); err == nil {
		t.Fatal("zero value must not decrypt")
	}
	if _, err := zero.DecryptSymmetricLocked(k); err == nil {
		t.Fatal("zero value must not decrypt (locked)")
	}
	if _, err := zero.DecryptAsymmetric(loadKey(t, "rsa2048.pem")); err == nil {
		t.Fatal("zero value must not decrypt (RSA)")
	}
}

func TestBitFlips(t *testing.T) {
	s, k := good(t)
	rest := strings.TrimPrefix(s, "2.")
	parts := strings.Split(rest, "|")
	for pi := range parts {
		raw, _ := base64.StdEncoding.DecodeString(parts[pi])
		for bi := 0; bi < len(raw)*8; bi += 7 {
			mod := append([]byte(nil), raw...)
			mod[bi/8] ^= 1 << (bi % 8)
			p2 := append([]string(nil), parts...)
			p2[pi] = b64(mod)
			c, err := cs.Parse("2." + strings.Join(p2, "|"))
			if err != nil {
				t.Fatal(err)
			}
			pt, err := c.DecryptSymmetric(k)
			if !errors.Is(err, cs.ErrInvalidMAC) || pt != nil {
				t.Fatalf("part %d bit %d: %v %v", pi, bi, pt, err)
			}
			buf, err := c.DecryptSymmetricLocked(k)
			if !errors.Is(err, cs.ErrInvalidMAC) || buf != nil {
				t.Fatalf("locked part %d bit %d: %v", pi, bi, err)
			}
		}
	}
}

func TestMACBeforePadding(t *testing.T) {
	// Valid MAC and valid padding under key A, decrypted with key B: the MAC of B fails first.
	a, b := newKey(t), newKey(t)
	c, _ := cs.EncryptSymmetric(a, []byte("data"))
	if _, err := c.DecryptSymmetric(b); !errors.Is(err, cs.ErrInvalidMAC) {
		t.Fatalf("want ErrInvalidMAC, got %v", err)
	}
	// Same MAC key, different AES key: the MAC passes and the padding then fails or the data is garbage.
	d := testKey{newKey(t).enc, a.mac}
	failures := 0
	for i := 0; i < 64; i++ {
		c, _ := cs.EncryptSymmetric(a, []byte("data"))
		if _, err := c.DecryptSymmetric(d); errors.Is(err, cs.ErrDecrypt) {
			failures++
		} else if errors.Is(err, cs.ErrInvalidMAC) {
			t.Fatal("MAC must pass with the same MAC key")
		}
	}
	if failures == 0 {
		t.Fatal("padding errors expected with a wrong AES key")
	}
}

func TestBadPaddingWithValidMAC(t *testing.T) {
	k := newKey(t)
	for name, padded := range map[string][]byte{
		"pad 0":        append(bytes.Repeat([]byte{'a'}, 15), 0),
		"pad 17":       append(bytes.Repeat([]byte{'a'}, 15), 17),
		"pad 255":      append(bytes.Repeat([]byte{'a'}, 15), 255),
		"mixed pad":    append(bytes.Repeat([]byte{'a'}, 13), 1, 3, 3),
		"pad 2 wrong":  append(bytes.Repeat([]byte{'a'}, 14), 1, 2),
		"all pad 16 x": append(bytes.Repeat([]byte{'a'}, 15), 16),
	} {
		c := macOnly(t, k, padded)
		_, err := c.DecryptSymmetric(k)
		if !errors.Is(err, cs.ErrDecrypt) {
			t.Fatalf("%s: want ErrDecrypt, got %v", name, err)
		}
		if _, err := c.DecryptSymmetricLocked(k); !errors.Is(err, cs.ErrDecrypt) {
			t.Fatalf("%s locked: want ErrDecrypt, got %v", name, err)
		}
	}
}

func TestKeySizes(t *testing.T) {
	s, k := good(t)
	c, _ := cs.Parse(s)
	for name, bad := range map[string]testKey{
		"short enc": {k.enc[:31], k.mac},
		"long enc":  {append(k.enc[:32:32], 0), k.mac},
		"short mac": {k.enc, k.mac[:31]},
		"long mac":  {k.enc, append(k.mac[:32:32], 0)},
		"nil":       {},
	} {
		if _, err := c.DecryptSymmetric(bad); !errors.Is(err, cs.ErrKey) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := c.DecryptSymmetricLocked(bad); !errors.Is(err, cs.ErrKey) {
			t.Fatalf("%s locked: %v", name, err)
		}
		if _, err := cs.EncryptSymmetric(bad, []byte("x")); !errors.Is(err, cs.ErrKey) {
			t.Fatalf("%s encrypt: %v", name, err)
		}
	}
	if _, err := c.DecryptSymmetric(nil); !errors.Is(err, cs.ErrKey) {
		t.Fatalf("nil interface: %v", err)
	}
}

func TestStringOfType6(t *testing.T) {
	c, err := cs.Parse("6.AAAA|BBBB")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.String(); got != "4.AAAA" {
		t.Fatalf("String = %q", got)
	}
}

func TestErrorsDoNotLeak(t *testing.T) {
	s, k := good(t)
	secrets := []string{hex.EncodeToString(k.enc), hex.EncodeToString(k.mac), b64(k.enc), b64(k.mac), "some plaintext"}
	c, _ := cs.Parse(s)
	bad := testKey{k.enc, make([]byte, 32)}
	_, e1 := c.DecryptSymmetric(bad)
	_, e2 := cs.Parse("2." + b64(k.enc) + "|" + b64(k.mac))
	_, e3 := cs.Parse("2." + b64(k.enc) + "|" + b64(k.mac) + "|!")
	_, e4 := cs.Parse("99." + b64(k.enc))
	_, e5 := cs.Parse("zz" + b64(k.enc) + "." + b64(k.mac))
	for _, e := range []error{e1, e2, e3, e4, e5} {
		for _, sec := range secrets {
			if strings.Contains(e.Error(), sec) || strings.Contains(e.Error(), b64(k.enc)[:12]) {
				t.Fatalf("error leaks secret: %v", e)
			}
		}
	}
}

func TestUnpad(t *testing.T) {
	// Vectors ported from rbw cipherstring.rs test_pkcs7_unpad.
	tests := []struct {
		in   []byte
		want int
		ok   bool
	}{
		{[]byte{}, 0, false},
		{[]byte{0x01}, 0, true},
		{[]byte{0x02, 0x02}, 0, true},
		{[]byte{0x03, 0x03, 0x03}, 0, true},
		{[]byte{0x69, 0x01}, 1, true},
		{[]byte{0x69, 0x02, 0x02}, 1, true},
		{[]byte{0x69, 0x03, 0x03, 0x03}, 1, true},
		{[]byte{0x02}, 0, false},
		{[]byte{0x03}, 0, false},
		{[]byte{0x69, 0x69, 0x03, 0x03}, 0, false},
		{[]byte{0x00}, 0, false},
		{[]byte{0x02, 0x00}, 0, false},
		// gbw rejects pad > 16 (rbw accepts).
		{append(bytes.Repeat([]byte{0x41}, 20), bytes.Repeat([]byte{17}, 17)...), 0, false},
		{bytes.Repeat([]byte{16}, 16), 0, true},
		{bytes.Repeat([]byte{16}, 32), 16, true},
	}
	for i, tc := range tests {
		n, ok := cs.Unpad(tc.in)
		if ok != tc.ok || (ok && n != tc.want) {
			t.Fatalf("%d: got %d,%v want %d,%v", i, n, ok, tc.want, tc.ok)
		}
	}
}

func macOnly(t testing.TB, k testKey, padded []byte) cs.CipherString {
	t.Helper()
	block, err := aes.NewCipher(k.enc)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	h := hmac.New(sha256.New, k.mac)
	h.Write(iv)
	h.Write(ct)
	c, err := cs.Parse("2." + b64(iv) + "|" + b64(ct) + "|" + b64(h.Sum(nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
