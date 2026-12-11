package passkey

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
)

// The chain vector: PRF output 00..1f, user key 40..7f, the RSA key of internal/keys/testdata/rsa2048.pem.
// The expected enc and mac keys come from a separate HMAC-SHA-256 computation in Python.
const (
	vecPRFEnc  = "9c5639fac602366b486253191cb7900d7d8e3a1514676b118d5803a11dd97213"
	vecPRFMac  = "cce388b4ac0f05edee78d40dcbe78a7715640de75ed9ba06942fb42398d6b1f1"
	vecSalt    = "4feb5536433c0ea2b986cc031ea20c7cb6f8c09692bfb529dc24c62b5e1e1713"
	vecPrivate = "2.CSet2ERSSCzOMK9cPMmcxA==|HwooS5ngOWk1ubJsCS8vUUwtRcoYqmF1jfeWl6WoI83zDYvzT/8R+nkTp2wf2G1ojQT79xewcIZu+wF/JfUIpZj6cEanluT80+Kl1BPRORucIoXTo9/EMPkAscW8KniM7ze9lQ7QtF7NCsEujA9SZhi80mUvO5NOGLP/qtZJXjmia11GnIZ4a55We8Hfxi1CZfWKsNGEXtTGODcj6ZkPKljRFvlLoFBTdabpk1XrPFqv/mqW5EMmx6QFpyj0glTD1MO7BVFEy3ubmXNxw9zdeXlHUGMVCdB7hsVVYAc6uKjI58tsLyxpxA7FQjrtCTvsWjTj1ybH5sNj7PYuXkXfhVGzT08zKonGMhw//xrAxsJsgmVIUvsrZPkqIbqDJ9yy+MP2VxGDNzroW+n/hYShJ82D1AGMwAhgidp98+BuwAYgMPgdq9DcTG2AdzD34a7EYv+vNkCWxyBtNUHB+ShA7hIMzLBJF63kalSXx0ctM20Hfz/fhgRiPKdXs9+5FrPN8tAH0HZf3Bi7HPCnQD4dhj+tradjg9csTAGCZX2PwM7ZhTpA81hl1SartD2atwiI5gvqH8Jip2p3XtQVgG4jVlmFKVB86N7K7ikkVTWael27jlcpUshT9IpRi99Mmf4oxingWTe2siKzdHm6YKMQrJ6NlSAddD8gWTGKB5npRPwpnuMbKbJtz0yipZV20c1Qu7Dij7Uk+g1kTG5T4STH+sJT1wN7bSiF90tQ1zDgdynHPxRaTagSkiW6u+/WO2mpOvn95BbwOrHXJbSmHvE93iRH1zKUylWt9cfDDozGym/dcnEVgFieraEixT8OXbX4LylOFteIcowCS3S8G0PbqSDQXeGuh29gY2HY8XvE1Y6tzAWT60xNvTlbMLFitvfU/bS4Z6q8NXTXpIiVIr4W316j3pZdq05AA+JmW+VjkefK0Xly4rnTH0pylpNV6rPvv+qgnS+sFzlHOb9dyAY1qejB3LKGxjTS+UHAHjaejThhwchomgYZ+Dna+D7urMgaNAkbzkvl+qSHllP/v8kr5Y2IRVyQaCJTbSheMNPf6juihMyFhvB9TDOXK9o0OditCq9FWWJlqR/r4/HNqCwGtuFo0htcIlaxiGb+rJRqqqZsu2lIwZx2BLes7CG7YLJao5pOQDmMakVidaeRncs9KZECLqg8qBkiyC5fhhgWNQ3bS2vD54NoHNzMR5Qu81Kghz4yIIRavTZOpMYfagMZhWwpHC5jrtFavngUuoMaaAFJnmJ1Ssl9egSrSP9h+BHfaaSoXsHABCntuZzJg1PHNYHz47xnOQg/iWitd41GyZPn6vaMjQ1BPOOJqgxmtRKEVZC7zuVc2Ec8Qdr4m4Ti3R4zrS8fEsWMb+X5ghYITLK+pKEOIdldBAPWGy/4uVfGZl4FWZAK54Fhx8+bqR2kL0/gQ1VZ8z+I1dO4PAhHZpS+AzzhTRxnc0Dv53ITrwG7W191dxEAZ1tW9vYSowiqFFDqYRbfk1g6EeXDl+vE8hx7Aj+XSNyg8zazNBnfm2e/QCnh2EqLxCV0NhlxG3y0fQZWEP0V0F+QqDy9b17Du7Rr1AprVuEATYE5pEXyRycZYoNuPkTjAGtnXWWuI5EVeuoJMbqMCvCpC3Ocwr3VriE=|LcNhodsj7khT6BoaTODpmtASI4nxCoz+2nkWaC1+Gvs="
	vecUser    = "4.HOn/HG2uq5IwU5I8exCzOdnEfK0LO5d3KY+p8+H6BlDWbPwkJajbkI5tjkytq8FhT2wJsZqxKnsnvPaFIfyqiwkq7Te2Im/LF1y9lGCWvxEeFCSauWCGBqdZayz9pi9+4GZi+dTFCBnylAiw07zZTV2sJhYdYA3hr1J3BNhVfWAj0OhE+lddWC4VoG9Mqr3BHhB0WkkmlXvRSkzEsOB8yJwMMJd+nnwupG6HofLf9pNx2kvgLTP3AxFOgY2fxX7Thg1SvQdf8nLJmv27OF5iPotSJiiSsRHAGBwpHin9SanbWvkWYmVLfperzU2lsLwCmifyutAS7bjWgxfKT0jQKA=="
)

func vecPRF(t testing.TB) *locked.Buffer {
	t.Helper()
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	buf, err := locked.FromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(buf.Destroy)
	return buf
}

func vecUserKey() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = byte(0x40 + i)
	}
	return b
}

func keyBytes(t testing.TB, k keys.Keys) []byte {
	t.Helper()
	var out []byte
	if err := k.With(func(e, m []byte) error {
		out = append(bytes.Clone(e), m...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSaltVector(t *testing.T) {
	s := Salt()
	if hex.EncodeToString(s[:]) != vecSalt {
		t.Fatalf("%x", s)
	}
}

func TestPRFKeysVector(t *testing.T) {
	k, err := prfKeys(vecPRF(t))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if got := hex.EncodeToString(keyBytes(t, k)); got != vecPRFEnc+vecPRFMac {
		t.Fatalf("%s", got)
	}
}

func TestDeriveUserKeyChainVector(t *testing.T) {
	k, err := DeriveUserKey(vecPRF(t), Option{CredentialID: "AQID", EncryptedPrivateKey: vecPrivate, EncryptedUserKey: vecUser})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if !bytes.Equal(keyBytes(t, k), vecUserKey()) {
		t.Fatal("wrong user key")
	}
}

func wrongPRF(t testing.TB) *locked.Buffer {
	b, _ := locked.FromBytes(bytes.Repeat([]byte{7}, 32))
	t.Cleanup(b.Destroy)
	return b
}

func TestDeriveUserKeyHostileKeySets(t *testing.T) {
	good := Option{EncryptedPrivateKey: vecPrivate, EncryptedUserKey: vecUser}
	type c struct {
		name string
		prf  *locked.Buffer
		mod  func(o *Option)
		want error
	}
	cases := []c{
		{"wrong secret", wrongPRF(t), func(o *Option) {}, ErrWrongPasskey},
		{"short secret", func() *locked.Buffer { b, _ := locked.New(16); t.Cleanup(b.Destroy); return b }(), func(o *Option) {}, ErrPRFLength},
		{"nil secret", nil, func(o *Option) {}, ErrPRFLength},
		{"private key type 0", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "0.AAAAAAAAAAAAAAAAAAAAAA==|AAAA" }, ErrCipherType},
		{"private key type 1", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "1.AAAAAAAAAAAAAAAAAAAAAA==|AAAA" }, ErrCipherType},
		{"private key type 3", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "3.AAAA|AAAA|AAAA" }, ErrCipherType},
		{"private key type 4", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = vecUser }, ErrCipherType},
		{"private key type 5", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "5.AAAA|AAAA|AAAA" }, ErrCipherType},
		{"user key type 0", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "0.AAAA" }, ErrCipherType},
		{"user key type 1", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "1.AAAA" }, ErrCipherType},
		{"user key type 2", vecPRF(t), func(o *Option) { o.EncryptedUserKey = vecPrivate }, ErrCipherType},
		{"user key type 3", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "3.AAAA" }, ErrCipherType},
		{"user key type 5", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "5.AAAA" }, ErrCipherType},
		{"garbage private key", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "garbage" }, ErrKeySet},
		{"garbage user key", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "4.!!!" }, ErrKeySet},
		{"user key of another key", vecPRF(t), func(o *Option) { o.EncryptedUserKey = "4." + strings.Repeat("QUFB", 342)[:340] }, ErrKeySet},
		{"empty private key", vecPRF(t), func(o *Option) { o.EncryptedPrivateKey = "" }, ErrKeySet},
	}
	for _, tc := range cases {
		o := good
		tc.mod(&o)
		k, err := DeriveUserKey(tc.prf, o)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err == nil {
			k.Destroy()
		}
	}
}

func TestDeriveUserKeyType6(t *testing.T) {
	cs, err := cipherstring.Parse(vecUser)
	if err != nil {
		t.Fatal(err)
	}
	ct := strings.TrimPrefix(cs.String(), "4.")
	k, err := DeriveUserKey(vecPRF(t), Option{EncryptedPrivateKey: vecPrivate, EncryptedUserKey: "6." + ct + "|AAAA"})
	if err != nil {
		t.Fatal(err)
	}
	k.Destroy()
}

func TestDeriveUserKeyWrongLength(t *testing.T) {
	// A valid RSA ciphertext of 32 bytes opens, but is not a 64-byte key.
	f := newFixture(t)
	short, err := f.encryptUser(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	long, _ := f.encryptUser(make([]byte, 65))
	for name, u := range map[string]string{"32 bytes": short, "65 bytes": long} {
		k, err := DeriveUserKey(f.prf, Option{EncryptedPrivateKey: f.encPriv, EncryptedUserKey: u})
		if !errors.Is(err, ErrKeySet) || !errors.Is(err, keys.ErrKeyLength) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			k.Destroy()
		}
	}
}

func TestDeriveUserKeyGarbageDER(t *testing.T) {
	f := newFixture(t)
	for name, der := range map[string][]byte{"garbage": []byte("not a der key at all"), "one byte": {1}} {
		p, err := f.encryptPrivate(der)
		if err != nil {
			t.Fatal(err)
		}
		k, err := DeriveUserKey(f.prf, Option{EncryptedPrivateKey: p, EncryptedUserKey: f.encUser})
		if !errors.Is(err, ErrKeySet) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			k.Destroy()
		}
	}
}

func TestDeriveUserKeyWeakRSA(t *testing.T) {
	f := newFixture(t)
	der := rsa1024DER(t)
	p, err := f.encryptPrivate(der)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := DeriveUserKey(f.prf, Option{EncryptedPrivateKey: p, EncryptedUserKey: f.encUser}); !errors.Is(err, ErrKeySet) {
		t.Fatalf("%v", err)
	} else if err == nil {
		k.Destroy()
	}
}

func FuzzDeriveUserKey(f *testing.F) {
	f.Add(vecPrivate, vecUser)
	f.Add("2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "4.AAAA")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, priv, user string) {
		prf, err := locked.FromBytes(bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		defer prf.Destroy()
		k, err := DeriveUserKey(prf, Option{EncryptedPrivateKey: priv, EncryptedUserKey: user})
		if err == nil {
			k.Destroy()
		}
	})
}
