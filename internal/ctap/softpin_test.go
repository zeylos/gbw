package ctap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuth is the authenticator side of both PIN protocols and of hmac-secret.
// It uses primitives only, not the production functions.
type softAuth struct {
	t          testing.TB
	proto      int
	pin        []byte
	retries    int
	key        *ecdh.PrivateKey
	token      []byte
	credRandom [32]byte
	rpID       string
	requests   [][]byte
	forceCode  byte
	next       [][]byte
	lastSalt   []byte
}

func newSoftAuth(t testing.TB, proto int, pin string) *softAuth {
	a := &softAuth{t: t, proto: proto, pin: []byte(pin), retries: 8, token: bytes.Repeat([]byte{0x77}, 32)}
	copy(a.credRandom[:], bytes.Repeat([]byte{0x55}, 32))
	a.rotate()
	return a
}

func (a *softAuth) rotate() {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		a.t.Fatal(err)
	}
	a.key = k
}

func refHMAC(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func refCBC(key, iv, data []byte, encrypt bool) []byte {
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	}
	return out
}

// refKeys builds the HMAC key and the AES key from Z, one step at a time.
func refKeys(proto int, z []byte) (hmacKey, aesKey []byte) {
	if proto == 1 {
		s := sha256.Sum256(z)
		return s[:], s[:]
	}
	prk := refHMAC(make([]byte, 32), z)
	return refHMAC(prk, []byte("CTAP2 HMAC key"), []byte{1}), refHMAC(prk, []byte("CTAP2 AES key"), []byte{1})
}

func (a *softAuth) shared(peerX, peerY []byte) (hmacKey, aesKey []byte) {
	raw := append(append([]byte{4}, peerX...), peerY...)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		a.t.Fatalf("peer key: %v", err)
	}
	z, err := a.key.ECDH(pub)
	if err != nil {
		a.t.Fatal(err)
	}
	return refKeys(a.proto, z)
}

func (a *softAuth) encrypt(aesKey, plain []byte) []byte {
	if a.proto == 1 {
		return refCBC(aesKey, make([]byte, 16), plain, true)
	}
	iv := make([]byte, 16)
	rand.Read(iv)
	return append(iv, refCBC(aesKey, iv, plain, true)...)
}

func (a *softAuth) decrypt(aesKey, data []byte) []byte {
	if a.proto == 1 {
		return refCBC(aesKey, make([]byte, 16), data, false)
	}
	return refCBC(aesKey, data[:16], data[16:], false)
}

func (a *softAuth) tag(key, msg []byte) []byte {
	t := refHMAC(key, msg)
	if a.proto == 1 {
		return t[:16]
	}
	return t
}

func (a *softAuth) coseKey() map[int]any {
	raw := a.key.PublicKey().Bytes()
	return map[int]any{1: 2, 3: -25, -1: 1, -2: raw[1:33], -3: raw[33:]}
}

func status(code byte) []byte { return []byte{code} }

func ok(t testing.TB, v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{0}, b...)
}

func (a *softAuth) CBOR(_ context.Context, payload []byte, _ func(byte)) ([]byte, error) {
	a.requests = append(a.requests, bytes.Clone(payload))
	if a.forceCode != 0 {
		return status(a.forceCode), nil
	}
	switch payload[0] {
	case 0x06:
		return a.clientPIN(payload[1:]), nil
	case 0x02:
		return a.getAssertion(payload[1:]), nil
	case 0x08:
		if len(a.next) == 0 {
			return status(0x30), nil
		}
		r := a.next[0]
		a.next = a.next[1:]
		return r, nil
	}
	return status(0x01), nil
}

func (a *softAuth) clientPIN(b []byte) []byte {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &m); err != nil {
		a.t.Fatal(err)
	}
	var proto, sub int
	cbor.Unmarshal(m[1], &proto)
	cbor.Unmarshal(m[2], &sub)
	if proto != a.proto {
		return status(0x02)
	}
	switch sub {
	case 1:
		return ok(a.t, map[int]any{3: a.retries, 4: false})
	case 2:
		return ok(a.t, map[int]any{1: a.coseKey()})
	case 5, 9:
		return a.pinToken(m, sub)
	}
	return status(0x01)
}

func (a *softAuth) peerKey(raw cbor.RawMessage) (x, y []byte) {
	var k map[int]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &k); err != nil {
		a.t.Fatal(err)
	}
	cbor.Unmarshal(k[-2], &x)
	cbor.Unmarshal(k[-3], &y)
	return
}

func (a *softAuth) pinToken(m map[int]cbor.RawMessage, sub int) []byte {
	if a.retries == 0 {
		return status(0x32)
	}
	if sub == 9 {
		var perms int
		var rp string
		cbor.Unmarshal(m[9], &perms)
		cbor.Unmarshal(m[10], &rp)
		if perms != 2 || rp == "" {
			return status(0x02)
		}
		a.rpID = rp
	}
	x, y := a.peerKey(m[3])
	_, aesKey := a.shared(x, y)
	var enc []byte
	cbor.Unmarshal(m[6], &enc)
	got := a.decrypt(aesKey, enc)
	want := sha256.Sum256(a.pin)
	if subtle.ConstantTimeCompare(got, want[:16]) != 1 {
		a.retries--
		a.rotate()
		return status(0x31)
	}
	return ok(a.t, map[int]any{2: a.encrypt(aesKey, a.token)})
}

func (a *softAuth) authData(flags byte, ext map[string]any) []byte {
	d := make([]byte, 37)
	h := sha256.Sum256([]byte("example.com"))
	copy(d, h[:])
	d[32] = flags
	binary.BigEndian.PutUint32(d[33:], 9)
	if ext != nil {
		b, _ := cbor.Marshal(ext)
		d = append(d, b...)
	}
	return d
}

func (a *softAuth) getAssertion(b []byte) []byte {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &m); err != nil {
		a.t.Fatal(err)
	}
	var cdh []byte
	cbor.Unmarshal(m[2], &cdh)
	flags := byte(FlagUP)
	if p, has := m[6]; has {
		var param []byte
		var pp int
		cbor.Unmarshal(p, &param)
		cbor.Unmarshal(m[7], &pp)
		if pp != a.proto || !bytes.Equal(param, a.tag(a.token, cdh)) {
			return status(0x33)
		}
		flags |= FlagUV
	}
	var ext map[string]any
	if e, has := m[4]; has {
		var em map[string]cbor.RawMessage
		cbor.Unmarshal(e, &em)
		out := a.hmacSecret(em["hmac-secret"])
		if out == nil {
			return status(0x2B)
		}
		ext = map[string]any{"hmac-secret": out}
		flags |= FlagED
	}
	resp := map[int]any{
		1: map[string]any{"type": "public-key", "id": []byte{1, 2, 3}},
		2: a.authData(flags, ext), 3: []byte{0x30, 0x03, 1, 2, 3},
		4: map[string]any{"id": []byte{9, 9}, "name": "alice"},
	}
	if len(a.next) > 0 {
		resp[5] = len(a.next) + 1
	}
	return ok(a.t, resp)
}

func (a *softAuth) hmacSecret(raw cbor.RawMessage) []byte {
	var in map[int]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &in); err != nil {
		a.t.Fatal(err)
	}
	if _, has := in[4]; has != (a.proto == 2) {
		a.t.Errorf("field 4 present=%v with protocol %d", has, a.proto)
	}
	x, y := a.peerKey(in[1])
	hk, ak := a.shared(x, y)
	var saltEnc, saltAuth []byte
	cbor.Unmarshal(in[2], &saltEnc)
	cbor.Unmarshal(in[3], &saltAuth)
	if !bytes.Equal(saltAuth, a.tag(hk, saltEnc)) {
		return nil
	}
	salt := a.decrypt(ak, saltEnc)
	a.lastSalt = salt
	return a.encrypt(ak, refHMAC(a.credRandom[:], salt))
}
