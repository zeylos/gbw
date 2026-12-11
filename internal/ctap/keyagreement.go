package ctap

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"

	"github.com/fxamacker/cbor/v2"
	"github.com/zeylos/gbw/internal/locked"
)

// This file is the only file of gbw that imports crypto/ecdh. It uses the standard library for the
// P-256 key agreement of the CTAP PIN protocol and has no curve arithmetic of its own.
// Known limit: these secrets live on the Go heap and the Go standard library does not allow another place:
// the ecdh.PrivateKey and the internal values of ECDH, Z in the SHA-256 and HMAC block buffers, the PIN in
// the SHA-256 block buffer, the AES key schedules, the HMAC pads, and the RSA big integers (cipherstring).

const (
	coseKeyTypeEC2   = 2
	coseAlgECDHES256 = -25 // ECDH-ES + HKDF-256, the value that CTAP uses for the key agreement key
	coseCurveP256    = 1
	coordinateSize   = 32
	maxCOSEKeyBytes  = 128
)

// ErrBadKeyAgreement means that the key from the device is not a valid P-256 COSE key.
var ErrBadKeyAgreement = errors.New("ctap: the key agreement key of the device is not valid")

// COSEKey is the public part of a P-256 key agreement key.
type COSEKey struct{ X, Y [coordinateSize]byte }

// generateKey is a variable only so that a test can set a fixed key.
var generateKey = func() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }

type platformKey struct {
	priv *ecdh.PrivateKey
	pub  COSEKey
}

func newPlatformKey() (*platformKey, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, err
	}
	raw := priv.PublicKey().Bytes()
	if len(raw) != 1+2*coordinateSize || raw[0] != 4 {
		return nil, ErrBadKeyAgreement
	}
	k := &platformKey{priv: priv}
	copy(k.pub.X[:], raw[1:1+coordinateSize])
	copy(k.pub.Y[:], raw[1+coordinateSize:])
	return k, nil
}

// sharedZ returns the x coordinate of the shared point in a locked buffer.
func (k *platformKey) sharedZ(peer COSEKey) (*locked.Buffer, error) {
	raw := make([]byte, 0, 1+2*coordinateSize)
	raw = append(raw, 4)
	raw = append(raw, peer.X[:]...)
	raw = append(raw, peer.Y[:]...)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, ErrBadKeyAgreement
	}
	z, err := k.priv.ECDH(pub)
	if err != nil {
		return nil, ErrBadKeyAgreement
	}
	return locked.FromBytes(z)
}

// coseWire is the canonical form of a COSE_Key map: {1: 2, 3: -25, -1: 1, -2: x, -3: y}.
func coseWire(k COSEKey) map[int]any {
	return map[int]any{
		1: coseKeyTypeEC2, 3: coseAlgECDHES256, -1: coseCurveP256,
		-2: k.X[:], -3: k.Y[:],
	}
}

// EncodeCOSEKey returns the canonical CBOR of the key.
func EncodeCOSEKey(k COSEKey) ([]byte, error) {
	em, _, err := modes()
	if err != nil {
		return nil, err
	}
	return em.Marshal(coseWire(k))
}

// DecodeCOSEKey decodes the key agreement key of a device. Like libfido2 and python-fido2, it needs the
// two 32-byte coordinates and a point on the curve. It checks kty and crv only when they are present
// and ignores alg and any other entry.
func DecodeCOSEKey(data []byte) (COSEKey, error) {
	var k COSEKey
	if len(data) == 0 || len(data) > maxCOSEKeyBytes {
		return k, ErrBadKeyAgreement
	}
	var m map[int]cbor.RawMessage
	if err := decodeStrict(data, &m); err != nil {
		return k, ErrBadKeyAgreement
	}
	for key, want := range map[int]int{1: coseKeyTypeEC2, -1: coseCurveP256} {
		raw, present := m[key]
		if !present {
			continue
		}
		var got int
		if err := decodeStrict(raw, &got); err != nil || got != want {
			return k, ErrBadKeyAgreement
		}
	}
	var x, y []byte
	if err := decodeStrict(m[-2], &x); err != nil || len(x) != coordinateSize {
		return k, ErrBadKeyAgreement
	}
	if err := decodeStrict(m[-3], &y); err != nil || len(y) != coordinateSize {
		return k, ErrBadKeyAgreement
	}
	copy(k.X[:], x)
	copy(k.Y[:], y)
	if !onCurve(k) {
		return COSEKey{}, ErrBadKeyAgreement
	}
	return k, nil
}

func onCurve(k COSEKey) bool {
	raw := append(append([]byte{4}, k.X[:]...), k.Y[:]...)
	_, err := ecdh.P256().NewPublicKey(raw)
	return err == nil
}
