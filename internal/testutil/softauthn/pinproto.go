package softauthn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

type pinProto int

func (p pinProto) valid() bool { return p == 1 || p == 2 }

func (p pinProto) sharedSecret(z []byte) ([]byte, error) {
	if p == 1 {
		h := sha256.Sum256(z)
		return h[:], nil
	}
	mac, err := hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 HMAC key", 32)
	if err != nil {
		return nil, err
	}
	enc, err := hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 AES key", 32)
	if err != nil {
		return nil, err
	}
	return append(mac, enc...), nil
}

func (p pinProto) aesKey(secret []byte) []byte {
	if p == 2 {
		return secret[32:]
	}
	return secret
}

func (p pinProto) hmacKey(secret []byte) []byte {
	if p == 2 {
		return secret[:32]
	}
	return secret
}

func (p pinProto) encrypt(secret, plain []byte) ([]byte, error) {
	if len(plain)%aes.BlockSize != 0 {
		return nil, errors.New("softauthn: plaintext is not a multiple of 16 bytes")
	}
	block, err := aes.NewCipher(p.aesKey(secret))
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	var out []byte
	if p == 2 {
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		out = append(out, iv...)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	return append(out, ct...), nil
}

func (p pinProto) decrypt(secret, ct []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if p == 2 {
		if len(ct) < 2*aes.BlockSize {
			return nil, errors.New("softauthn: short ciphertext")
		}
		iv, ct = ct[:aes.BlockSize], ct[aes.BlockSize:]
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("softauthn: ciphertext of %d bytes", len(ct))
	}
	block, err := aes.NewCipher(p.aesKey(secret))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return out, nil
}

func (p pinProto) authenticate(key, msg []byte) []byte {
	m := hmac.New(sha256.New, p.hmacKey(key))
	m.Write(msg)
	sum := m.Sum(nil)
	if p == 1 {
		return sum[:16]
	}
	return sum
}

func (p pinProto) verify(key, msg, sig []byte) bool {
	return hmac.Equal(p.authenticate(key, msg), sig)
}

// tokenLen is the length of a pinUvAuthToken that the key issues.
const tokenLen = 32

type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func marshalECDHKey(pub *ecdh.PublicKey) []byte {
	b := pub.Bytes()
	out, err := cbor.Marshal(coseKey{Kty: 2, Alg: -25, Crv: 1, X: b[1:33], Y: b[33:65]})
	if err != nil {
		panic(err)
	}
	return out
}

func parseECDHKey(raw []byte) (*ecdh.PublicKey, error) {
	var k coseKey
	if err := cbor.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	if k.Kty != 2 || k.Crv != 1 || len(k.X) != 32 || len(k.Y) != 32 {
		return nil, errors.New("softauthn: bad COSE key")
	}
	return ecdh.P256().NewPublicKey(append(append([]byte{4}, k.X...), k.Y...))
}

func deriveShared(p pinProto, priv *ecdh.PrivateKey, peer *ecdh.PublicKey) ([]byte, error) {
	z, err := priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return p.sharedSecret(z)
}
