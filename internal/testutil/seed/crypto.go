// Package seed fills an empty Vaultwarden with deterministic test accounts and vault content.
//
// It has its own small Bitwarden client crypto. This code is test code and an independent
// cross-check of the production crypto.
package seed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Bitwarden type 4 cipherstrings use OAEP with SHA-1.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	KDFPBKDF2   = 0
	KDFArgon2id = 1
)

// KDF holds the key derivation parameters of an account. Memory is in MiB.
type KDF struct {
	Type        int `json:"type"`
	Iterations  int `json:"iterations"`
	Memory      int `json:"memory,omitempty"`
	Parallelism int `json:"parallelism,omitempty"`
}

// Key is a 64-byte symmetric key: 32 bytes for AES-256 and 32 bytes for HMAC-SHA256.
type Key struct {
	Enc []byte
	Mac []byte
}

func NewKey() (Key, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return Key{}, err
	}
	return KeyFromBytes(b)
}

func KeyFromBytes(b []byte) (Key, error) {
	if len(b) != 64 {
		return Key{}, fmt.Errorf("key must be 64 bytes, got %d", len(b))
	}
	return Key{Enc: append([]byte(nil), b[:32]...), Mac: append([]byte(nil), b[32:]...)}, nil
}

func (k Key) Bytes() []byte {
	return append(append([]byte(nil), k.Enc...), k.Mac...)
}

// MasterKey derives the 32-byte master key. The salt is the trimmed, lowercased email
// for PBKDF2 and the SHA-256 of that email for Argon2id.
func MasterKey(password, email string, kdf KDF) ([]byte, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	switch kdf.Type {
	case KDFPBKDF2:
		return pbkdf2.Key(sha256.New, password, []byte(email), kdf.Iterations, 32)
	case KDFArgon2id:
		salt := sha256.Sum256([]byte(email))
		//nolint:gosec // Parameters come from fixed test data.
		return argon2.IDKey([]byte(password), salt[:], uint32(kdf.Iterations), uint32(kdf.Memory)*1024, uint8(kdf.Parallelism), 32), nil
	}
	return nil, fmt.Errorf("unknown KDF type %d", kdf.Type)
}

// MasterPasswordHash is the base64 PBKDF2-SHA256 of the master password with the master key as salt and one iteration.
func MasterPasswordHash(masterKey []byte, password string) (string, error) {
	h, err := pbkdf2.Key(sha256.New, string(masterKey), []byte(password), 1, 32)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h), nil
}

// StretchKey expands the master key with HKDF-Expand ("enc" and "mac" as info).
func StretchKey(masterKey []byte) (Key, error) {
	enc, err := hkdf.Expand(sha256.New, masterKey, "enc", 32)
	if err != nil {
		return Key{}, err
	}
	mac, err := hkdf.Expand(sha256.New, masterKey, "mac", 32)
	if err != nil {
		return Key{}, err
	}
	return Key{Enc: enc, Mac: mac}, nil
}

func pkcs7Pad(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	out := make([]byte, len(b)+n)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b)%aes.BlockSize != 0 {
		return nil, errors.New("bad padded length")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize {
		return nil, errors.New("bad padding")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("bad padding")
		}
	}
	return b[:len(b)-n], nil
}

// EncryptBytes returns a type 2 cipherstring: 2.<b64 iv>|<b64 ct>|<b64 mac>.
func EncryptBytes(key Key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	ct := pkcs7Pad(plaintext)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
	mac := hmac.New(sha256.New, key.Mac)
	mac.Write(iv)
	mac.Write(ct)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(mac.Sum(nil)), nil
}

func EncryptString(key Key, plaintext string) (string, error) {
	return EncryptBytes(key, []byte(plaintext))
}

func DecryptBytes(key Key, cs string) ([]byte, error) {
	rest, ok := strings.CutPrefix(cs, "2.")
	if !ok {
		return nil, fmt.Errorf("not a type 2 cipherstring")
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 3 {
		return nil, fmt.Errorf("cipherstring needs 3 parts, got %d", len(parts))
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, fmt.Errorf("cipherstring part %d: %w", i, err)
		}
		raw[i] = b
	}
	iv, ct, tag := raw[0], raw[1], raw[2]
	mac := hmac.New(sha256.New, key.Mac)
	mac.Write(iv)
	mac.Write(ct)
	if !hmac.Equal(mac.Sum(nil), tag) {
		return nil, errors.New("MAC mismatch")
	}
	if len(iv) != aes.BlockSize || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("bad IV or ciphertext length")
	}
	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return pkcs7Unpad(pt)
}

func DecryptString(key Key, cs string) (string, error) {
	b, err := DecryptBytes(key, cs)
	return string(b), err
}

// EncryptRSA returns a type 4 cipherstring: 4.<b64 RSA-OAEP-SHA1 ciphertext>.
func EncryptRSA(pub *rsa.PublicKey, plaintext []byte) (string, error) {
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plaintext, nil) //nolint:gosec
	if err != nil {
		return "", err
	}
	return "4." + base64.StdEncoding.EncodeToString(ct), nil
}

func DecryptRSA(priv *rsa.PrivateKey, cs string) ([]byte, error) {
	rest, ok := strings.CutPrefix(cs, "4.")
	if !ok {
		return nil, errors.New("not a type 4 cipherstring")
	}
	ct, err := base64.StdEncoding.DecodeString(strings.SplitN(rest, "|", 2)[0])
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha1.New(), nil, priv, ct, nil) //nolint:gosec
}

// KeyPair is an RSA-2048 key pair in the Bitwarden wire encoding.
type KeyPair struct {
	Private *rsa.PrivateKey
	// EncryptedPrivate is the PKCS8 DER private key encrypted with the user key.
	EncryptedPrivate string
	// PublicB64 is the base64 SPKI DER public key.
	PublicB64 string
}

func NewKeyPair(userKey Key) (*KeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	enc, err := EncryptBytes(userKey, der)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &KeyPair{Private: priv, EncryptedPrivate: enc, PublicB64: base64.StdEncoding.EncodeToString(pub)}, nil
}

func ParsePublicKey(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	return pub, nil
}

func itoa(i int) string { return strconv.Itoa(i) }
