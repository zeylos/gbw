// Package cipherstring parses, encrypts and decrypts Bitwarden cipherstrings.
package cipherstring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Bitwarden type 4 and 6 cipherstrings use OAEP with SHA-1.
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/zeylos/gbw/internal/locked"
)

// MaxInputLen is the largest cipherstring text that Parse accepts.
const MaxInputLen = 1 << 20

// Sizes in bytes.
const (
	IVLen     = aes.BlockSize
	MACLen    = sha256.Size
	KeyLen    = 32
	MinRSABit = 2048
	maxRSABit = 16384
)

// Cipherstring type numbers.
const (
	TypeAESCBC256HMAC   = 2
	TypeRSAOAEPSHA1     = 4
	TypeRSAOAEPSHA1HMAC = 6
)

var (
	// ErrInvalid means that the text is not a well-formed cipherstring.
	ErrInvalid = errors.New("invalid cipherstring")
	// ErrTooOld means that the cipherstring type is no longer supported.
	ErrTooOld = errors.New("cipherstring type too old")
	// ErrUnsupportedType means that the cipherstring type is unknown.
	ErrUnsupportedType = errors.New("unsupported cipherstring type")
	// ErrInvalidMAC means that the MAC check failed.
	ErrInvalidMAC = errors.New("invalid MAC")
	// ErrDecrypt means that the decryption or the unpadding failed.
	ErrDecrypt = errors.New("decryption failed")
	// ErrKey means that a key has a wrong type or size.
	ErrKey = errors.New("invalid key")
	// ErrWrongType means that the cipherstring type does not fit the operation.
	ErrWrongType = errors.New("cipherstring type does not fit the operation")
	// ErrEmptyPlaintext means that the plaintext has zero bytes.
	ErrEmptyPlaintext = errors.New("empty plaintext")
)

// SymmetricKey gives access to a pair of 32-byte keys, an AES key and a
// MAC key. The slices are valid only during the call of fn.
type SymmetricKey interface {
	With(fn func(enc, mac []byte) error) error
}

// CipherString is a parsed cipherstring. The zero value is not valid.
type CipherString struct {
	typ        int
	iv         []byte
	ciphertext []byte
	mac        []byte
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Parse parses the text form "<type>.<parts>". Type 2 needs an IV, a
// ciphertext and a MAC. For types 4 and 6, Parse ignores the data after
// the first "|" as rbw does.
func Parse(s string) (CipherString, error) {
	if len(s) > MaxInputLen {
		return CipherString{}, invalid("input longer than %d bytes", MaxInputLen)
	}
	tok, rest, ok := strings.Cut(s, ".")
	if !ok {
		return CipherString{}, invalid("no type separator")
	}
	if strings.Contains(rest, ".") {
		return CipherString{}, invalid("more than one type separator")
	}
	ty, err := parseType(tok)
	if err != nil {
		return CipherString{}, err
	}
	switch ty {
	case 0, 1, 3, 5:
		return CipherString{}, fmt.Errorf("%w: type %d", ErrTooOld, ty)
	case TypeAESCBC256HMAC:
		return parseSymmetric(rest)
	case TypeRSAOAEPSHA1, TypeRSAOAEPSHA1HMAC:
		first, _, _ := strings.Cut(rest, "|")
		ct, err := decodeB64(first, "ciphertext")
		if err != nil {
			return CipherString{}, err
		}
		if len(ct) == 0 {
			return CipherString{}, invalid("empty ciphertext")
		}
		return CipherString{typ: ty, ciphertext: ct}, nil
	}
	return CipherString{}, fmt.Errorf("%w: type %d", ErrUnsupportedType, ty)
}

func parseType(tok string) (int, error) {
	if tok == "" || len(tok) > 2 {
		return 0, fmt.Errorf("%w: bad type token", ErrUnsupportedType)
	}
	n := 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: bad type token", ErrUnsupportedType)
		}
		n = n*10 + int(c-'0')
	}
	if len(tok) == 2 && tok[0] == '0' {
		return 0, fmt.Errorf("%w: bad type token", ErrUnsupportedType)
	}
	return n, nil
}

func parseSymmetric(rest string) (CipherString, error) {
	parts := strings.Split(rest, "|")
	if len(parts) != 3 {
		return CipherString{}, invalid("type 2 needs 3 parts, found %d", len(parts))
	}
	iv, err := decodeB64(parts[0], "iv")
	if err != nil {
		return CipherString{}, err
	}
	ct, err := decodeB64(parts[1], "ciphertext")
	if err != nil {
		return CipherString{}, err
	}
	mac, err := decodeB64(parts[2], "mac")
	if err != nil {
		return CipherString{}, err
	}
	if len(iv) != IVLen {
		return CipherString{}, invalid("iv has %d bytes, need %d", len(iv), IVLen)
	}
	if len(mac) != MACLen {
		return CipherString{}, invalid("mac has %d bytes, need %d", len(mac), MACLen)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return CipherString{}, invalid("ciphertext has %d bytes, need a non-zero multiple of %d", len(ct), aes.BlockSize)
	}
	return CipherString{typ: TypeAESCBC256HMAC, iv: iv, ciphertext: ct, mac: mac}, nil
}

// decodeB64 accepts only canonical standard base64. The Go decoder skips
// CR and LF, so the length check rejects them.
func decodeB64(s, what string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodedLen(len(b)) != len(s) {
		return nil, invalid("%s is not canonical base64", what)
	}
	return b, nil
}

// Type returns the cipherstring type number.
func (c CipherString) Type() int { return c.typ }

// IsSymmetric reports whether the value is a type 2 cipherstring.
func (c CipherString) IsSymmetric() bool { return c.typ == TypeAESCBC256HMAC }

// Equal compares two values.
func (c CipherString) Equal(o CipherString) bool {
	return c.typ == o.typ && string(c.iv) == string(o.iv) &&
		string(c.ciphertext) == string(o.ciphertext) && string(c.mac) == string(o.mac)
}

// String returns the text form. Types 4 and 6 both give type 4 with the
// ciphertext only, as rbw does: official clients reject a type 6 string
// with one part.
func (c CipherString) String() string {
	b64 := base64.StdEncoding.EncodeToString
	if c.typ == TypeAESCBC256HMAC {
		return "2." + b64(c.iv) + "|" + b64(c.ciphertext) + "|" + b64(c.mac)
	}
	return "4." + b64(c.ciphertext)
}

// withKey runs fn with the two keys after a length check.
func withKey(k SymmetricKey, fn func(enc, mac []byte) error) error {
	if k == nil {
		return fmt.Errorf("%w: nil key", ErrKey)
	}
	err := k.With(func(enc, mac []byte) error {
		if len(enc) != KeyLen || len(mac) != KeyLen {
			return fmt.Errorf("%w: need two keys of %d bytes", ErrKey, KeyLen)
		}
		return fn(enc, mac)
	})
	if errors.Is(err, locked.ErrDestroyed) {
		return fmt.Errorf("%w: %w", ErrKey, err)
	}
	return err
}

// verifyThenDecrypt checks the MAC first. It writes the padded plaintext
// into dst, which must have len(c.ciphertext) bytes.
func (c CipherString) verifyThenDecrypt(enc, mac, dst []byte) error {
	h := hmac.New(sha256.New, mac)
	h.Write(c.iv)
	h.Write(c.ciphertext)
	sum := h.Sum(nil)
	ok := hmac.Equal(sum, c.mac)
	locked.Wipe(sum)
	if !ok {
		return ErrInvalidMAC
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	cipher.NewCBCDecrypter(block, c.iv).CryptBlocks(dst, c.ciphertext)
	return nil
}

func (c CipherString) wellFormedSymmetric() bool {
	return c.IsSymmetric() && len(c.iv) == IVLen && len(c.mac) == MACLen &&
		len(c.ciphertext) != 0 && len(c.ciphertext)%aes.BlockSize == 0
}

// DecryptSymmetric verifies the MAC, decrypts and removes the padding. The
// caller must wipe the result with locked.Wipe.
func (c CipherString) DecryptSymmetric(k SymmetricKey) ([]byte, error) {
	if !c.wellFormedSymmetric() {
		return nil, ErrWrongType
	}
	var out []byte
	err := withKey(k, func(enc, mac []byte) error {
		pt := make([]byte, len(c.ciphertext))
		if err := c.verifyThenDecrypt(enc, mac, pt); err != nil {
			locked.Wipe(pt)
			return err
		}
		n, ok := Unpad(pt)
		if !ok {
			locked.Wipe(pt)
			return ErrDecrypt
		}
		locked.Wipe(pt[n:])
		out = pt[:n:n]
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DecryptSymmetricLocked works as DecryptSymmetric. The plaintext goes
// into a locked buffer, and the function wipes all other copies.
func (c CipherString) DecryptSymmetricLocked(k SymmetricKey) (*locked.Buffer, error) {
	if !c.wellFormedSymmetric() {
		return nil, ErrWrongType
	}
	var out *locked.Buffer
	err := withKey(k, func(enc, mac []byte) error {
		tmp, err := locked.New(len(c.ciphertext))
		if err != nil {
			return err
		}
		defer tmp.Destroy()
		return tmp.With(func(p []byte) error {
			if err := c.verifyThenDecrypt(enc, mac, p); err != nil {
				return err
			}
			n, ok := Unpad(p)
			if !ok {
				return ErrDecrypt
			}
			if n == 0 {
				return ErrEmptyPlaintext
			}
			out, err = locked.NewFrom(n, func(o []byte) error {
				copy(o, p[:n])
				return nil
			})
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Unpad returns the length of the data without PKCS7 padding. It accepts
// pad values from 1 to 16 only, and checks every pad byte.
func Unpad(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	pad := int(b[len(b)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(b) {
		return 0, false
	}
	bad := 0
	for _, c := range b[len(b)-pad:] {
		bad |= int(c) ^ pad
	}
	if subtle.ConstantTimeEq(int32(bad), 0) != 1 {
		return 0, false
	}
	return len(b) - pad, true
}

// EncryptSymmetric returns a type 2 cipherstring with a random IV and a MAC.
func EncryptSymmetric(k SymmetricKey, plaintext []byte) (CipherString, error) {
	var out CipherString
	err := withKey(k, func(enc, mac []byte) error {
		block, err := aes.NewCipher(enc)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrKey, err)
		}
		iv := make([]byte, IVLen)
		if _, err := rand.Read(iv); err != nil {
			return err
		}
		pad := aes.BlockSize - len(plaintext)%aes.BlockSize
		ct := make([]byte, len(plaintext)+pad)
		copy(ct, plaintext)
		for i := len(plaintext); i < len(ct); i++ {
			ct[i] = byte(pad)
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
		h := hmac.New(sha256.New, mac)
		h.Write(iv)
		h.Write(ct)
		out = CipherString{typ: TypeAESCBC256HMAC, iv: iv, ciphertext: ct, mac: h.Sum(nil)}
		return nil
	})
	if err != nil {
		return CipherString{}, err
	}
	return out, nil
}

// DecryptAsymmetric decrypts a type 4 or 6 cipherstring with RSA-OAEP
// (SHA-1, empty label).
func (c CipherString) DecryptAsymmetric(priv *rsa.PrivateKey) (*locked.Buffer, error) {
	if c.typ != TypeRSAOAEPSHA1 && c.typ != TypeRSAOAEPSHA1HMAC || len(c.ciphertext) == 0 {
		return nil, ErrWrongType
	}
	if priv == nil {
		return nil, fmt.Errorf("%w: nil RSA key", ErrKey)
	}
	pt, err := rsa.DecryptOAEP(sha1.New(), nil, priv, c.ciphertext, nil) //nolint:gosec
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(pt) == 0 {
		return nil, ErrEmptyPlaintext
	}
	return locked.FromBytes(pt)
}

// ParsePrivateKey parses a PKCS8 DER RSA key of at least 2048 bits.
func ParsePrivateKey(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse PKCS8 private key", ErrKey)
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: private key is not RSA", ErrKey)
	}
	if bits := priv.N.BitLen(); bits < MinRSABit || bits > maxRSABit {
		return nil, fmt.Errorf("%w: RSA key has %d bits, need %d to %d", ErrKey, bits, MinRSABit, maxRSABit)
	}
	return priv, nil
}
