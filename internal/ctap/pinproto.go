package ctap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/zeylos/gbw/internal/locked"
)

// PINProtocol is a pinUvAuthProtocol version of CTAP 2.
type PINProtocol uint

const (
	PINProtocol1 PINProtocol = 1
	PINProtocol2 PINProtocol = 2
)

const (
	aesBlock       = aes.BlockSize
	hmacKeySize    = 32
	sharedSizeV1   = 32
	sharedSizeV2   = hmacKeySize + 32
	authSizeV1     = 16
	authSizeV2     = 32
	infoHMACKey    = "CTAP2 HMAC key"
	infoAESKey     = "CTAP2 AES key"
	maxCipherBytes = 256
)

// ErrUnsupportedPINProtocol means that the protocol number is not 1 or 2.
var ErrUnsupportedPINProtocol = errors.New("ctap: unsupported PIN protocol")

// ErrBadCiphertext means that a ciphertext from the device has a wrong length.
var ErrBadCiphertext = errors.New("ctap: the ciphertext from the device has a wrong length")

// ivSource is a variable only so that a test can set a fixed IV.
var ivSource io.Reader = rand.Reader

func (p PINProtocol) valid() bool { return p == PINProtocol1 || p == PINProtocol2 }

func (p PINProtocol) sharedSize() int {
	if p == PINProtocol1 {
		return sharedSizeV1
	}
	return sharedSizeV2
}

// newSharedSecret derives the shared secret from Z. The result is the AES key of protocol 1 or the
// HMAC key followed by the AES key of protocol 2.
func newSharedSecret(p PINProtocol, z *locked.Buffer) (*locked.Buffer, error) {
	if !p.valid() {
		return nil, ErrUnsupportedPINProtocol
	}
	return locked.NewFrom(p.sharedSize(), func(out []byte) error {
		return z.With(func(zb []byte) error {
			if p == PINProtocol1 {
				sharedV1(zb, out)
				return nil
			}
			return sharedV2(zb, out)
		})
	})
}

func sharedV1(z, out []byte) {
	sum := sha256.Sum256(z)
	copy(out, sum[:])
	locked.Wipe(sum[:])
}

func sharedV2(z, out []byte) error {
	salt := make([]byte, sha256.Size)
	extracted, err := hkdf.Extract(sha256.New, z, salt)
	if err != nil {
		return err
	}
	prk, err := locked.FromBytes(extracted)
	if err != nil {
		return err
	}
	defer prk.Destroy()
	return prk.With(func(p []byte) error {
		for i, info := range []string{infoHMACKey, infoAESKey} {
			k, err := hkdf.Expand(sha256.New, p, info, 32)
			if err != nil {
				return err
			}
			copy(out[i*32:], k)
			locked.Wipe(k)
		}
		return nil
	})
}

func (p PINProtocol) hmacKey(shared []byte) []byte {
	if p == PINProtocol1 {
		return shared
	}
	return shared[:hmacKeySize]
}

func (p PINProtocol) aesKey(shared []byte) []byte {
	if p == PINProtocol1 {
		return shared
	}
	return shared[hmacKeySize:]
}

// authenticate returns the authentication tag: 16 bytes for protocol 1, 32 bytes for protocol 2.
func (p PINProtocol) authenticate(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	if p == PINProtocol1 {
		return sum[:authSizeV1]
	}
	return sum
}

// encrypt encrypts a plaintext whose length is a multiple of 16. Protocol 2 puts a random IV in front.
func (p PINProtocol) encrypt(shared, plain []byte) ([]byte, error) {
	if len(plain) == 0 || len(plain)%aesBlock != 0 {
		return nil, fmt.Errorf("ctap: plaintext of %d bytes is not a multiple of the AES block", len(plain))
	}
	block, err := aes.NewCipher(p.aesKey(shared))
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aesBlock)
	out := make([]byte, 0, aesBlock+len(plain))
	if p == PINProtocol2 {
		if _, err := io.ReadFull(ivSource, iv); err != nil {
			return nil, err
		}
		out = append(out, iv...)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	return append(out, ct...), nil
}

// decrypt decrypts into a locked buffer. The input of protocol 2 starts with the IV.
func (p PINProtocol) decrypt(shared, data []byte) (*locked.Buffer, error) {
	iv := make([]byte, aesBlock)
	ct := data
	if p == PINProtocol2 {
		if len(data) < 2*aesBlock {
			return nil, ErrBadCiphertext
		}
		copy(iv, data[:aesBlock])
		ct = data[aesBlock:]
	}
	if len(ct) == 0 || len(ct)%aesBlock != 0 || len(ct) > maxCipherBytes {
		return nil, ErrBadCiphertext
	}
	block, err := aes.NewCipher(p.aesKey(shared))
	if err != nil {
		return nil, err
	}
	return locked.NewFrom(len(ct), func(dst []byte) error {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(dst, ct)
		return nil
	})
}

// SelectPINProtocol returns protocol 2 when the device lists it, else protocol 1 when it lists it.
// A device with clientPin and an empty list uses protocol 1.
func SelectPINProtocol(info Info) (PINProtocol, error) {
	if !info.ClientPINSupported() {
		return 0, ErrPINNotSupported
	}
	if len(info.PinUvAuthProtocols) == 0 {
		return PINProtocol1, nil
	}
	var found PINProtocol
	for _, v := range info.PinUvAuthProtocols {
		switch PINProtocol(v) {
		case PINProtocol2:
			return PINProtocol2, nil
		case PINProtocol1:
			found = PINProtocol1
		}
	}
	if found == 0 {
		return 0, ErrUnsupportedPINProtocol
	}
	return found, nil
}
