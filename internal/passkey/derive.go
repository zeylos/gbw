// Package passkey implements the Bitwarden passkey login and the local passkey unlock. The security key sits
// behind the PRFAsserter interface. The package has no elliptic curve code.
//
// The key chain: the WebAuthn PRF output of the key gives a 64-byte key by HKDF-Expand. That key opens the
// RSA private key of the passkey. The RSA key opens the user key of the vault.
package passkey

import (
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
)

// Option is the key set of one passkey with encryption, as the server and the db hold it.
type Option = db.PRFOption

// PRFLen is the size of the WebAuthn PRF output.
const PRFLen = 32

const saltLabel = "passwordless-login"

// Errors of the key chain.
var (
	// ErrPRFLength means that the PRF output of the device does not have 32 bytes.
	ErrPRFLength = errors.New("the security key gave a secret of a wrong size")
	// ErrCipherType means that the key set has a cipherstring type that gbw does not support.
	ErrCipherType = errors.New("the passkey key set has an unsupported cipherstring type")
	// ErrWrongPasskey means that the MAC of the key set is wrong: the secret of the security key does not match.
	ErrWrongPasskey = errors.New("the secret of the security key does not open the passkey key set")
	// ErrKeySet means that the key set is damaged or does not have the expected form.
	ErrKeySet = errors.New("the passkey key set is invalid")
)

// Salt returns the hmac-secret salt of the passkey login: SHA-256("WebAuthn PRF" || 0x00 || SHA-256("passwordless-login")).
// The browser PRF extension derives the same value from the PRF input.
func Salt() [32]byte {
	inner := sha256.Sum256([]byte(saltLabel))
	h := sha256.New()
	h.Write([]byte("WebAuthn PRF\x00"))
	h.Write(inner[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// prfKeys expands the PRF output to the 64-byte key of the official clients (no extract step).
func prfKeys(prf *locked.Buffer) (keys.Keys, error) {
	if prf == nil || prf.Len() != PRFLen {
		return keys.Keys{}, ErrPRFLength
	}
	buf, err := locked.New(keys.Len)
	if err != nil {
		return keys.Keys{}, err
	}
	err = prf.With(func(p []byte) error {
		return buf.With(func(o []byte) error {
			for i, info := range []string{"enc", "mac"} {
				part, err := hkdf.Expand(sha256.New, p, info, 32)
				if err != nil {
					return err
				}
				copy(o[i*32:], part)
				locked.Wipe(part)
			}
			return nil
		})
	})
	if err != nil {
		buf.Destroy()
		return keys.Keys{}, err
	}
	k, err := keys.NewKeys(buf)
	if err != nil {
		buf.Destroy()
		return keys.Keys{}, err
	}
	return k, nil
}

func keySetErr(what string, err error) error {
	switch {
	case errors.Is(err, cipherstring.ErrTooOld), errors.Is(err, cipherstring.ErrUnsupportedType), errors.Is(err, cipherstring.ErrWrongType):
		return fmt.Errorf("%w: %s: %w", ErrCipherType, what, err)
	case errors.Is(err, cipherstring.ErrInvalidMAC):
		return fmt.Errorf("%w: %s", ErrWrongPasskey, what)
	}
	return fmt.Errorf("%w: %s: %w", ErrKeySet, what, err)
}

// DeriveUserKey opens the key chain of one option with the PRF output. The caller keeps the ownership of prf and
// owns the returned key. The private key must be a cipherstring of type 2 with MAC. The user key must have type
// 4 or 6 and exactly 64 bytes. Every secret stays in a locked buffer.
func DeriveUserKey(prf *locked.Buffer, opt Option) (keys.Keys, error) {
	prfKey, err := prfKeys(prf)
	if err != nil {
		return keys.Keys{}, err
	}
	defer prfKey.Destroy()

	pcs, err := cipherstring.Parse(opt.EncryptedPrivateKey)
	if err != nil {
		return keys.Keys{}, keySetErr("private key", err)
	}
	if !pcs.IsSymmetric() {
		return keys.Keys{}, keySetErr("private key", cipherstring.ErrWrongType)
	}
	ucs, err := cipherstring.Parse(opt.EncryptedUserKey)
	if err != nil {
		return keys.Keys{}, keySetErr("user key", err)
	}
	if ucs.Type() != cipherstring.TypeRSAOAEPSHA1 && ucs.Type() != cipherstring.TypeRSAOAEPSHA1HMAC {
		return keys.Keys{}, keySetErr("user key", cipherstring.ErrWrongType)
	}

	der, err := pcs.DecryptSymmetricLocked(prfKey)
	if err != nil {
		return keys.Keys{}, keySetErr("private key", err)
	}
	defer der.Destroy()
	// The rsa.PrivateKey holds big integers on the Go heap, which gbw cannot wipe. This is a known limit.
	var priv *rsa.PrivateKey
	err = der.With(func(p []byte) error {
		var err error
		priv, err = cipherstring.ParsePrivateKey(p)
		return err
	})
	if err != nil {
		return keys.Keys{}, keySetErr("private key", err)
	}
	buf, err := ucs.DecryptAsymmetric(priv)
	if err != nil {
		return keys.Keys{}, keySetErr("user key", err)
	}
	k, err := keys.NewKeys(buf)
	if err != nil {
		buf.Destroy()
		return keys.Keys{}, fmt.Errorf("%w: user key: %w", ErrKeySet, err)
	}
	return k, nil
}
