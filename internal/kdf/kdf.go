// Package kdf derives the Bitwarden master key, the password hash and the stretched keys.
package kdf

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"

	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
)

// Type is the KDF type number of the server.
type Type int

// KDF types.
const (
	PBKDF2   Type = 0
	Argon2id Type = 1
)

// Limits of the parameters. Memory is in MiB. The lower limits come from
// the login check of the official clients (PBKDF2 5000, Argon2id 2
// iterations) and from the official server and Vaultwarden (Argon2id
// 15 MiB, parallelism 1).
const (
	PBKDF2MinIterations  = 5000
	PBKDF2MaxIterations  = 2_000_000
	Argon2MinIterations  = 2
	Argon2MaxIterations  = 10
	Argon2MinMemoryMiB   = 15
	Argon2MaxMemoryMiB   = 1024
	Argon2MinParallelism = 1
	Argon2MaxParallelism = 16
	keyLen               = 32
)

var (
	// ErrInvalidKDF means that a parameter is missing or has a wrong value.
	ErrInvalidKDF = errors.New("invalid KDF parameters")
	// ErrWeakKDF means that a parameter is below the lower limit.
	ErrWeakKDF = errors.New("KDF parameters too weak")
	// ErrKDFTooExpensive means that a parameter is above the upper limit.
	ErrKDFTooExpensive = errors.New("KDF parameters too expensive")
)

// Params are the KDF parameters of the server. Memory is in MiB.
type Params struct {
	Type        Type
	Iterations  uint32
	Memory      *uint32
	Parallelism *uint32
}

func check(name string, v, lo, hi uint32, allowWeak bool) error {
	if v == 0 {
		return fmt.Errorf("%w: %s is 0", ErrInvalidKDF, name)
	}
	if v > hi {
		return fmt.Errorf("%w: %s is %d, maximum is %d", ErrKDFTooExpensive, name, v, hi)
	}
	if v < lo && !allowWeak {
		return fmt.Errorf("%w: %s is %d, minimum is %d", ErrWeakKDF, name, v, lo)
	}
	return nil
}

// checkArgonIterations adds a hint, because the iteration count of a weak account is the one that a user can raise.
func checkArgonIterations(v uint32, allowWeak bool) error {
	err := check("argon2id iterations", v, Argon2MinIterations, Argon2MaxIterations, allowWeak)
	if errors.Is(err, ErrWeakKDF) {
		return fmt.Errorf("%w; the config key allow_weak_kdf accepts it, or correct the account in the web vault under Settings, Security, Keys", err)
	}
	return err
}

// Validate checks the parameters against the policy limits. With allowWeak
// the lower limits do not apply. Zero values, nil fields and the upper
// limits always apply.
func (p Params) Validate(allowWeak bool) error {
	switch p.Type {
	case PBKDF2:
		return check("pbkdf2 iterations", p.Iterations, PBKDF2MinIterations, PBKDF2MaxIterations, allowWeak)
	case Argon2id:
		if p.Memory == nil || p.Parallelism == nil {
			return fmt.Errorf("%w: argon2id needs memory and parallelism", ErrInvalidKDF)
		}
		if err := checkArgonIterations(p.Iterations, allowWeak); err != nil {
			return err
		}
		if err := check("argon2id memory (MiB)", *p.Memory, Argon2MinMemoryMiB, Argon2MaxMemoryMiB, allowWeak); err != nil {
			return err
		}
		return check("argon2id parallelism", *p.Parallelism, Argon2MinParallelism, Argon2MaxParallelism, allowWeak)
	}
	return fmt.Errorf("%w: unknown type %d", ErrInvalidKDF, int(p.Type))
}

// isJSSpace is the set that JavaScript String.prototype.trim removes
// (WhiteSpace and LineTerminator). It differs from Unicode White_Space:
// it has U+FEFF and has no U+0085.
func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// isCased reports the Unicode Cased property.
func isCased(r rune) bool {
	return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) ||
		unicode.Is(unicode.Other_Lowercase, r) || unicode.Is(unicode.Other_Uppercase, r)
}

// isCaseIgnorable reports the Unicode Case_Ignorable property.
func isCaseIgnorable(r rune) bool {
	switch r {
	case '\'', '.', ':', 0xB7, 0x387, 0x55F, 0x5F4, 0x2018, 0x2019, 0x2024, 0x2027,
		0xFE13, 0xFE52, 0xFE55, 0xFF07, 0xFF0E, 0xFF1A:
		return true
	}
	return unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk)
}

// isFinalSigma applies the Unicode Final_Sigma rule to the capital sigma at
// index i of rs.
func isFinalSigma(rs []rune, i int) bool {
	before := false
	for j := i - 1; j >= 0; j-- {
		if !isCaseIgnorable(rs[j]) {
			before = isCased(rs[j])
			break
		}
	}
	if !before {
		return false
	}
	for j := i + 1; j < len(rs); j++ {
		if !isCaseIgnorable(rs[j]) {
			return !isCased(rs[j])
		}
	}
	return true
}

// NormalizeEmail returns the salt text of the official clients: JavaScript
// email.trim().toLowerCase(). Go lowercasing differs in two cases: U+0130
// becomes "i" plus U+0307, and a capital sigma at the end of a word
// becomes the final sigma.
func NormalizeEmail(email string) string {
	rs := []rune(strings.TrimFunc(email, isJSSpace))
	var sb strings.Builder
	for i, r := range rs {
		switch {
		case r == 0x130:
			sb.WriteString("i\u0307")
		case r == 0x3A3 && isFinalSigma(rs, i):
			sb.WriteRune(0x3C2)
		default:
			sb.WriteRune(unicode.ToLower(r))
		}
	}
	return sb.String()
}

// MasterKey derives the 32-byte master key. It applies Validate(allowWeak)
// first, so the caller cannot skip the limits. It wipes nothing of the
// password: the caller owns it.
func MasterKey(password []byte, email string, p Params, allowWeak bool) (*locked.Buffer, error) {
	if err := p.Validate(allowWeak); err != nil {
		return nil, err
	}
	email = NormalizeEmail(email)
	var raw []byte
	switch p.Type {
	case PBKDF2:
		raw = pbkdf2.Key(password, []byte(email), int(p.Iterations), keyLen, sha256.New)
	case Argon2id:
		salt := sha256.Sum256([]byte(email))
		raw = argon2.IDKey(password, salt[:], p.Iterations, *p.Memory*1024, uint8(*p.Parallelism), keyLen)
	}
	return locked.FromBytes(raw)
}

// PasswordHash returns the 32-byte hash that the server checks, in locked
// memory. The caller encodes it for the server and then destroys it.
func PasswordHash(masterKey *locked.Buffer, password []byte) (*locked.Buffer, error) {
	if masterKey.Len() != keyLen {
		return nil, fmt.Errorf("%w: master key must have %d bytes", keys.ErrKeyLength, keyLen)
	}
	var raw []byte
	err := masterKey.With(func(mk []byte) error {
		raw = pbkdf2.Key(mk, password, 1, keyLen, sha256.New)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return locked.FromBytes(raw)
}

// Stretch expands the master key into 64 bytes of encryption and MAC keys.
func Stretch(masterKey *locked.Buffer) (keys.Keys, error) {
	if masterKey.Len() != keyLen {
		return keys.Keys{}, fmt.Errorf("%w: master key must have %d bytes", keys.ErrKeyLength, keyLen)
	}
	var out *locked.Buffer
	err := masterKey.With(func(mk []byte) error {
		var err error
		out, err = locked.NewFrom(keys.Len, func(dst []byte) error {
			for i, info := range []string{"enc", "mac"} {
				part, err := hkdf.Expand(sha256.New, mk, info, keyLen)
				if err != nil {
					return err
				}
				copy(dst[i*keyLen:], part)
				locked.Wipe(part)
			}
			return nil
		})
		return err
	})
	if err != nil {
		return keys.Keys{}, err
	}
	k, err := keys.NewKeys(out)
	if err != nil {
		out.Destroy()
		return keys.Keys{}, err
	}
	return k, nil
}
