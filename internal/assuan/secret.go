package assuan

import (
	"errors"

	"github.com/zeylos/gbw/internal/locked"
)

// MaxSecret is the longest decoded secret in bytes. It is the limit of rbw.
const MaxSecret = 4096

var (
	// ErrSecretTooLong means that the decoded data is longer than MaxSecret bytes.
	ErrSecretTooLong = errors.New("assuan: secret longer than 4096 bytes")
	// ErrEmpty means that a secret has no bytes.
	ErrEmpty = errors.New("assuan: empty secret")
)

// Secret collects the decoded payload of D lines in locked memory.
// The raw line is staged in the same memory after the decoded bytes and decoded in place.
type Secret struct {
	buf *locked.Buffer
	n   int
}

// NewSecret returns an empty Secret. The caller must call Take or Destroy.
func NewSecret() (*Secret, error) {
	b, err := locked.New(MaxSecret + MaxLine + 1)
	if err != nil {
		return nil, err
	}
	return &Secret{buf: b}, nil
}

// Len returns the number of decoded bytes.
func (s *Secret) Len() int { return s.n }

// Destroy wipes and releases the memory. It is safe to call it more than once.
func (s *Secret) Destroy() {
	if s != nil {
		s.buf.Destroy()
		s.n = 0
	}
}

// Take copies the decoded bytes into a new locked buffer of the exact size and destroys the Secret.
// It returns ErrEmpty when the Secret has no bytes.
func (s *Secret) Take() (*locked.Buffer, error) {
	defer s.Destroy()
	n := s.n
	if n == 0 {
		return nil, ErrEmpty
	}
	return locked.NewFrom(n, func(dst []byte) error {
		return s.buf.With(func(p []byte) error {
			copy(dst, p[:n])
			return nil
		})
	})
}

// ReadData reads the payload of the D line that the last ReadResponse returned.
// It reads straight into locked memory and decodes the payload in place.
// An error destroys the Secret and stops the Reader. An error never holds bytes of the payload.
func (r *Reader) ReadData(s *Secret) error {
	if r.err != nil {
		return r.err
	}
	if !r.pending {
		return ErrNoData
	}
	r.pending = false
	if r.emptyData {
		r.emptyData = false
		return nil
	}
	err := s.buf.With(func(p []byte) error {
		start := s.n
		if len(p)-start < MaxLine {
			return ErrSecretTooLong
		}
		pos := start
		count := 2
		for {
			if err := readInto(r.r, p[pos:pos+1]); err != nil {
				Wipe(p[start : pos+1])
				return r.readErr(err, true)
			}
			if p[pos] == '\n' {
				break
			}
			count++
			if count > MaxLine {
				Wipe(p[start : pos+1])
				return r.fail(ErrLineTooLong)
			}
			pos++
		}
		lf := pos
		if pos > start && p[pos-1] == '\r' {
			pos--
		}
		m := decodeInPlace(p[start:pos])
		Wipe(p[start+m : lf+1])
		if start+m > MaxSecret {
			Wipe(p[start : start+m])
			return r.fail(ErrSecretTooLong)
		}
		s.n = start + m
		return nil
	})
	if err != nil {
		s.Destroy()
	}
	return err
}

// Wipe overwrites p with zeros.
func Wipe(p []byte) { locked.Wipe(p) }
