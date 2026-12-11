package ctap

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/zeylos/gbw/internal/locked"
)

// Subcommands of authenticatorClientPIN.
const (
	pinSubGetRetries       = 0x01
	pinSubGetKeyAgreement  = 0x02
	pinSubGetPINToken      = 0x05
	pinSubGetTokenWithPerm = 0x09

	permissionGetAssertion = 0x02
	maxRetries             = 255
	maxTokenResponse       = 80
	maxRPIDLen             = 255
	pinHashLen             = 16
)

// PIN format limits that gbw checks before it talks to the device.
const (
	MinPINLength = 4
	MaxPINBytes  = 63
)

var (
	ErrPINNotSupported = errors.New("ctap: the device has no client PIN")
	ErrPINInvalidChars = errors.New("ctap: the PIN has invalid UTF-8 or a control character; the PIN was not sent to the key")
	ErrPINTooShort     = errors.New("ctap: the PIN is too short; the PIN was not sent to the key")
	ErrPINTooLong      = errors.New("ctap: the PIN has more than 63 bytes (a character that is not ASCII uses 2 to 4 bytes); the PIN was not sent to the key")
	ErrSessionUsed     = errors.New("ctap: the PIN session is not usable any more; create a new one")
	ErrBadRPID         = errors.New("ctap: the relying party id is empty or too long")
)

// Retries is the answer of getPINRetries.
type Retries struct {
	Count      uint
	PowerCycle bool
}

type clientPINReq struct {
	Protocol     uint        `cbor:"1,keyasint,omitempty"`
	SubCommand   uint        `cbor:"2,keyasint"`
	KeyAgreement map[int]any `cbor:"3,keyasint,omitempty"`
	PinHashEnc   []byte      `cbor:"6,keyasint,omitempty"`
	Permissions  uint        `cbor:"9,keyasint,omitempty"`
	RPID         string      `cbor:"10,keyasint,omitempty"`
}

type clientPINResp struct {
	KeyAgreement cbor.RawMessage `cbor:"1,keyasint"`
	Token        []byte          `cbor:"2,keyasint"`
	Retries      *uint64         `cbor:"3,keyasint"`
	PowerCycle   *bool           `cbor:"4,keyasint"`
}

func clientPINCall(ctx context.Context, ch CBORer, req clientPINReq) ([]byte, error) {
	em, _, err := modes()
	if err != nil {
		return nil, err
	}
	b, err := em.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := ch.CBOR(ctx, append([]byte{cmdClientPIN}, b...), nil)
	if err != nil {
		return nil, err
	}
	return splitStatus(resp)
}

func parseClientPINBody(body []byte) (clientPINResp, error) {
	var w clientPINResp
	err := decodeStrict(body, &w)
	return w, err
}

func parseRetries(body []byte) (Retries, error) {
	w, err := parseClientPINBody(body)
	if err != nil {
		return Retries{}, err
	}
	if w.Retries == nil || *w.Retries > maxRetries {
		return Retries{}, malformed("PIN retries missing or out of range")
	}
	r := Retries{Count: uint(*w.Retries)}
	if w.PowerCycle != nil {
		r.PowerCycle = *w.PowerCycle
	}
	return r, nil
}

func parseKeyAgreement(body []byte) (COSEKey, error) {
	w, err := parseClientPINBody(body)
	if err != nil {
		return COSEKey{}, err
	}
	return DecodeCOSEKey(w.KeyAgreement)
}

func parseEncryptedToken(body []byte) ([]byte, error) {
	w, err := parseClientPINBody(body)
	if err != nil {
		return nil, err
	}
	if len(w.Token) == 0 || len(w.Token) > maxTokenResponse {
		return nil, malformed("PIN token has %d bytes", len(w.Token))
	}
	return w.Token, nil
}

// GetPINRetries sends getPINRetries.
func GetPINRetries(ctx context.Context, ch CBORer, proto PINProtocol) (Retries, error) {
	if !proto.valid() {
		return Retries{}, ErrUnsupportedPINProtocol
	}
	body, err := clientPINCall(ctx, ch, clientPINReq{Protocol: uint(proto), SubCommand: pinSubGetRetries})
	if err != nil {
		return Retries{}, err
	}
	return parseRetries(body)
}

// ValidatePIN checks the PIN format: valid UTF-8 without control characters, at least MinPINLength code points,
// at most MaxPINBytes bytes. gbw does not normalize the PIN. The device can still refuse a PIN that is shorter
// than its own minimum.
func ValidatePIN(pin *locked.Buffer) error {
	return ValidatePINMin(pin, MinPINLength)
}

// ValidatePINMin checks the PIN format and the minimum length of the device (getInfo minPINLength), counted in
// code points. A PIN that fails here costs no attempt.
func ValidatePINMin(pin *locked.Buffer, minLength uint) error {
	var n int
	err := pin.With(func(p []byte) error {
		var err error
		n, err = validatePINBytes(p)
		return err
	})
	if err != nil {
		return err
	}
	if uint(n) < minLength {
		return fmt.Errorf("%w: this key needs at least %d characters", ErrPINTooShort, minLength)
	}
	return nil
}

func validatePINBytes(p []byte) (int, error) {
	n := 0
	for i := 0; i < len(p); n++ {
		r, size := utf8.DecodeRune(p[i:])
		if r == utf8.RuneError && size <= 1 || unicode.IsControl(r) {
			return 0, ErrPINInvalidChars
		}
		i += size
	}
	switch {
	case len(p) > MaxPINBytes:
		return 0, ErrPINTooLong
	case n < MinPINLength:
		return 0, ErrPINTooShort
	}
	return n, nil
}

// Session holds the key agreement with one device. After any error it is dead. It is not safe for
// concurrent use.
type Session struct {
	proto  PINProtocol
	shared *locked.Buffer
	pub    COSEKey
	dead   bool
}

// NewSession runs getKeyAgreement and derives the shared secret.
func NewSession(ctx context.Context, ch CBORer, proto PINProtocol) (*Session, error) {
	if !proto.valid() {
		return nil, ErrUnsupportedPINProtocol
	}
	key, err := newPlatformKey()
	if err != nil {
		return nil, err
	}
	body, err := clientPINCall(ctx, ch, clientPINReq{Protocol: uint(proto), SubCommand: pinSubGetKeyAgreement})
	if err != nil {
		return nil, err
	}
	peer, err := parseKeyAgreement(body)
	if err != nil {
		return nil, err
	}
	z, err := key.sharedZ(peer)
	if err != nil {
		return nil, err
	}
	defer z.Destroy()
	shared, err := newSharedSecret(proto, z)
	if err != nil {
		return nil, err
	}
	return &Session{proto: proto, shared: shared, pub: key.pub}, nil
}

// Destroy wipes the shared secret and makes the session unusable.
func (s *Session) Destroy() {
	if s == nil {
		return
	}
	s.dead = true
	s.shared.Destroy()
}

func (s *Session) usable() error {
	if s == nil || s.dead {
		return ErrSessionUsed
	}
	return nil
}

func (s *Session) platformKeyWire() map[int]any { return coseWire(s.pub) }

// TokenRequest selects the subcommand. With Permissions the request is
// getPinUvAuthTokenUsingPinWithPermissions with the getAssertion permission and RPID.
// Without it the request is the older getPinToken, and RPID is not used.
type TokenRequest struct {
	RPID        string
	Permissions bool
}

// Token is a PIN token. It authenticates requests until the device power cycle or the first use that the device limits.
type Token struct {
	proto  PINProtocol
	secret *locked.Buffer
}

// Destroy wipes the token.
func (t *Token) Destroy() {
	if t != nil {
		t.secret.Destroy()
	}
}

func (t *Token) authenticate(message []byte) ([]byte, error) {
	if t == nil {
		return nil, ErrSessionUsed
	}
	var tag []byte
	err := t.secret.With(func(k []byte) error {
		tag = t.proto.authenticate(k, message)
		return nil
	})
	return tag, err
}

// pinHashEnc returns encrypt(shared, LEFT(SHA-256(PIN), 16)).
func (s *Session) pinHashEnc(pin *locked.Buffer) ([]byte, error) {
	var out []byte
	err := pin.With(func(p []byte) error {
		sum := sha256.Sum256(p)
		defer locked.Wipe(sum[:])
		return s.shared.With(func(shared []byte) error {
			var err error
			out, err = s.proto.encrypt(shared, sum[:pinHashLen])
			return err
		})
	})
	return out, err
}

func (s *Session) decryptToken(enc []byte) (*Token, error) {
	var buf *locked.Buffer
	err := s.shared.With(func(shared []byte) error {
		var err error
		buf, err = s.proto.decrypt(shared, enc)
		return err
	})
	if err != nil {
		return nil, err
	}
	if n := buf.Len(); n != 32 && (n != 16 || s.proto != PINProtocol1) {
		buf.Destroy()
		return nil, malformed("PIN token has %d bytes", n)
	}
	return &Token{proto: s.proto, secret: buf}, nil
}

// PINToken exchanges the PIN for a PIN token. The PIN format is checked before any device I/O and
// a format error leaves the session usable. Any other error makes the session dead, because the
// device changes its key agreement key after a wrong PIN.
func (s *Session) PINToken(ctx context.Context, ch CBORer, pin *locked.Buffer, tr TokenRequest) (*Token, error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	if err := ValidatePIN(pin); err != nil {
		return nil, err
	}
	if tr.Permissions && (tr.RPID == "" || len(tr.RPID) > maxRPIDLen) {
		return nil, ErrBadRPID
	}
	tok, err := s.requestToken(ctx, ch, pin, tr)
	if err != nil {
		s.Destroy()
		return nil, err
	}
	return tok, nil
}

func (s *Session) requestToken(ctx context.Context, ch CBORer, pin *locked.Buffer, tr TokenRequest) (*Token, error) {
	hashEnc, err := s.pinHashEnc(pin)
	if err != nil {
		return nil, err
	}
	req := clientPINReq{
		Protocol: uint(s.proto), SubCommand: pinSubGetPINToken,
		KeyAgreement: s.platformKeyWire(), PinHashEnc: hashEnc,
	}
	if tr.Permissions {
		req.SubCommand, req.Permissions, req.RPID = pinSubGetTokenWithPerm, permissionGetAssertion, tr.RPID
	}
	body, err := clientPINCall(ctx, ch, req)
	if err != nil {
		return nil, err
	}
	enc, err := parseEncryptedToken(body)
	if err != nil {
		return nil, err
	}
	return s.decryptToken(enc)
}
