package ctap

import (
	"errors"

	"github.com/zeylos/gbw/internal/locked"
)

const (
	hmacSecretName   = "hmac-secret"
	hmacSecretSize   = 32
	hmacSecretOutV1  = hmacSecretSize
	hmacSecretOutV2  = aesBlock + hmacSecretSize
	maxExtensionBlob = 128
)

// ErrHMACSecretNeedsUP means that hmac-secret cannot be used without user presence.
var ErrHMACSecretNeedsUP = errors.New("ctap: hmac-secret needs user presence")

// ErrPINProtocolMismatch means that the token and the hmac-secret session use different PIN protocols.
var ErrPINProtocolMismatch = errors.New("ctap: the PIN token and the session use different PIN protocols")

// ErrNoHMACSecretOutput means that the authenticator data has no valid hmac-secret output.
var ErrNoHMACSecretOutput = errors.New("ctap: the authenticator data has no hmac-secret output")

// HMACSecretInput asks for the hmac-secret output of one salt. The Session must be usable.
type HMACSecretInput struct {
	Session *Session
	Salt    [hmacSecretSize]byte
}

// hmacSecretWire builds the extension input {1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: protocol}.
func (in *HMACSecretInput) hmacSecretWire() (map[int]any, error) {
	s := in.Session
	if err := s.usable(); err != nil {
		return nil, err
	}
	var saltEnc, saltAuth []byte
	err := s.shared.With(func(shared []byte) error {
		var err error
		if saltEnc, err = s.proto.encrypt(shared, in.Salt[:]); err != nil {
			return err
		}
		saltAuth = s.proto.authenticate(s.proto.hmacKey(shared), saltEnc)
		return nil
	})
	if err != nil {
		return nil, err
	}
	m := map[int]any{1: s.platformKeyWire(), 2: saltEnc, 3: saltAuth}
	if s.proto == PINProtocol2 {
		m[4] = uint(s.proto)
	}
	return m, nil
}

// HMACSecretOutput decrypts the hmac-secret output of the authenticator data. The result has 32 bytes.
func (s *Session) HMACSecretOutput(authData []byte) (*locked.Buffer, error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	ad, err := ParseAuthData(authData)
	if err != nil {
		return nil, err
	}
	raw, ok := ad.Extensions[hmacSecretName]
	if !ok {
		return nil, ErrNoHMACSecretOutput
	}
	var enc []byte
	if err := decodeStrict(raw, &enc); err != nil {
		return nil, ErrNoHMACSecretOutput
	}
	want := hmacSecretOutV1
	if s.proto == PINProtocol2 {
		want = hmacSecretOutV2
	}
	if len(enc) != want {
		return nil, ErrNoHMACSecretOutput
	}
	var out *locked.Buffer
	err = s.shared.With(func(shared []byte) error {
		var err error
		out, err = s.proto.decrypt(shared, enc)
		return err
	})
	return out, err
}
