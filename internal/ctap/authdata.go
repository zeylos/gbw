package ctap

import (
	"encoding/binary"

	"github.com/fxamacker/cbor/v2"
)

// Flags of the authenticator data.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagAT = 0x40
	FlagED = 0x80
)

const (
	authDataHeader      = 37
	maxExtensionEntries = 16
	maxExtensionName    = 64
)

// AuthData is the parsed authenticator data. The attested credential data is skipped.
type AuthData struct {
	RPIDHash   [32]byte
	Flags      byte
	Counter    uint32
	Extensions map[string]cbor.RawMessage
}

func (a AuthData) UserPresent() bool  { return a.Flags&FlagUP != 0 }
func (a AuthData) UserVerified() bool { return a.Flags&FlagUV != 0 }

// ParseAuthData parses authenticator data. With the ED flag the rest must be exactly one CBOR map.
// Without the ED flag nothing may follow the header and the attested credential data.
func ParseAuthData(b []byte) (AuthData, error) {
	var a AuthData
	if len(b) < authDataHeader || len(b) > maxAuthData {
		return a, malformed("authenticator data has %d bytes", len(b))
	}
	copy(a.RPIDHash[:], b[:32])
	a.Flags = b[32]
	a.Counter = binary.BigEndian.Uint32(b[33:37])
	rest := b[authDataHeader:]
	if a.Flags&FlagAT != 0 {
		var err error
		if rest, err = skipAttestedCredential(rest); err != nil {
			return AuthData{}, err
		}
	}
	if a.Flags&FlagED == 0 {
		if len(rest) != 0 {
			return AuthData{}, malformed("%d bytes after the authenticator data without the ED flag", len(rest))
		}
		return a, nil
	}
	if len(rest) == 0 || rest[0]>>5 != 5 {
		return AuthData{}, malformed("ED flag without a CBOR map")
	}
	if err := decodeStrict(rest, &a.Extensions); err != nil {
		return AuthData{}, err
	}
	if len(a.Extensions) > maxExtensionEntries {
		return AuthData{}, malformed("too many extension entries")
	}
	for name := range a.Extensions {
		if len(name) > maxExtensionName {
			return AuthData{}, malformed("extension name too long")
		}
	}
	return a, nil
}

func skipAttestedCredential(rest []byte) ([]byte, error) {
	const head = 16 + 2
	if len(rest) < head {
		return nil, malformed("attested credential data is cut")
	}
	n := int(binary.BigEndian.Uint16(rest[16:18]))
	if n == 0 || n > maxCredentialID || len(rest) < head+n {
		return nil, malformed("attested credential id of %d bytes", n)
	}
	rest = rest[head+n:]
	_, dm, err := modes()
	if err != nil {
		return nil, err
	}
	var key cbor.RawMessage
	rest, err = dm.UnmarshalFirst(rest, &key)
	if err != nil {
		return nil, malformed("credential public key: %v", err)
	}
	return rest, nil
}
