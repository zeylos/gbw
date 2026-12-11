package ctap

import (
	"context"
	"slices"
)

// CBORer sends one CTAPHID CBOR message and returns the response. *ctaphid.Channel implements it.
type CBORer interface {
	CBOR(ctx context.Context, payload []byte, onKeepalive func(status byte)) ([]byte, error)
}

const (
	cmdGetAssertion     = 0x02
	cmdGetInfo          = 0x04
	cmdClientPIN        = 0x06
	cmdGetNextAssertion = 0x08

	maxInfoStrings   = 32
	maxInfoStringLen = 64
	maxInfoOptions   = 64
)

// Info is the parsed authenticatorGetInfo response.
type Info struct {
	Versions                 []string
	Extensions               []string
	AAGUID                   []byte
	Options                  map[string]bool
	MaxMsgSize               uint
	PinUvAuthProtocols       []uint
	MaxCredentialCountInList uint
	MaxCredentialIDLength    uint
	Transports               []string
	ForcePINChange           bool
	// MinPINLength is getInfo minPINLength. It is 4 when the device does not send it.
	MinPINLength uint
}

type infoWire struct {
	Versions                 []string        `cbor:"1,keyasint"`
	Extensions               []string        `cbor:"2,keyasint"`
	AAGUID                   []byte          `cbor:"3,keyasint"`
	Options                  map[string]bool `cbor:"4,keyasint"`
	MaxMsgSize               uint64          `cbor:"5,keyasint"`
	PinUvAuthProtocols       []uint64        `cbor:"6,keyasint"`
	MaxCredentialCountInList uint64          `cbor:"7,keyasint"`
	MaxCredentialIDLength    uint64          `cbor:"8,keyasint"`
	Transports               []string        `cbor:"9,keyasint"`
	ForcePINChange           bool            `cbor:"12,keyasint"`
	MinPINLength             uint64          `cbor:"13,keyasint"`
}

// HasVersion reports whether the device lists a protocol version such as "FIDO_2_0".
func (i Info) HasVersion(v string) bool { return slices.Contains(i.Versions, v) }

// AlwaysUV reports whether the device always demands user verification.
func (i Info) AlwaysUV() bool { return i.Options["alwaysUv"] }

// HasExtension reports whether the device lists an extension such as "hmac-secret".
func (i Info) HasExtension(name string) bool { return slices.Contains(i.Extensions, name) }

// HasHMACSecret reports whether the device lists the hmac-secret extension.
func (i Info) HasHMACSecret() bool { return i.HasExtension("hmac-secret") }

// ClientPINSupported reports whether the device has the clientPin option, set or not.
func (i Info) ClientPINSupported() bool { _, ok := i.Options["clientPin"]; return ok }

// ClientPINSet reports whether the device has a PIN.
func (i Info) ClientPINSet() bool { return i.Options["clientPin"] }

// PinUvAuthTokenSupported reports whether the device accepts getPinUvAuthTokenUsingPinWithPermissions.
func (i Info) PinUvAuthTokenSupported() bool { return i.Options["pinUvAuthToken"] }

// ResidentKeys reports whether the device can hold discoverable credentials.
func (i Info) ResidentKeys() bool { return i.Options["rk"] }

// GetInfo sends authenticatorGetInfo.
func GetInfo(ctx context.Context, ch CBORer) (Info, error) {
	resp, err := ch.CBOR(ctx, []byte{cmdGetInfo}, nil)
	if err != nil {
		return Info{}, err
	}
	return ParseInfo(resp)
}

// ParseInfo parses a getInfo response with its status byte.
func ParseInfo(resp []byte) (Info, error) {
	body, err := splitStatus(resp)
	if err != nil {
		return Info{}, err
	}
	var w infoWire
	if err := decodeStrict(body, &w); err != nil {
		return Info{}, err
	}
	if len(w.Versions) == 0 {
		return Info{}, malformed("getInfo without versions")
	}
	if err := checkStrings(w.Versions, w.Extensions, w.Transports); err != nil {
		return Info{}, err
	}
	if len(w.AAGUID) != 0 && len(w.AAGUID) != 16 {
		return Info{}, malformed("AAGUID has %d bytes", len(w.AAGUID))
	}
	if len(w.Options) > maxInfoOptions {
		return Info{}, malformed("too many options")
	}
	for k := range w.Options {
		if len(k) > maxInfoStringLen {
			return Info{}, malformed("option name too long")
		}
	}
	if len(w.PinUvAuthProtocols) > maxInfoStrings {
		return Info{}, malformed("too many PIN protocols")
	}
	const big = 1 << 31
	if w.MinPINLength >= big {
		return Info{}, malformed("size value out of range")
	}
	if w.MaxMsgSize >= big || w.MaxCredentialCountInList >= big || w.MaxCredentialIDLength >= big {
		return Info{}, malformed("size value out of range")
	}
	info := Info{
		Versions: w.Versions, Extensions: w.Extensions, AAGUID: w.AAGUID, Options: w.Options,
		MaxMsgSize: uint(w.MaxMsgSize), MaxCredentialCountInList: uint(w.MaxCredentialCountInList),
		MaxCredentialIDLength: uint(w.MaxCredentialIDLength), Transports: w.Transports, ForcePINChange: w.ForcePINChange,
		MinPINLength: max(uint(w.MinPINLength), MinPINLength),
	}
	for _, p := range w.PinUvAuthProtocols {
		if p < big {
			info.PinUvAuthProtocols = append(info.PinUvAuthProtocols, uint(p))
		}
	}
	return info, nil
}

func checkStrings(lists ...[]string) error {
	for _, l := range lists {
		if len(l) > maxInfoStrings {
			return malformed("list with %d strings", len(l))
		}
		for _, s := range l {
			if len(s) > maxInfoStringLen {
				return malformed("string of %d bytes", len(s))
			}
		}
	}
	return nil
}

// splitStatus returns the body of a response. A non-zero status gives a *StatusError.
func splitStatus(resp []byte) ([]byte, error) {
	if len(resp) == 0 {
		return nil, malformed("empty response")
	}
	if resp[0] != StatusOK {
		return nil, &StatusError{Code: resp[0]}
	}
	if len(resp) == 1 {
		return nil, malformed("response without body")
	}
	return resp[1:], nil
}
