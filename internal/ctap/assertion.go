package ctap

import (
	"bytes"
	"context"
)

// Field limits after decoding.
const (
	maxCredentialID     = 1023
	minAuthData         = 37
	maxAuthData         = 4096
	maxSignature        = 1024
	maxUserID           = 64
	maxTypeLen          = 32
	maxUserName         = 256
	maxCredentialsCount = 1 << 16
)

// AssertionRequest is the input of GetAssertion.
type AssertionRequest struct {
	RPID           string
	ClientDataHash [32]byte
	AllowList      [][]byte
	// UserPresence false sends the option up=false: a pre-flight that proves the credential without a touch.
	UserPresence bool
	// Token adds pinUvAuthParam. The option uv is never sent.
	Token *Token
	// HMACSecret adds the hmac-secret extension. It needs UserPresence.
	HMACSecret *HMACSecretInput
}

// Assertion is the answer of the device.
type Assertion struct {
	CredentialID, AuthData, Signature []byte
	UserID                            []byte
	UserName                          string
	// Credentials is numberOfCredentials of the first response; it is 0 when the device did not send it.
	Credentials uint
}

// UserPresent reports the UP flag of the authenticator data.
func (a Assertion) UserPresent() bool { return len(a.AuthData) > 32 && a.AuthData[32]&0x01 != 0 }

// UserVerified reports the UV flag of the authenticator data.
func (a Assertion) UserVerified() bool { return len(a.AuthData) > 32 && a.AuthData[32]&0x04 != 0 }

type descriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

type assertionReqWire struct {
	RPID           string          `cbor:"1,keyasint"`
	ClientDataHash []byte          `cbor:"2,keyasint"`
	AllowList      []descriptor    `cbor:"3,keyasint,omitempty"`
	Extensions     map[string]any  `cbor:"4,keyasint,omitempty"`
	Options        map[string]bool `cbor:"5,keyasint,omitempty"`
	PinUvAuthParam []byte          `cbor:"6,keyasint,omitempty"`
	PinUvAuthProto uint            `cbor:"7,keyasint,omitempty"`
}

type assertionRespWire struct {
	Credential *descriptor `cbor:"1,keyasint"`
	AuthData   []byte      `cbor:"2,keyasint"`
	Signature  []byte      `cbor:"3,keyasint"`
	User       *struct {
		ID   []byte `cbor:"id"`
		Name string `cbor:"name"`
	} `cbor:"4,keyasint"`
	NumberOfCredentials *uint64 `cbor:"5,keyasint"`
}

// EncodeAssertionRequest returns the command byte and the canonical CBOR of a getAssertion request.
func EncodeAssertionRequest(req AssertionRequest) ([]byte, error) {
	em, _, err := modes()
	if err != nil {
		return nil, err
	}
	w := assertionReqWire{RPID: req.RPID, ClientDataHash: req.ClientDataHash[:]}
	for _, id := range req.AllowList {
		w.AllowList = append(w.AllowList, descriptor{ID: id, Type: "public-key"})
	}
	if !req.UserPresence {
		w.Options = map[string]bool{"up": false}
	}
	if err := addPINParts(&w, req); err != nil {
		return nil, err
	}
	b, err := em.Marshal(w)
	if err != nil {
		return nil, err
	}
	return append([]byte{cmdGetAssertion}, b...), nil
}

// addPINParts adds the extension and the PIN authentication. The protocols of the token and of the session must match.
func addPINParts(w *assertionReqWire, req AssertionRequest) error {
	if req.HMACSecret != nil {
		if !req.UserPresence {
			return ErrHMACSecretNeedsUP
		}
		if err := req.HMACSecret.Session.usable(); err != nil {
			return err
		}
		if req.Token != nil && req.Token.proto != req.HMACSecret.Session.proto {
			return ErrPINProtocolMismatch
		}
		ext, err := req.HMACSecret.hmacSecretWire()
		if err != nil {
			return err
		}
		w.Extensions = map[string]any{hmacSecretName: ext}
	}
	if req.Token != nil {
		tag, err := req.Token.authenticate(w.ClientDataHash)
		if err != nil {
			return err
		}
		w.PinUvAuthParam, w.PinUvAuthProto = tag, uint(req.Token.proto)
	}
	return nil
}

// GetAssertion sends authenticatorGetAssertion. The device returns the first assertion;
// GetNextAssertion gets the others.
func GetAssertion(ctx context.Context, ch CBORer, req AssertionRequest, onKeepalive func(status byte)) (Assertion, error) {
	payload, err := EncodeAssertionRequest(req)
	if err != nil {
		return Assertion{}, err
	}
	resp, err := ch.CBOR(ctx, payload, onKeepalive)
	if err != nil {
		return Assertion{}, err
	}
	return ParseAssertion(resp, req.AllowList)
}

// ParseAssertion parses a getAssertion response with its status byte. When the response has no
// credential, the allow list must have exactly one entry and it fills the id. A returned credential
// must be in the allow list when the list is not empty.
func ParseAssertion(resp []byte, allow [][]byte) (Assertion, error) {
	body, err := splitStatus(resp)
	if err != nil {
		return Assertion{}, err
	}
	var w assertionRespWire
	if err := decodeStrict(body, &w); err != nil {
		return Assertion{}, err
	}
	switch {
	case len(w.AuthData) < minAuthData || len(w.AuthData) > maxAuthData:
		return Assertion{}, malformed("authenticator data has %d bytes", len(w.AuthData))
	case len(w.Signature) == 0 || len(w.Signature) > maxSignature:
		return Assertion{}, malformed("signature has %d bytes", len(w.Signature))
	case w.User != nil && len(w.User.ID) > maxUserID:
		return Assertion{}, malformed("user id has %d bytes", len(w.User.ID))
	case w.User != nil && len(w.User.Name) > maxUserName:
		return Assertion{}, malformed("user name has %d bytes", len(w.User.Name))
	}
	a := Assertion{AuthData: w.AuthData, Signature: w.Signature}
	if w.User != nil {
		a.UserID, a.UserName = w.User.ID, w.User.Name
	}
	if w.NumberOfCredentials != nil {
		if *w.NumberOfCredentials > maxCredentialsCount {
			return Assertion{}, malformed("numberOfCredentials out of range")
		}
		a.Credentials = uint(*w.NumberOfCredentials)
	}
	if w.Credential == nil {
		if len(allow) != 1 {
			return Assertion{}, malformed("response without credential id")
		}
		if len(allow[0]) == 0 || len(allow[0]) > maxCredentialID {
			return Assertion{}, malformed("allow list id out of bounds")
		}
		a.CredentialID = bytes.Clone(allow[0])
		return a, nil
	}
	if len(w.Credential.ID) == 0 || len(w.Credential.ID) > maxCredentialID || len(w.Credential.Type) > maxTypeLen {
		return Assertion{}, malformed("credential descriptor out of bounds")
	}
	if len(allow) > 0 && !containsID(allow, w.Credential.ID) {
		return Assertion{}, malformed("credential id is not in the allow list")
	}
	a.CredentialID = w.Credential.ID
	return a, nil
}

// GetNextAssertion sends authenticatorGetNextAssertion. The response always has a credential.
func GetNextAssertion(ctx context.Context, ch CBORer) (Assertion, error) {
	resp, err := ch.CBOR(ctx, []byte{cmdGetNextAssertion}, nil)
	if err != nil {
		return Assertion{}, err
	}
	return ParseAssertion(resp, nil)
}

func containsID(list [][]byte, id []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, id) {
			return true
		}
	}
	return false
}
