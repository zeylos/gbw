package softauthn

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// CBORer is the part of *ctaphid.Channel that Register uses.
type CBORer interface {
	CBOR(ctx context.Context, payload []byte, onKeepalive func(status byte)) ([]byte, error)
}

// RegisterRequest is the input of Register: the fields of a WebAuthn creation call.
type RegisterRequest struct {
	RPID, RPName string
	UserID       []byte
	UserName     string
	// Algs are the COSE algorithms of pubKeyCredParams, in the order of the server.
	Algs           []int
	ClientDataJSON []byte
}

// Register sends authenticatorMakeCredential over the channel. It returns the WebAuthn attestation object
// (CBOR with text keys) and the credential id.
func Register(ctx context.Context, ch CBORer, r RegisterRequest) (attestation, credentialID []byte, err error) {
	var params []map[string]any
	for _, a := range r.Algs {
		params = append(params, map[string]any{"type": "public-key", "alg": a})
	}
	hash := sha256.Sum256(r.ClientDataJSON)
	body, err := cbor.Marshal(map[int]any{
		1: hash[:],
		2: map[string]any{"id": r.RPID, "name": r.RPName},
		3: map[string]any{"id": r.UserID, "name": r.UserName, "displayName": r.UserName},
		4: params,
	})
	if err != nil {
		return nil, nil, err
	}
	resp, err := ch.CBOR(ctx, append([]byte{0x01}, body...), nil)
	if err != nil {
		return nil, nil, err
	}
	return parseAttestation(resp)
}

// parseAttestation turns an authenticatorMakeCredential answer into the WebAuthn attestation object.
func parseAttestation(resp []byte) (attestation, credentialID []byte, err error) {
	if len(resp) == 0 || resp[0] != StatusOK {
		return nil, nil, statusError(resp)
	}
	var w struct {
		Fmt     string         `cbor:"1,keyasint"`
		AuthDat []byte         `cbor:"2,keyasint"`
		AttStmt map[string]any `cbor:"3,keyasint"`
	}
	if err := cbor.Unmarshal(resp[1:], &w); err != nil {
		return nil, nil, err
	}
	ad := w.AuthDat
	if len(ad) < 55 {
		return nil, nil, errors.New("softauthn: short authenticator data")
	}
	n := int(ad[53])<<8 | int(ad[54])
	if len(ad) < 55+n {
		return nil, nil, errors.New("softauthn: short credential id")
	}
	credentialID = append([]byte(nil), ad[55:55+n]...)
	if w.AttStmt == nil {
		w.AttStmt = map[string]any{}
	}
	attestation, err = cbor.Marshal(map[string]any{"fmt": w.Fmt, "attStmt": w.AttStmt, "authData": w.AuthDat})
	return attestation, credentialID, err
}
