package mockserver

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf16"

	"github.com/fxamacker/cbor/v2"
)

func (s *Server) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	data := []any{}
	for _, p := range a.passkeys {
		data = append(data, p.toJSON())
	}
	writeJSON(w, http.StatusOK, obj{"object": "list", "data": data, "continuationToken": nil})
}

func secretMatches(a *Account, body obj) bool {
	for _, key := range []string{"masterPasswordHash", "MasterPasswordHash", "secret", "Secret"} {
		if v, ok := body[key].(string); ok {
			return subtle.ConstantTimeCompare([]byte(v), []byte(a.passwordHash)) == 1
		}
	}
	return false
}

func (s *Server) handlePasskeyAttestationOptions(w http.ResponseWriter, r *http.Request) {
	var body obj
	if err := decodeJSONBody(r, &body); err != nil {
		rocketForm(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	if s.passkeyFaults.SSOOnly {
		s.apiError(w, http.StatusBadRequest, "Passkeys cannot be created for your account. SSO login is required.")
		return
	}
	if !secretMatches(a, body) {
		s.apiError(w, http.StatusBadRequest, "Invalid password")
		return
	}
	token, t := s.newPasskeyTokenLocked(passkeyRegisterScope, a.id, registerTokenTTL)
	rpID, _ := s.passkeyRP()
	exclude := []any{}
	for _, p := range a.passkeys {
		exclude = append(exclude, obj{"type": "public-key", "id": p.b64CredentialID()})
	}
	options := obj{
		"rp":        obj{"name": s.URL(), "id": rpID},
		"user":      obj{"id": b64url(s.userHandleFor(a)), "name": a.email, "displayName": a.name},
		"challenge": b64url(t.challenge), "pubKeyCredParams": []any{
			obj{"type": "public-key", "alg": algES256}, obj{"type": "public-key", "alg": algRS256},
		},
		"timeout": 60000, "excludeCredentials": exclude, "attestation": "none", "extensions": nil,
		"authenticatorSelection": obj{"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
	}
	writeJSON(w, http.StatusOK, obj{"options": options, "token": token, "object": "webauthnCredentialCreateOptions"})
}

type createPasskeyRequest struct {
	DeviceResponse      json.RawMessage `json:"deviceResponse"`
	Name                string          `json:"name"`
	Token               string          `json:"token"`
	SupportsPRF         bool            `json:"supportsPrf"`
	EncryptedUserKey    string          `json:"encryptedUserKey"`
	EncryptedPublicKey  string          `json:"encryptedPublicKey"`
	EncryptedPrivateKey string          `json:"encryptedPrivateKey"`
}

type attestedCredential struct {
	id   []byte
	cose []byte
}

func parseAttestedCredential(authData []byte) (attestedCredential, error) {
	const flagAT = 0x40
	if len(authData) < 55 || authData[32]&flagAT == 0 {
		return attestedCredential{}, errors.New("no attested credential data")
	}
	n := int(authData[53])<<8 | int(authData[54])
	if len(authData) < 55+n {
		return attestedCredential{}, errors.New("short credential id")
	}
	var cose cbor.RawMessage
	if _, err := cbor.UnmarshalFirst(authData[55+n:], &cose); err != nil {
		return attestedCredential{}, err
	}
	return attestedCredential{id: authData[55 : 55+n], cose: cose}, nil
}

func (s *Server) checkAttestation(d *deviceResponse, t *passkeyToken) (attestedCredential, error) {
	if err := s.checkClientData(d.clientDataJSON, "webauthn.create", t); err != nil {
		return attestedCredential{}, err
	}
	var att struct {
		Fmt      string `cbor:"fmt"`
		AuthData []byte `cbor:"authData"`
	}
	if err := cbor.Unmarshal(d.attestation, &att); err != nil {
		return attestedCredential{}, err
	}
	if err := s.checkRPIDHash(att.AuthData); err != nil {
		return attestedCredential{}, err
	}
	const flagUP, flagUV = 0x01, 0x04
	if att.AuthData[32]&flagUP == 0 || att.AuthData[32]&flagUV == 0 {
		return attestedCredential{}, errors.New("the UP and UV flags must be set")
	}
	return parseAttestedCredential(att.AuthData)
}

func (s *Server) handlePasskeyCreate(w http.ResponseWriter, r *http.Request) {
	var req createPasskeyRequest
	if err := decodeJSONBody(r, &req); err != nil {
		rocketForm(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	fail := func(reason string) {
		s.passkeyReason = reason
		s.apiError(w, http.StatusBadRequest, "Unable to complete WebAuthn registration.")
	}
	if s.passkeyFaults.SSOOnly {
		s.apiError(w, http.StatusBadRequest, "Passkeys cannot be created for your account. SSO login is required.")
		return
	}
	t, err := s.passkeyTokenLocked(req.Token, passkeyRegisterScope, a.id)
	if err != nil {
		s.passkeyReason = err.Error()
		s.apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" || len(utf16.Encode([]rune(req.Name))) > 50 {
		s.apiError(w, http.StatusBadRequest, "The field Name must be a string with a maximum length of 50.")
		return
	}
	if err := checkPasskeyKeys(req.EncryptedUserKey, req.EncryptedPublicKey, req.EncryptedPrivateKey); err != nil {
		s.apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(a.passkeys) >= maxPasskeysPerUser {
		fail("too many passkeys")
		return
	}
	d, err := s.parseDeviceResponse(string(req.DeviceResponse), true)
	if err != nil {
		fail(err.Error())
		return
	}
	cred, err := s.checkAttestation(d, t)
	if err != nil {
		fail(err.Error())
		return
	}
	if len(cred.id) > 256 || a.passkeyByCredential(cred.id) != nil || !bytes.Equal(cred.id, mustB64(d.rawID)) {
		fail("the credential id is wrong or taken")
		return
	}
	t.used = true
	p := &Passkey{srv: s, acct: a, id: newUUID(), name: req.Name, credID: cred.id, handle: s.userHandleFor(a), cose: cred.cose,
		supportsPRF: req.SupportsPRF}
	if req.EncryptedUserKey != "" && req.EncryptedPublicKey != "" && req.EncryptedPrivateKey != "" {
		p.keys = PRFKeySet{EncryptedPrivateKey: req.EncryptedPrivateKey, EncryptedUserKey: req.EncryptedUserKey,
			EncryptedPublicKey: req.EncryptedPublicKey}
		p.hasKeys = true
	}
	a.passkeys = append(a.passkeys, p)
	writeJSON(w, http.StatusOK, p.toJSON())
}

func mustB64(v string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(v)
	return b
}
