package mockserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	passkeyLoginScope    = "login"
	passkeyRegisterScope = "register"
	invalidCredential    = "Invalid credential"
	passkeyTokenInvalid  = "The token associated with your request is invalid or has expired. A valid token is required to continue."
	maxPasskeysPerUser   = 5
	loginTokenTTL        = 17 * time.Minute
	registerTokenTTL     = 7 * time.Minute
)

// PasskeyFaults injects defects into the passkey endpoints. Set it with SetPasskeyFaults.
type PasskeyFaults struct {
	// SSOOnly makes the server refuse passkey login and registration, as a Vaultwarden with SSO_ONLY does.
	SSOOnly bool
	// ExpiredToken makes every new assertion token expired.
	ExpiredToken bool
	// Replay makes the server treat every challenge as answered before.
	Replay bool
	// WrongOrigin makes the server expect another origin than the one of the client data.
	WrongOrigin bool
}

type passkeyToken struct {
	scope     string
	userID    string
	challenge []byte
	issued    time.Time
	expires   time.Time
	used      bool
}

// SetPasskeyFaults replaces the passkey defects.
func (s *Server) SetPasskeyFaults(f PasskeyFaults) {
	s.mu.Lock()
	s.passkeyFaults = f
	s.mu.Unlock()
}

// LastPasskeyError is the reason of the last refused passkey login or registration. The wire answer does not carry it.
func (s *Server) LastPasskeyError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.passkeyReason
}

func (s *Server) passkeyRP() (rpID, origin string) {
	rpID, origin, _ = s.webauthnDefaults(&WebAuthnFactor{RPID: s.opt.PasskeyRPID, Origin: s.opt.PasskeyOrigin})
	return rpID, origin
}

// PasskeyRP returns the relying party id and the origin that a client must use for the passkey login.
func (s *Server) PasskeyRP() (rpID, origin string) { return s.passkeyRP() }

func (s *Server) newPasskeyTokenLocked(scope, userID string, ttl time.Duration) (string, *passkeyToken) {
	if s.passkeyTokens == nil {
		s.passkeyTokens = map[string]*passkeyToken{}
	}
	now := s.Now()
	t := &passkeyToken{scope: scope, userID: userID, challenge: randomBytes(32), issued: now, expires: now.Add(ttl)}
	if s.passkeyFaults.ExpiredToken {
		t.expires = now.Add(-time.Second)
	}
	name := randomString(48)
	s.passkeyTokens[name] = t
	return name, t
}

func (s *Server) passkeyTokenLocked(name, scope, userID string) (*passkeyToken, error) {
	t := s.passkeyTokens[name]
	if t == nil || t.scope != scope || t.userID != userID || !s.Now().Before(t.expires) {
		return nil, errors.New(passkeyTokenInvalid)
	}
	return t, nil
}

func (s *Server) passkeyRefuse(w http.ResponseWriter, reason, msg string) {
	s.passkeyReason = reason
	s.identityError(w, errCredentials, msg)
}

func (s *Server) handlePasskeyOptions(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passkeyFaults.SSOOnly {
		s.apiError(w, http.StatusBadRequest, "Passkey login is not available")
		return
	}
	token, t := s.newPasskeyTokenLocked(passkeyLoginScope, "", loginTokenTTL)
	rpID, _ := s.passkeyRP()
	options := obj{
		"challenge": b64url(t.challenge), "timeout": 60000, "rpId": rpID, "allowCredentials": []any{},
		"userVerification": "required", "extensions": nil,
	}
	if s.opt.WebAuthnOfficialShape || s.passkeyStyle() == PasskeyStyleOfficial {
		options["status"], options["errorMessage"] = "ok", ""
	}
	writeJSON(w, http.StatusOK, obj{"options": options, "token": token, "object": "webAuthnLoginAssertionOptions"})
}

type deviceResponse struct {
	id, rawID, typ string
	authData, sig  []byte
	clientDataJSON []byte
	userHandle     []byte
	attestation    []byte
}

func jsonString(m map[string]json.RawMessage, key string) (string, error) {
	var v string
	if raw, found := m[key]; !found || json.Unmarshal(raw, &v) != nil {
		return "", fmt.Errorf("field %s is missing or not a string", key)
	}
	return v, nil
}

func jsonBytes(m map[string]json.RawMessage, key string) ([]byte, error) {
	v, err := jsonString(m, key)
	if err != nil {
		return nil, err
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("field %s is not base64url without padding", key)
	}
	return b, nil
}

func jsonObject(m map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	var out map[string]json.RawMessage
	if raw, found := m[key]; !found || json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, fmt.Errorf("field %s is missing or not an object", key)
	}
	return out, nil
}

// clientDataKeys lists the accepted spellings of the client data field. Matching is exact, as in serde.
func (s *Server) clientDataKeys() []string {
	if s.passkeyStyle() == PasskeyStyleOfficial {
		return []string{"clientDataJSON"}
	}
	return []string{"clientDataJson", "clientDataJSON"}
}

func (s *Server) parseDeviceResponse(raw string, registration bool) (*deviceResponse, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &top); err != nil || top == nil {
		return nil, errors.New("deviceResponse is not a JSON object")
	}
	var d deviceResponse
	var err error
	if d.id, err = jsonString(top, "id"); err != nil {
		return nil, err
	}
	if d.rawID, err = jsonString(top, "rawId"); err != nil {
		return nil, err
	}
	if d.typ, err = jsonString(top, "type"); err != nil {
		return nil, err
	}
	resp, err := jsonObject(top, "response")
	if err != nil {
		return nil, err
	}
	for _, key := range s.clientDataKeys() {
		if _, found := resp[key]; found {
			if d.clientDataJSON, err = jsonBytes(resp, key); err != nil {
				return nil, err
			}
			break
		}
	}
	if d.clientDataJSON == nil {
		return nil, errors.New("the client data field is missing")
	}
	if registration {
		d.attestation, err = jsonBytes(resp, "attestationObject")
		return &d, err
	}
	if d.authData, err = jsonBytes(resp, "authenticatorData"); err != nil {
		return nil, err
	}
	if d.sig, err = jsonBytes(resp, "signature"); err != nil {
		return nil, err
	}
	if d.userHandle, err = jsonBytes(resp, "userHandle"); err != nil {
		return nil, err
	}
	return &d, nil
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func (s *Server) checkClientData(raw []byte, typ string, t *passkeyToken) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("clientDataJSON is not valid JSON: %w", err)
	}
	_, origin := s.passkeyRP()
	if s.passkeyFaults.WrongOrigin {
		origin += ".invalid"
	}
	switch {
	case cd.Type != typ:
		return fmt.Errorf("clientData type is %q", cd.Type)
	case !equalBytes([]byte(cd.Challenge), []byte(b64url(t.challenge))):
		return errors.New("challenge does not match")
	case cd.Origin != origin:
		return fmt.Errorf("origin %q is not %q", cd.Origin, origin)
	}
	return nil
}

func (s *Server) checkRPIDHash(authData []byte) error {
	rpID, _ := s.passkeyRP()
	want := sha256.Sum256([]byte(rpID))
	if len(authData) < 37 || !equalBytes(authData[:32], want[:]) {
		return errors.New("rpIdHash does not match the relying party")
	}
	return nil
}

func (s *Server) accountByHandleLocked(handle []byte) *Account {
	for _, a := range s.accounts {
		if a.id != "" && bytes.Equal(s.userHandleFor(a), handle) {
			return a
		}
	}
	return nil
}

func (a *Account) passkeyByCredential(id []byte) *Passkey {
	for _, p := range a.passkeys {
		if bytes.Equal(p.credID, id) {
			return p
		}
	}
	return nil
}

// assertPasskeyLocked checks a login assertion. Every defect gives one reason for LastPasskeyError.
func (s *Server) assertPasskeyLocked(tokenName, raw string) (*Account, *Passkey, error) {
	t, err := s.passkeyTokenLocked(tokenName, passkeyLoginScope, "")
	if err != nil {
		return nil, nil, err
	}
	d, err := s.parseDeviceResponse(raw, false)
	if err != nil {
		return nil, nil, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(d.rawID)
	if err != nil || d.typ != "public-key" || d.id != d.rawID {
		return nil, nil, errors.New("id, rawId or type is wrong")
	}
	a := s.accountByHandleLocked(d.userHandle)
	if a == nil {
		return nil, nil, errors.New("the user handle names no account")
	}
	p := a.passkeyByCredential(id)
	if p == nil {
		return nil, nil, errors.New("the credential is not registered for this account")
	}
	if err := s.checkClientData(d.clientDataJSON, "webauthn.get", t); err != nil {
		return nil, nil, err
	}
	if err := s.checkRPIDHash(d.authData); err != nil {
		return nil, nil, err
	}
	const flagUP, flagUV = 0x01, 0x04
	if d.authData[32]&flagUP == 0 || d.authData[32]&flagUV == 0 {
		return nil, nil, errors.New("the UP and UV flags must be set")
	}
	hash := sha256.Sum256(d.clientDataJSON)
	if err := p.verifySignature(d.authData, hash[:], d.sig); err != nil {
		return nil, nil, err
	}
	if err := s.useChallengeLocked(t, p); err != nil {
		return nil, nil, err
	}
	return a, p, nil
}

func (s *Server) useChallengeLocked(t *passkeyToken, p *Passkey) error {
	if t.used || s.passkeyFaults.Replay || t.issued.UnixMilli() <= p.lastIssuedMS {
		return errors.New("the challenge was used before")
	}
	t.used, p.lastIssuedMS = true, t.issued.UnixMilli()
	return nil
}

func (s *Server) grantPasskey(w http.ResponseWriter, r *http.Request, f formValues) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passkeyFaults.SSOOnly {
		s.identityError(w, errGeneric, "SSO sign-in is required")
		return
	}
	if !s.require(w, f, "client_id", "token", "deviceResponse", "scope", "device_identifier", "device_name", "device_type") {
		return
	}
	if sc := f.str("scope"); sc != "api offline_access" {
		s.identityError(w, errGeneric, fmt.Sprintf("Scope (%s) not supported", sc))
		return
	}
	a, p, err := s.assertPasskeyLocked(f.str("token"), f.str("deviceResponse"))
	if err != nil {
		reason := err.Error()
		if reason == passkeyTokenInvalid {
			s.passkeyReason = reason
			s.identityError(w, errGeneric, reason)
			return
		}
		s.passkeyRefuse(w, reason, invalidCredential)
		return
	}
	if r.Header.Get("Bitwarden-Client-Version") == "" {
		s.versionHeaderMissing(w)
		return
	}
	a.devices[f.str("device_identifier")] = true
	access, refresh := s.issueLocked(a, true)
	writeJSON(w, http.StatusOK, s.passkeyTokenBodyLocked(a, p, access, refresh))
}

func (s *Server) versionHeaderMissing(w http.ResponseWriter) {
	const msg = "No client version header found, required to prevent encryption errors. " +
		"Please confirm your client is supplying the header: \"Bitwarden-Client-Version\""
	s.passkeyReason = "version_header_missing"
	writeJSON(w, http.StatusBadRequest, obj{
		"error": "version_header_missing", "error_description": msg, "ErrorModel": obj{"Message": msg, "Object": "error"},
	})
}

// passkeyTokenBodyLocked is the normal token response with the decryption options of the passkey login.
func (s *Server) passkeyTokenBodyLocked(a *Account, p *Passkey, access, refresh string) obj {
	body := s.tokenBodyLocked(a, access, refresh, "api offline_access")
	if a.tokenTpl == nil && s.passkeyStyle() == PasskeyStyleVaultwarden {
		body["UserDecryptionOptions"] = obj{
			"hasMasterPassword": true, "object": "userDecryptionOptions",
			"masterPasswordUnlock": obj{
				"kdf": a.kdfJSON(), "masterKeyEncryptedUserKey": a.protectedKey,
				"masterKeyWrappedUserKey": a.protectedKey, "salt": a.email,
			},
		}
	}
	if p.prfEnabledLocked() {
		udo, _ := body["UserDecryptionOptions"].(obj)
		if udo == nil {
			udo = obj{}
			body["UserDecryptionOptions"] = udo
		}
		udo["WebAuthnPrfOption"] = p.loginPRFOption()
	}
	return body
}

func isRSACipherString(v string) bool {
	for _, p := range []string{"3.", "4.", "5.", "6."} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

func isSymmetricCipherString(v string) bool {
	return strings.HasPrefix(v, "2.") && strings.Count(v, "|") == 2
}

func checkPasskeyKeys(userKey, pubKey, privKey string) error {
	for _, c := range []struct {
		value, field string
		valid        bool
	}{
		{userKey, "EncryptedUserKey", userKey == "" || isRSACipherString(userKey)},
		{pubKey, "EncryptedPublicKey", pubKey == "" || isSymmetricCipherString(pubKey)},
		{privKey, "EncryptedPrivateKey", privKey == "" || isSymmetricCipherString(privKey)},
	} {
		if !c.valid || len(c.value) > 2000 {
			return fmt.Errorf("The field %s is not a valid encrypted string.", c.field)
		}
	}
	return nil
}
