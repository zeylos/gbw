package mockserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

type accessToken struct {
	acct    *Account
	expires time.Time
}

type refreshToken struct {
	acct *Account
}

type ssoCode struct {
	acct      *Account
	challenge string
}

// AddSSOCode registers an authorization code for the SSO login. The challenge is the S256 code
// challenge that the client sent in the browser URL. The server accepts the code one time.
func (s *Server) AddSSOCode(code string, a *Account, challenge string) {
	s.mu.Lock()
	s.sso[code] = &ssoCode{acct: a, challenge: challenge}
	s.mu.Unlock()
}

// ExpireAccessTokens makes all access tokens invalid. The refresh tokens stay valid.
func (s *Server) ExpireAccessTokens() {
	s.mu.Lock()
	s.access = map[string]*accessToken{}
	s.mu.Unlock()
}

// RevokeRefreshTokens makes all refresh tokens invalid.
func (s *Server) RevokeRefreshTokens() {
	s.mu.Lock()
	s.refresh = map[string]*refreshToken{}
	s.mu.Unlock()
}

func (s *Server) handlePrelogin(w http.ResponseWriter, r *http.Request) {
	var body obj
	if err := decodeJSONBody(r, &body); err != nil {
		rocketForm(w)
		return
	}
	email, ok := body["email"].(string)
	if !ok {
		if email, ok = body["Email"].(string); !ok {
			rocketForm(w)
			return
		}
	}
	email = lowerEmail(email)
	s.mu.Lock()
	a := s.byEmail[email]
	var kdf seed.KDF
	var tpl obj
	if a != nil {
		kdf, tpl = a.kdf, a.prelogin
	} else {
		kdf = unknownEmailKDF(email)
	}
	s.mu.Unlock()
	if tpl != nil {
		writeJSON(w, http.StatusOK, tpl)
		return
	}
	var mem, par any
	if kdf.Type == seed.KDFArgon2id {
		mem, par = kdf.Memory, kdf.Parallelism
	}
	if s.opt.PreloginPascalCase {
		writeJSON(w, http.StatusOK, obj{"Kdf": kdf.Type, "KdfIterations": kdf.Iterations, "KdfMemory": mem, "KdfParallelism": par})
		return
	}
	writeJSON(w, http.StatusOK, obj{
		"kdf": kdf.Type, "kdfIterations": kdf.Iterations, "kdfMemory": mem, "kdfParallelism": par,
		"kdfSettings": obj{"iterations": kdf.Iterations, "kdfType": kdf.Type, "memory": mem, "parallelism": par},
		"salt":        nil,
	})
}

// unknownEmailKDF answers like Vaultwarden: a stable choice from a list, so that a probe learns nothing.
func unknownEmailKDF(email string) seed.KDF {
	list := []seed.KDF{
		{Type: 0, Iterations: 600000}, {Type: 0, Iterations: 600000}, {Type: 0, Iterations: 100000},
		{Type: 0, Iterations: 5000}, {Type: 1, Iterations: 3, Memory: 64, Parallelism: 4},
		{Type: 1, Iterations: 6, Memory: 32, Parallelism: 4},
	}
	h := sha256.Sum256([]byte(email))
	return list[int(h[0])%len(list)]
}

func fakeJWT(sub string, exp time.Time) string {
	payload, _ := json.Marshal(obj{"nbf": time.Now().Unix(), "exp": exp.Unix(), "iss": "mockserver|login", "sub": sub, "jti": randomString(8)})
	return b64url([]byte(`{"typ":"JWT","alg":"RS256"}`)) + "." + b64url(payload) + "." + randomString(32)
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) issueLocked(a *Account, withRefresh bool) (access, refresh string) {
	exp := s.Now().Add(s.opt.AccessTokenTTL)
	access = fakeJWT(a.id, exp)
	s.access[access] = &accessToken{acct: a, expires: exp}
	if withRefresh {
		refresh = randomString(48)
		s.refresh[refresh] = &refreshToken{acct: a}
	}
	return access, refresh
}

func (s *Server) tokenBodyLocked(a *Account, access, refresh, scope string) obj {
	var body obj
	if a.tokenTpl != nil {
		body = obj{}
		for k, v := range a.tokenTpl {
			body[k] = v
		}
	} else {
		var mem, par any
		if a.kdf.Type == seed.KDFArgon2id {
			mem, par = a.kdf.Memory, a.kdf.Parallelism
		}
		kdf := obj{"Iterations": a.kdf.Iterations, "KdfType": a.kdf.Type, "Memory": mem, "Parallelism": par}
		body = obj{
			"Kdf": a.kdf.Type, "KdfIterations": a.kdf.Iterations, "KdfMemory": mem, "KdfParallelism": par,
			"ForcePasswordReset": false, "MasterPasswordPolicy": obj{"Object": "masterPasswordPolicy"},
			"PrivateKey": a.keys.EncryptedPrivate, "Key": a.protectedKey,
			"AccountKeys": obj{
				"Object": "privateKeys",
				"publicKeyEncryptionKeyPair": obj{
					"Object": "publicKeyEncryptionKeyPair", "publicKey": a.keys.PublicB64,
					"wrappedPrivateKey": a.keys.EncryptedPrivate,
				},
			},
			"UserDecryptionOptions": obj{
				"HasMasterPassword": true, "Object": "userDecryptionOptions",
				"MasterPasswordUnlock": obj{
					"Kdf": kdf, "MasterKeyEncryptedUserKey": a.protectedKey,
					"MasterKeyWrappedUserKey": a.protectedKey, "Salt": a.email,
				},
			},
		}
	}
	body["access_token"] = access
	body["expires_in"] = int(s.opt.AccessTokenTTL.Seconds())
	body["token_type"] = "Bearer"
	body["scope"] = scope
	if refresh != "" {
		body["refresh_token"] = refresh
	} else {
		delete(body, "refresh_token")
	}
	return body
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "x-www-form-urlencoded") || r.ParseForm() != nil {
		rocketForm(w)
		return
	}
	f := parseForm(r.PostForm)
	grant, ok := f.get("grant_type")
	if !ok {
		rocketForm(w)
		return
	}
	switch grant {
	case "refresh_token":
		s.grantRefresh(w, f)
	case "password":
		s.grantPassword(w, r, f)
	case "client_credentials":
		s.grantAPIKey(w, r, f)
	case "authorization_code":
		s.grantSSO(w, r, f)
	case "webauthn":
		s.grantPasskey(w, r, f)
	default:
		s.identityError(w, errGeneric, fmt.Sprintf("Invalid type %s", strconv.Quote(grant)))
	}
}

// require checks that the form has the fields, in the order of Vaultwarden.
func (s *Server) require(w http.ResponseWriter, f formValues, names ...string) bool {
	for _, n := range names {
		if _, ok := f.get(n); !ok {
			label := n
			if n == "code_verifier" {
				label = "code verifier"
			}
			s.identityError(w, errGeneric, label+" cannot be blank")
			return false
		}
	}
	return true
}

func (s *Server) badCredentials(w http.ResponseWriter) {
	msg := "Username or password is incorrect. Try again"
	if s.opt.Flavor == Official {
		msg += "."
	}
	s.identityError(w, errCredentials, msg)
}

func (s *Server) grantRefresh(w http.ResponseWriter, f formValues) {
	if !s.require(w, f, "refresh_token") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := s.refresh[f.str("refresh_token")]
	if rt == nil {
		writeJSON(w, http.StatusBadRequest, obj{"error": "invalid_grant"})
		return
	}
	delete(s.refresh, f.str("refresh_token"))
	access, refresh := s.issueLocked(rt.acct, true)
	writeJSON(w, http.StatusOK, obj{
		"refresh_token": refresh, "access_token": access, "expires_in": int(s.opt.AccessTokenTTL.Seconds()),
		"token_type": "Bearer", "scope": "api offline_access",
	})
}

func (s *Server) grantPassword(w http.ResponseWriter, r *http.Request, f formValues) {
	if !s.require(w, f, "client_id", "password", "scope", "username", "device_identifier", "device_name", "device_type") {
		return
	}
	if sc := f.str("scope"); sc != "api offline_access" {
		s.identityError(w, errGeneric, fmt.Sprintf("Scope (%s) not supported", sc))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.byEmail[lowerEmail(f.str("username"))]
	if a == nil {
		s.badCredentials(w)
		return
	}
	if subtle.ConstantTimeCompare([]byte(f.str("password")), []byte(a.passwordHash)) != 1 {
		s.badCredentials(w)
		return
	}
	s.finishLoginLocked(w, r, a, f, true)
}

// finishLoginLocked runs the two-factor check and writes the token response.
func (s *Server) finishLoginLocked(w http.ResponseWriter, r *http.Request, a *Account, f formValues, refresh bool) {
	if !s.twoFactorAuthLocked(w, r, a, f) {
		return
	}
	a.devices[f.str("device_identifier")] = true
	access, rt := s.issueLocked(a, refresh)
	writeJSON(w, http.StatusOK, s.tokenBodyLocked(a, access, rt, "api offline_access"))
}

func (s *Server) grantAPIKey(w http.ResponseWriter, r *http.Request, f formValues) {
	if !s.require(w, f, "client_id", "client_secret", "scope") {
		return
	}
	if f.str("scope") != "api" {
		s.identityError(w, errGeneric, "Scope not supported")
		return
	}
	if !s.require(w, f, "device_identifier", "device_name", "device_type") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	invalid := func(msg string) {
		if s.opt.Flavor == Official {
			writeJSON(w, http.StatusBadRequest, obj{
				"error": "invalid_client", "error_description": "client_id or client_secret is incorrect. Try again.",
				"ErrorModel": obj{"Message": "client_id or client_secret is incorrect. Try again.", "Object": "error"},
			})
			return
		}
		s.identityError(w, errGeneric, msg)
	}
	id, ok := strings.CutPrefix(f.str("client_id"), "user.")
	if !ok {
		invalid("Malformed client_id")
		return
	}
	var a *Account
	for _, c := range s.accounts {
		if c.id == id {
			a = c
		}
	}
	if a == nil {
		invalid("Invalid client_id")
		return
	}
	if subtle.ConstantTimeCompare([]byte(f.str("client_secret")), []byte(a.apiSecret)) != 1 {
		invalid("Incorrect client_secret")
		return
	}
	a.devices[f.str("device_identifier")] = true
	access, _ := s.issueLocked(a, false)
	writeJSON(w, http.StatusOK, s.tokenBodyLocked(a, access, "", "api"))
}

func (s *Server) grantSSO(w http.ResponseWriter, r *http.Request, f formValues) {
	if !s.require(w, f, "client_id", "code", "code_verifier", "device_identifier", "device_name", "device_type") {
		return
	}
	if sc := f.str("scope"); sc != "api offline_access" {
		msg := "Missing scope"
		if _, ok := f.get("scope"); ok {
			msg = fmt.Sprintf("Scope (%s) not supported", sc)
		}
		s.identityError(w, errGeneric, msg)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.sso[f.str("code")]
	if c == nil {
		s.identityError(w, errGeneric, "Invalid code cannot retrieve sso auth")
		return
	}
	sum := sha256.Sum256([]byte(f.str("code_verifier")))
	if subtle.ConstantTimeCompare([]byte(b64url(sum[:])), []byte(c.challenge)) != 1 {
		s.identityError(w, errGeneric, "PKCE client challenge failed")
		return
	}
	// The code stays valid after a 2FA challenge, because the client repeats the exchange.
	if !s.twoFactorAuthLocked(w, r, c.acct, f) {
		return
	}
	delete(s.sso, f.str("code"))
	c.acct.devices[f.str("device_identifier")] = true
	access, rt := s.issueLocked(c.acct, true)
	writeJSON(w, http.StatusOK, s.tokenBodyLocked(c.acct, access, rt, "api offline_access"))
}
