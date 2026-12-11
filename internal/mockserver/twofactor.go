package mockserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // TOTP uses HMAC-SHA1 (RFC 6238).
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Provider ids of the two-factor methods.
const (
	ProviderAuthenticator = 0
	ProviderEmail         = 1
	ProviderYubiKey       = 3
	ProviderWebAuthn      = 7
)

// TwoFactor configures the second factors of an account. Each set field enables one provider.
type TwoFactor struct {
	// TOTPSecret is a base32 secret: provider 0.
	TOTPSecret string
	// EmailAddress enables the email provider (1). The server "sends" the code to Account.EmailCode.
	EmailAddress string
	// YubiKeyOTP is the one OTP string (44 characters) that the server accepts: provider 3.
	YubiKeyOTP string
	// WebAuthn enables provider 7.
	WebAuthn *WebAuthnFactor
	// SSOEmail2faSessionToken is added to the two-factor challenge when it is not empty.
	SSOEmail2faSessionToken string
}

// WebAuthnFactor configures the WebAuthn provider of an account.
type WebAuthnFactor struct {
	// CredentialIDs are the ids of the registered credentials.
	CredentialIDs [][]byte
	// RPID defaults to the host name of the server URL, or to "localhost" when the server listens on an IP address.
	RPID string
	// Origin defaults to the origin of the server URL, with the host "localhost" when the server URL has an IP host.
	Origin string
	// AppID defaults to Origin + "/app-id.json".
	AppID string
	// Verifier replaces the default verifier.
	Verifier WebAuthnVerifier
	// VerifySignature checks the assertion signature in the default verifier. Nil accepts any signature.
	VerifySignature func(credentialID, authenticatorData, clientDataHash, signature []byte) error
}

func (t TwoFactor) enabled() bool { return len(t.providers()) > 0 }

func (t TwoFactor) providers() []int {
	var ids []int
	if t.TOTPSecret != "" {
		ids = append(ids, ProviderAuthenticator)
	}
	if t.EmailAddress != "" {
		ids = append(ids, ProviderEmail)
	}
	if t.YubiKeyOTP != "" {
		ids = append(ids, ProviderYubiKey)
	}
	if t.WebAuthn != nil {
		ids = append(ids, ProviderWebAuthn)
	}
	return ids
}

// TOTPCode computes the 6 digit code of RFC 6238 (SHA-1, 30 s) for a base32 secret.
func TOTPCode(secret string, at time.Time) string {
	key, err := decodeBase32(secret)
	if err != nil {
		return ""
	}
	return totp(key, at.Unix())
}

func decodeBase32(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.NewReplacer(" ", "", "=", "").Replace(secret))
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

func totp(key []byte, unix int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000)
}

// EmailCode is the last code that the server "sent" to the account.
func (a *Account) EmailCode() string {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	return a.emailCode.code
}

// EmailSends is the number of codes that the server "sent".
func (a *Account) EmailSends() int {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	return a.emailCode.sends
}

// WebAuthnChallenge is the challenge of the last WebAuthn login challenge, or nil.
func (a *Account) WebAuthnChallenge() []byte {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	return append([]byte(nil), a.challenge...)
}

func (s *Server) sendEmailCodeLocked(a *Account) {
	var b [4]byte
	_, _ = rand.Read(b[:])
	a.emailCode = emailState{
		code: fmt.Sprintf("%06d", binary.BigEndian.Uint32(b[:])%1000000), sentAt: s.Now().Unix(),
		sends: a.emailCode.sends + 1,
	}
}

func obscureEmail(email string) string {
	i := strings.LastIndex(email, "@")
	if i < 0 {
		return strings.Repeat("*", len([]rune(email)))
	}
	name, domain := []rune(email[:i]), email[i+1:]
	keep := 0
	if len(name) > 3 {
		keep = 2
	}
	return string(name[:keep]) + strings.Repeat("*", len(name)-keep) + "@" + domain
}

// WebAuthnOrigin returns the default relying party id and origin of the WebAuthn challenge. A client must use this
// origin as webauthn_origin when the server URL has an IP host.
func (s *Server) WebAuthnOrigin() (rpID, origin string) {
	rpID, origin, _ = s.webauthnDefaults(&WebAuthnFactor{})
	return rpID, origin
}

func (s *Server) webauthnDefaults(f *WebAuthnFactor) (rpID, origin, appID string) {
	u, _ := url.Parse(s.hs.URL)
	rpID, origin, appID = f.RPID, f.Origin, f.AppID
	host := u.Host
	if net.ParseIP(u.Hostname()) != nil {
		// A relying party id is never an IP address (Vaultwarden gives none, browsers refuse it).
		host = net.JoinHostPort("localhost", u.Port())
	}
	if rpID == "" {
		rpID = strings.Split(host, ":")[0]
	}
	if origin == "" {
		origin = u.Scheme + "://" + host
	}
	if appID == "" {
		appID = origin + "/app-id.json"
	}
	return rpID, origin, appID
}

// webauthnOptions builds the assertion options that go in TwoFactorProviders2["7"].
func (s *Server) webauthnOptions(challenge []byte, f *WebAuthnFactor) obj {
	rpID, _, appID := s.webauthnDefaults(f)
	allow := []any{}
	for _, id := range f.CredentialIDs {
		allow = append(allow, obj{"type": "public-key", "id": b64url(id)})
	}
	o := obj{
		"challenge": b64url(challenge), "timeout": 60000, "rpId": rpID, "allowCredentials": allow,
		"userVerification": "discouraged", "extensions": obj{"appid": appID},
	}
	if s.opt.WebAuthnOfficialShape {
		o["status"], o["errorMessage"] = "ok", ""
	}
	return o
}

// twoFactorBodyLocked builds the answer of a login that needs a second factor.
func (s *Server) twoFactorBodyLocked(a *Account, ids []int) obj {
	provs := []string{}
	p2 := obj{}
	for _, id := range ids {
		k := strconv.Itoa(id)
		provs = append(provs, k)
		p2[k] = nil
		switch id {
		case ProviderEmail:
			p2[k] = obj{"Email": obscureEmail(a.tf.EmailAddress)}
		case ProviderYubiKey:
			p2[k] = obj{"Nfc": false}
		case ProviderWebAuthn:
			a.challenge = randomBytes(32)
			p2[k] = s.webauthnOptions(a.challenge, a.tf.WebAuthn)
		}
	}
	body := obj{
		"error": "invalid_grant", "error_description": "Two factor required.",
		"TwoFactorProviders": provs, "TwoFactorProviders2": p2,
		"MasterPasswordPolicy": obj{"Object": "masterPasswordPolicy"},
	}
	if s.opt.Flavor == Official {
		body["ErrorModel"] = obj{"Message": "Two factor required.", "Object": "error"}
	}
	if a.tf.SSOEmail2faSessionToken != "" {
		body["SsoEmail2faSessionToken"] = a.tf.SSOEmail2faSessionToken
	}
	return body
}

// TwoFactorChallenge returns the body of a "two factor required" answer for the account.
func (s *Server) TwoFactorChallenge(a *Account) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.twoFactorBodyLocked(a, a.tf.providers())
}

func (s *Server) challengeLocked(w http.ResponseWriter, a *Account, ids []int) {
	if s.opt.Flavor == Official {
		for _, id := range ids {
			if id == ProviderEmail {
				s.sendEmailCodeLocked(a)
			}
		}
	}
	writeJSON(w, http.StatusBadRequest, s.twoFactorBodyLocked(a, ids))
}

func (s *Server) twoFactorFail(w http.ResponseWriter, msg string) {
	if s.opt.Flavor == Official {
		msg = "Two-step token is invalid. Try again."
	}
	s.identityError(w, errCredentials, msg)
}

// twoFactorAuthLocked checks the second factor. It writes the answer and returns false when the login must stop.
func (s *Server) twoFactorAuthLocked(w http.ResponseWriter, r *http.Request, a *Account, f formValues) bool {
	ids := a.tf.providers()
	if len(ids) == 0 {
		return true
	}
	a.incomplete[f.str("device_identifier")] = true
	selected := ids[0]
	if v, ok := f.get("two_factor_provider"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			rocketForm(w)
			return false
		}
		selected = n
	}
	listed := false
	for _, id := range ids {
		listed = listed || id == selected
	}
	if !listed {
		s.challengeLocked(w, a, ids)
		return false
	}
	token := strings.TrimSpace(f.str("two_factor_token"))
	if token == "" {
		s.challengeLocked(w, a, ids)
		return false
	}
	ip := clientIP(r)
	now := s.Now().UTC()
	var err error
	switch selected {
	case ProviderAuthenticator:
		err = s.checkTOTPLocked(a, token, now, ip)
	case ProviderEmail:
		err = s.checkEmailLocked(a, token, now, ip)
	case ProviderYubiKey:
		err = checkYubiKey(a.tf.YubiKeyOTP, token)
	case ProviderWebAuthn:
		err = s.checkWebAuthnLocked(a, token)
	}
	if err != nil {
		s.twoFactorFail(w, err.Error())
		return false
	}
	delete(a.incomplete, f.str("device_identifier"))
	return true
}

func (s *Server) checkTOTPLocked(a *Account, code string, now time.Time, ip string) error {
	for _, c := range code {
		if !unicode.IsNumber(c) {
			return errors.New("TOTP code is not a number")
		}
	}
	key, err := decodeBase32(a.tf.TOTPSecret)
	if err != nil {
		return errors.New("Invalid TOTP secret")
	}
	bad := fmt.Errorf("Invalid TOTP code! Server time: %s IP: %s", now.Format("2006-01-02 15:04:05 UTC"), ip)
	ts := now.Unix()
	for step := int64(-1); step <= 1; step++ {
		gen := totp(key, ts+step*30)
		if subtle.ConstantTimeCompare([]byte(gen), []byte(code)) != 1 {
			continue
		}
		cur := ts/30 + step
		if cur <= a.totpLast {
			return bad
		}
		a.totpLast = cur
		return nil
	}
	return bad
}

func (s *Server) checkEmailLocked(a *Account, token string, now time.Time, ip string) error {
	e := &a.emailCode
	if e.code == "" {
		return fmt.Errorf("No token available! IP: %s", ip)
	}
	if subtle.ConstantTimeCompare([]byte(e.code), []byte(token)) != 1 {
		e.attempts++
		if e.attempts >= 3 {
			e.code = ""
		}
		return fmt.Errorf("Token is invalid! IP: %s", ip)
	}
	sent := time.Unix(e.sentAt, 0)
	e.code = ""
	if sent.Add(600 * time.Second).Before(now) {
		return errors.New("Token has expired")
	}
	return nil
}

func checkYubiKey(want, got string) error {
	if len(got) != 44 {
		return errors.New("Invalid Yubikey OTP length")
	}
	if len(want) < 12 || got[:12] != want[:12] {
		return errors.New("Given Yubikey is not registered")
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		return errors.New("Failed to verify Yubikey against OTP server")
	}
	return nil
}

func (s *Server) checkWebAuthnLocked(a *Account, token string) error {
	ch := a.challenge
	a.challenge = nil
	if ch == nil {
		return errors.New("Can't recover login challenge")
	}
	v := a.tf.WebAuthn.Verifier
	if v == nil {
		rp, origin, appID := s.webauthnDefaults(a.tf.WebAuthn)
		v = NewWebAuthnVerifier(rp, appID, origin, a.tf.WebAuthn.CredentialIDs, a.tf.WebAuthn.VerifySignature)
	}
	if err := v(ch, []byte(token)); err != nil {
		return fmt.Errorf("Webauthn error: %w", err)
	}
	return nil
}

func (s *Server) handleSendEmailLogin(w http.ResponseWriter, r *http.Request) {
	var b obj
	if err := decodeJSONBody(r, &b); err != nil {
		rocketForm(w)
		return
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := b[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	email, hash, dev := str("email", "Email"), str("masterPasswordHash", "MasterPasswordHash"), str("deviceIdentifier", "DeviceIdentifier")
	s.mu.Lock()
	defer s.mu.Unlock()
	denied := "Username or password is incorrect. Try again"
	var a *Account
	switch {
	case email != "":
		a = s.byEmail[lowerEmail(email)]
		switch {
		case a == nil:
			s.apiError(w, http.StatusBadRequest, denied)
			return
		case hash != "":
			if subtle.ConstantTimeCompare([]byte(hash), []byte(a.passwordHash)) != 1 {
				s.apiError(w, http.StatusBadRequest, denied)
				return
			}
		case dev != "":
			if !a.incomplete[dev] {
				s.apiError(w, http.StatusBadRequest, denied)
				return
			}
		default:
			s.apiError(w, http.StatusBadRequest, "No password hash has been submitted.")
			return
		}
	case dev != "":
		for _, c := range s.accounts {
			if c.incomplete[dev] {
				a = c
			}
		}
		if a == nil {
			s.apiError(w, http.StatusBadRequest, denied)
			return
		}
	default:
		s.apiError(w, http.StatusBadRequest, "No device identifier has been submitted.")
		return
	}
	if a.tf.EmailAddress == "" {
		s.apiError(w, http.StatusBadRequest, "Two factor not found")
		return
	}
	s.sendEmailCodeLocked(a)
	w.WriteHeader(http.StatusOK)
}

// WebAuthnVerifier checks the twoFactorToken of a WebAuthn login against the challenge that the server issued.
type WebAuthnVerifier func(challenge []byte, tokenJSON []byte) error

// NewWebAuthnVerifier returns the default verifier. It checks the exact field names of the token, the wire format,
// the rpIdHash (of appID when extensions.appid is true, else of rpID), the user presence flag, the clientData type,
// the challenge and the origin. The signature check is delegated to verifySig, which can be nil.
func NewWebAuthnVerifier(rpID, appID, origin string, credentialIDs [][]byte, verifySig func(credentialID, authenticatorData, clientDataHash, signature []byte) error) WebAuthnVerifier {
	return func(challenge, tokenJSON []byte) error {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(tokenJSON, &top); err != nil {
			return fmt.Errorf("token is not valid JSON: %w", err)
		}
		field := func(m map[string]json.RawMessage, path, name string, aliases ...string) (json.RawMessage, error) {
			for _, n := range append([]string{name}, aliases...) {
				if v, ok := m[n]; ok {
					return v, nil
				}
			}
			return nil, fmt.Errorf("token field %s%s is missing", path, name)
		}
		str := func(m map[string]json.RawMessage, path, name string, aliases ...string) (string, error) {
			raw, err := field(m, path, name, aliases...)
			if err != nil {
				return "", err
			}
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return "", fmt.Errorf("token field %s%s is not a string", path, name)
			}
			return v, nil
		}
		var t struct{ ID, RawID, Type string }
		var err error
		if t.ID, err = str(top, "", "id"); err != nil {
			return err
		}
		if t.RawID, err = str(top, "", "rawId"); err != nil {
			return err
		}
		if t.Type, err = str(top, "", "type"); err != nil {
			return err
		}
		extRaw, err := field(top, "", "extensions")
		if err != nil {
			return err
		}
		var ext map[string]json.RawMessage
		if err := json.Unmarshal(extRaw, &ext); err != nil {
			return errors.New("token field extensions is not an object")
		}
		useAppID := false
		if raw, ok := ext["appid"]; ok {
			if err := json.Unmarshal(raw, &useAppID); err != nil {
				return errors.New("token field extensions.appid is not a boolean")
			}
		}
		respRaw, err := field(top, "", "response")
		if err != nil {
			return err
		}
		var resp map[string]json.RawMessage
		if err := json.Unmarshal(respRaw, &resp); err != nil {
			return errors.New("token field response is not an object")
		}
		var rAuth, rCDJ, rSig string
		if rAuth, err = str(resp, "response.", "authenticatorData"); err != nil {
			return err
		}
		if rCDJ, err = str(resp, "response.", "clientDataJson", "clientDataJSON"); err != nil {
			return err
		}
		if rSig, err = str(resp, "response.", "signature"); err != nil {
			return err
		}
		if t.Type != "public-key" {
			return fmt.Errorf("token type is %q", t.Type)
		}
		dec := func(name, v string) ([]byte, error) {
			if v == "" {
				return nil, fmt.Errorf("%s is missing", name)
			}
			b, err := base64.RawURLEncoding.Strict().DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("%s is not base64url without padding", name)
			}
			return b, nil
		}
		id, err := dec("id", t.ID)
		if err != nil {
			return err
		}
		raw, err := dec("rawId", t.RawID)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(id, raw) != 1 {
			return errors.New("id and rawId differ")
		}
		if len(credentialIDs) > 0 {
			known := false
			for _, c := range credentialIDs {
				known = known || subtle.ConstantTimeCompare(c, id) == 1
			}
			if !known {
				return errors.New("credential is not registered")
			}
		}
		authData, err := dec("authenticatorData", rAuth)
		if err != nil {
			return err
		}
		cdj, err := dec("clientDataJson", rCDJ)
		if err != nil {
			return err
		}
		sig, err := dec("signature", rSig)
		if err != nil {
			return err
		}
		if len(authData) < 37 {
			return errors.New("authenticatorData is too short")
		}
		hashed := rpID
		if useAppID {
			hashed = appID
		}
		want := sha256.Sum256([]byte(hashed))
		if subtle.ConstantTimeCompare(authData[:32], want[:]) != 1 {
			return errors.New("rpIdHash does not match the relying party")
		}
		if authData[32]&0x01 == 0 {
			return errors.New("user presence flag is not set")
		}
		var cd struct {
			Type      string `json:"type"`
			Challenge string `json:"challenge"`
			Origin    string `json:"origin"`
		}
		if err := json.Unmarshal(cdj, &cd); err != nil {
			return fmt.Errorf("clientDataJSON is not valid JSON: %w", err)
		}
		if cd.Type != "webauthn.get" {
			return fmt.Errorf("clientData type is %q", cd.Type)
		}
		if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(b64url(challenge))) != 1 {
			return errors.New("challenge does not match")
		}
		if cd.Origin != origin {
			return fmt.Errorf("origin %q is not %q", cd.Origin, origin)
		}
		if verifySig != nil {
			hash := sha256.Sum256(cdj)
			return verifySig(id, authData, hash[:], sig)
		}
		return nil
	}
}
