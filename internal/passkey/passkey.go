package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/twofactor"
)

// PRFRequest is one assertion with the hmac-secret extension.
type PRFRequest struct {
	RPID           string
	ClientDataHash [32]byte
	// AllowCredentials is empty for a login (the key picks a discoverable credential) and holds the stored
	// credential ids for an unlock.
	AllowCredentials [][]byte
	// Salt is the hmac-secret salt: the device must use it as it is, with no further hashing.
	Salt [32]byte
	// Login is true for a login: the device must pick the credential of the profile account, and the
	// assertion must carry the user handle.
	Login bool
	// Email is the profile email. The device uses it to pick among several passkeys of one site.
	Email string
	// Timeout is the longest time for the whole operation, including the PIN dialogue and the touch.
	Timeout time.Duration
}

// PRFResult is the answer of the device. The device must always set PRF to the 32-byte output of the first salt,
// and sets UserHandle for a login. The caller destroys PRF.
type PRFResult struct {
	CredentialID, AuthenticatorData, Signature, UserHandle []byte
	PRF                                                    *locked.Buffer
}

// PRFAsserter is the device behind the passkey flows. The flows never call AssertPRF before they have checked the
// request. AssertPRF must require user verification (the PIN), because the key gives another secret without it.
type PRFAsserter interface {
	AssertPRF(ctx context.Context, req PRFRequest) (PRFResult, error)
}

// API is the part of *api.Client that Login uses.
type API interface {
	PasskeyAssertionOptions(ctx context.Context) (*api.PasskeyOptions, error)
	LoginPasskey(ctx context.Context, g api.PasskeyGrant) (*api.PasskeyTokens, error)
}

// Errors of the flows. An rpId or appid that does not fit the origin wraps twofactor.ErrRPIDMismatch.
var (
	// ErrServerNoPasskey means that the server has no passkey login (for example Vaultwarden 1.37.5).
	ErrServerNoPasskey = errors.New("the server does not support passkey login")
	// ErrPRFNotEnabled means that the server sent no PRF key set for the passkey.
	ErrPRFNotEnabled = errors.New(`the passkey has no vault encryption: in the web vault, turn on "Use for vault encryption" for this passkey`)
	// ErrInvalidOptions means that the assertion options of the server are not acceptable.
	ErrInvalidOptions = errors.New("the passkey options of the server are not acceptable")
	// ErrBadAssertion means that the device answer is incomplete or does not fit the request.
	ErrBadAssertion = errors.New("the security key gave an invalid answer")
	// ErrCredentialMismatch means that the credential of the answer is not the one of the key set.
	ErrCredentialMismatch = errors.New("the passkey of the security key does not match the key set")
	// ErrNoPRF means that the device gave no secret.
	ErrNoPRF = errors.New("the security key gave no PRF secret")
	// ErrNoOptions means that the local db has no passkey key set.
	ErrNoOptions = errors.New("the local database has no passkey key set")
)

const (
	maxCredentialID = 1023
	maxUserHandle   = 64
	minAuthData     = 37
	flagUP, flagUV  = 0x01, 0x04
)

// Session is the result of a passkey login. It has no master password data: no protected key and no KDF.
type Session struct {
	AccessToken  string
	RefreshToken string
	RPID         string
	// PRFOptions holds the option of the passkey that was used.
	PRFOptions []db.PRFOption
	// UserKey is the user key of the vault. The holder of the session owns it and must destroy it.
	UserKey keys.Keys
}

// ApplyTo stores the login data in d and clears the MAC, which the next Seal sets again. It clears the
// protected key and the KDF of d.
func (s *Session) ApplyTo(d *db.DB) {
	at, rt := s.AccessToken, s.RefreshToken
	d.AccessToken, d.RefreshToken = &at, &rt
	d.UnlockMethod, d.RPID = db.UnlockMethodPasskey, s.RPID
	d.PRFOptions = append([]db.PRFOption(nil), s.PRFOptions...)
	d.ProtectedKey, d.KDF = nil, nil
	d.MAC = ""
}

// NewDB returns a new passkey db with the login data of the session.
func NewDB(s *Session) *db.DB {
	d := db.New()
	s.ApplyTo(d)
	return d
}

// Deps are the collaborators of Login.
type Deps struct {
	API      API
	Asserter PRFAsserter
	// Origin is the web vault origin of the profile (config WebAuthnOrigin).
	Origin string
}

func originHost(origin string) (norm, host string, err error) {
	norm, err = twofactor.NormalizeOrigin(origin)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(norm)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", twofactor.ErrInvalidOrigin, err)
	}
	return norm, strings.ToLower(u.Hostname()), nil
}

func checkRPID(rpID, origin, host string) error {
	if !twofactor.RPIDMatches(rpID, host) {
		return fmt.Errorf("%w: rpId %q, origin %q", twofactor.ErrRPIDMismatch, api.SanitizeMessage(rpID), origin)
	}
	return nil
}

// checkOptions validates the options of the server before any device I/O. It returns the origin and the timeout.
func checkOptions(o *api.PasskeyOptions, originText string) (origin string, timeout time.Duration, err error) {
	origin, host, err := originHost(originText)
	if err != nil {
		return "", 0, err
	}
	if err := checkRPID(o.RPID, origin, host); err != nil {
		return "", 0, err
	}
	switch {
	case o.AppID:
		return "", 0, fmt.Errorf("%w (%w): the options carry an appid", twofactor.ErrRPIDMismatch, twofactor.ErrAppIDMismatch)
	case len(o.AllowCredentials) > 0:
		return "", 0, fmt.Errorf("%w: a login must not name credentials", ErrInvalidOptions)
	case len(o.Challenge) < twofactor.MinChallenge || len(o.Challenge) > twofactor.MaxChallenge:
		return "", 0, fmt.Errorf("%w: the challenge must have %d to %d bytes", ErrInvalidOptions, twofactor.MinChallenge, twofactor.MaxChallenge)
	}
	timeout = twofactor.DefaultTimeout
	if o.Timeout > 0 {
		timeout = min(max(o.Timeout, twofactor.MinTimeout), twofactor.MaxTimeout)
	}
	return origin, timeout, nil
}

func b64urlEqual(text string, raw []byte) bool {
	dec, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(text, "="))
	return err == nil && bytes.Equal(dec, raw)
}

// checkResult checks the common parts of a device answer. It does not destroy res.PRF.
func checkResult(res PRFResult, rpID string) error {
	switch {
	case len(res.CredentialID) == 0 || len(res.CredentialID) > maxCredentialID:
		return fmt.Errorf("%w: no valid credential id", ErrBadAssertion)
	case len(res.AuthenticatorData) < minAuthData:
		return fmt.Errorf("%w: authenticator data is too short", ErrBadAssertion)
	case res.PRF == nil:
		return ErrNoPRF
	case res.PRF.Len() != PRFLen:
		return ErrPRFLength
	}
	h := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(res.AuthenticatorData[:32], h[:]) {
		return fmt.Errorf("%w: the rpId hash does not match", ErrBadAssertion)
	}
	if f := res.AuthenticatorData[32]; f&flagUP == 0 || f&flagUV == 0 {
		return fmt.Errorf("%w: the key did not verify the user", ErrBadAssertion)
	}
	return nil
}

func serverLacksPasskey(err error) error {
	var rf *api.ErrRequestFailed
	if errors.As(err, &rf) {
		switch rf.Status {
		case 400, 404, 405, 501:
			return fmt.Errorf("%w: %w", ErrServerNoPasskey, err)
		}
	}
	return err
}

// Login runs the passkey login: options, assertion with the PRF, the webauthn grant, and the key chain. email is
// the profile email, for the choice among several passkeys on one security key. A failure leaves nothing to clean.
func Login(ctx context.Context, d Deps, email string) (*Session, error) {
	opts, err := d.API.PasskeyAssertionOptions(ctx)
	if err != nil {
		return nil, serverLacksPasskey(err)
	}
	origin, timeout, err := checkOptions(opts, d.Origin)
	if err != nil {
		return nil, err
	}
	if d.Asserter == nil {
		return nil, errors.New("passkey: no security key support in this build")
	}
	cdj := twofactor.BuildClientDataJSON(opts.Challenge, origin)
	req := PRFRequest{RPID: opts.RPID, ClientDataHash: sha256.Sum256(cdj), Salt: Salt(), Login: true, Email: email, Timeout: timeout}
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := d.Asserter.AssertPRF(actx, req)
	defer res.PRF.Destroy()
	if err != nil {
		return nil, err
	}
	if err := checkResult(res, opts.RPID); err != nil {
		return nil, err
	}
	if len(res.Signature) == 0 {
		return nil, fmt.Errorf("%w: no signature", ErrBadAssertion)
	}
	if len(res.UserHandle) == 0 || len(res.UserHandle) > maxUserHandle {
		return nil, fmt.Errorf("%w: no valid user handle", ErrBadAssertion)
	}
	tok, err := d.API.LoginPasskey(ctx, api.PasskeyGrant{Token: opts.Token, CredentialID: res.CredentialID,
		AuthenticatorData: res.AuthenticatorData, Signature: res.Signature, ClientDataJSON: cdj, UserHandle: res.UserHandle})
	if err != nil {
		return nil, err
	}
	if tok.PRFOption == nil {
		return nil, ErrPRFNotEnabled
	}
	if !b64urlEqual(tok.PRFOption.CredentialID, res.CredentialID) {
		return nil, ErrCredentialMismatch
	}
	uk, err := DeriveUserKey(res.PRF, *tok.PRFOption)
	if err != nil {
		return nil, err
	}
	return &Session{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, RPID: opts.RPID,
		PRFOptions: []db.PRFOption{*tok.PRFOption}, UserKey: uk}, nil
}

// Unlock opens the user key with the security key. It makes no server call. The stored rp id must fit the origin
// again, so that a changed db cannot ask the key for another site. The caller owns the returned key and must
// check it against the db (the MAC of the db, or keys.Vault.SameUserKey).
func Unlock(ctx context.Context, a PRFAsserter, store *db.DB, originText string) (keys.Keys, error) {
	if store == nil || !store.Passkey() || len(store.PRFOptions) == 0 {
		return keys.Keys{}, ErrNoOptions
	}
	if len(store.PRFOptions) > db.MaxPRFOptions {
		return keys.Keys{}, fmt.Errorf("%w: too many key sets", ErrKeySet)
	}
	origin, host, err := originHost(originText)
	if err != nil {
		return keys.Keys{}, err
	}
	if err := checkRPID(store.RPID, origin, host); err != nil {
		return keys.Keys{}, err
	}
	if a == nil {
		return keys.Keys{}, errors.New("passkey: no security key support in this build")
	}
	req := PRFRequest{RPID: store.RPID, Salt: Salt(), Timeout: twofactor.DefaultTimeout}
	for _, o := range store.PRFOptions {
		id, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(o.CredentialID, "="))
		if err != nil || len(id) == 0 || len(id) > maxCredentialID {
			return keys.Keys{}, fmt.Errorf("%w: a credential id is invalid", ErrKeySet)
		}
		req.AllowCredentials = append(req.AllowCredentials, id)
	}
	if _, err := rand.Read(req.ClientDataHash[:]); err != nil {
		return keys.Keys{}, err
	}
	actx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	res, err := a.AssertPRF(actx, req)
	defer res.PRF.Destroy()
	if err != nil {
		return keys.Keys{}, err
	}
	if err := checkResult(res, store.RPID); err != nil {
		return keys.Keys{}, err
	}
	for _, o := range store.PRFOptions {
		if b64urlEqual(o.CredentialID, res.CredentialID) {
			return DeriveUserKey(res.PRF, o)
		}
	}
	return keys.Keys{}, ErrCredentialMismatch
}
