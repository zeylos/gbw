// Package login runs the login state machine, the unlock, and the sync of gbw. It follows the rbw agent
// (actions.rs) and adds checks against a hostile server. It never saves a db: the caller does.
package login

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/sso"
	"github.com/zeylos/gbw/internal/twofactor"
)

// MaxAttempts is the number of code attempts for each two-factor provider (as rbw).
const MaxAttempts = 3

// maxCodeLen is the largest two-factor code that gbw sends.
const maxCodeLen = 1024

// Errors of the login package.
var (
	// ErrCancelled means that the user cancelled a prompt.
	ErrCancelled = errors.New("cancelled by the user")
	// ErrProtectedKey means that the protected user key from the server is not valid for the password.
	ErrProtectedKey = errors.New("the server returned an invalid protected key")
	// ErrAccountKeyChanged means that the server sent another protected key than the stored one. The db is unchanged.
	ErrAccountKeyChanged = errors.New("the account key changed on the server; run `gbw login` again")
	// ErrBadServerKeys means that the private key from the server does not match the unlocked vault. The db is unchanged.
	ErrBadServerKeys = errors.New("the server sent key data that does not match the unlocked vault")
	// ErrNotLoggedIn means that the db lacks data that a login stores.
	ErrNotLoggedIn = errors.New("the local database has no login data")
)

// API is the part of *api.Client that this package uses.
type API interface {
	Prelogin(ctx context.Context, email string) (*db.KDF, error)
	LoginPassword(ctx context.Context, email string, hash *locked.Buffer, tf *api.TwoFactor) (*api.Tokens, error)
	LoginSSO(ctx context.Context, email, code, verifier, redirectURI string, tf *api.TwoFactor) (*api.Tokens, error)
	SendEmailLogin(ctx context.Context, email, ssoSessionToken string) error
	Register(ctx context.Context, email string, key api.APIKey) error
	Sync(ctx context.Context, access string) (*api.SyncResult, error)
	WithRefresh(ctx context.Context, access, refresh string, fn func(access string) error) (string, error)
}

// Prompter asks the user for input. The agent implements it with pinentry.
type Prompter interface {
	// TwoFactorCode asks for a code. lastError is empty on the first attempt. It returns ErrCancelled on cancel.
	// The caller wipes the returned code.
	TwoFactorCode(ctx context.Context, provider api.TwoFactorProvider, header, message, lastError string) (code []byte, err error)
	// TouchPrompt shows that the user must touch the security key for rpID. dismiss removes the prompt.
	// skipped closes when the user chooses to skip the security key; it can be nil.
	TouchPrompt(ctx context.Context, rpID string) (dismiss func(), skipped <-chan struct{}, err error)
	// Warn shows a message that does not stop the login.
	Warn(msg string)
}

// Deps are the collaborators of Login, Register, and Sync.
type Deps struct {
	API    API
	Config config.Config
	// DeviceID is the device id of the profile. The API client sends it; Login does not use it.
	DeviceID string
	Prompter Prompter
	// Asserter is nil when the build has no security key support.
	Asserter twofactor.Asserter
	// SSO runs the browser step of the SSO login (config key sso_id). The default is sso.Obtain.
	SSO func(ctx context.Context, o sso.Options) (sso.Result, error)
	// OnSSOURL receives the SSO URL. It holds the login state, so the caller must show it to the user only and
	// never log it. With it, a browser that does not open is not an error. It can be nil.
	OnSSOURL func(url string) error
	// Logf receives log lines of the SSO step. It can be nil.
	Logf func(format string, args ...any)
}

// Session is the result of a login.
type Session struct {
	AccessToken  string
	RefreshToken string
	KDF          db.KDF
	// ProtectedKey is the user key from the token response. It has been decrypted with the password.
	ProtectedKey string
}

// NewDBFromSession returns a new db with the login data of the session.
func NewDBFromSession(s *Session) *db.DB {
	d := db.New()
	s.ApplyTo(d)
	return d
}

// ApplyTo stores the login data in d and clears the MAC, which the next Seal sets again.
func (s *Session) ApplyTo(d *db.DB) {
	at, rt, pk := s.AccessToken, s.RefreshToken, s.ProtectedKey
	k := s.KDF
	d.AccessToken, d.RefreshToken, d.ProtectedKey, d.KDF = &at, &rt, &pk, &k
	d.MAC = ""
}

// TwoFactorError means that no second factor worked. It does not unwrap to *api.ErrIncorrectPassword, so that
// a caller that retries the password on that error does not retry after a wrong code.
type TwoFactorError struct {
	Provider api.TwoFactorProvider
	Message  string
	Err      error
}

func (e *TwoFactorError) Error() string {
	msg := "two-factor login failed (" + e.Provider.String() + ")"
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Unwrap returns the cause, when it is not a password error.
func (e *TwoFactorError) Unwrap() error { return e.Err }

// MaxPromptMessage is the largest server message that reaches a Prompter.
const MaxPromptMessage = 300

// SanitizePrompt prepares a server message for a prompt. It removes control characters and bounds the length.
func SanitizePrompt(s string) string {
	s = api.SanitizeMessage(s)
	if !utf8.ValidString(s) || len(s) > MaxPromptMessage {
		r := []rune(strings.ToValidUTF8(s, "�"))
		if len(r) > MaxPromptMessage/4 {
			r = r[:MaxPromptMessage/4]
		}
		s = string(r)
	}
	return s
}

// KDFParams converts the db form of the KDF parameters.
func KDFParams(k *db.KDF) kdf.Params {
	return kdf.Params{Type: kdf.Type(k.Type), Iterations: k.Iterations, Memory: k.Memory, Parallelism: k.Parallelism}
}

func validateKDF(k *db.KDF, allowWeak bool) (kdf.Params, error) {
	if k == nil {
		return kdf.Params{}, fmt.Errorf("%w: no KDF parameters", ErrNotLoggedIn)
	}
	p := KDFParams(k)
	if err := p.Validate(allowWeak); err != nil {
		if errors.Is(err, kdf.ErrWeakKDF) && !strings.Contains(err.Error(), "allow_weak_kdf") {
			return p, fmt.Errorf("%w; set the config key allow_weak_kdf to true to accept this server setting", err)
		}
		return p, err
	}
	return p, nil
}

// Register registers the device with the API key (rbw `register`).
func Register(ctx context.Context, d Deps, email, clientID string, clientSecret *locked.Buffer) error {
	return d.API.Register(ctx, email, api.APIKey{ClientID: clientID, ClientSecret: clientSecret})
}

type attempt struct {
	ctx      context.Context
	d        Deps
	email    string
	hash     *locked.Buffer
	stretch  keys.Keys
	tf       *api.ErrTwoFactorRequired
	sentMail bool
	// notice is the reason why the previous method failed. The next code prompt shows it as its error line.
	notice string
}

// errSkipped means that the user chose another method at the touch prompt.
var errSkipped = errors.New("security key skipped by the user")

// Login runs prelogin, the password grant, and the second factor. It does not wipe password.
// A wrong password gives *api.ErrIncorrectPassword: the caller runs the password retry loop.
func Login(ctx context.Context, d Deps, email string, password *locked.Buffer) (*Session, error) {
	k, err := d.API.Prelogin(ctx, email)
	if err != nil {
		return nil, err
	}
	// Nothing derived from the password leaves the client before the parameters pass this check.
	params, err := validateKDF(k, d.Config.AllowWeakKDF)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	useSSO := d.Config.SSOID != nil
	var mk, hash *locked.Buffer
	var stretch keys.Keys
	defer func() {
		mk.Destroy()
		hash.Destroy()
		stretch.Destroy()
	}()
	err = password.With(func(p []byte) error {
		var err error
		if mk, err = kdf.MasterKey(p, email, params, d.Config.AllowWeakKDF); err != nil {
			return err
		}
		if useSSO {
			return nil // rbw computes the hash but the SSO grant does not send it
		}
		hash, err = kdf.PasswordHash(mk, p)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	if stretch, err = kdf.Stretch(mk); err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	a := &attempt{ctx: ctx, d: d, email: email, hash: hash, stretch: stretch}
	tok, err := a.grant(nil)
	var tf *api.ErrTwoFactorRequired
	if errors.As(err, &tf) {
		a.tf = tf
		tok, err = a.twoFactor()
	}
	if err != nil {
		return nil, err
	}
	if err := checkProtectedKey(tok.Key, stretch); err != nil {
		return nil, err
	}
	return &Session{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, KDF: *k, ProtectedKey: tok.Key}, nil
}

// checkProtectedKey requires a type 2 cipherstring with MAC that the stretched master key decrypts to a user key.
func checkProtectedKey(s string, stretch keys.Keys) error {
	cs, err := cipherstring.Parse(s)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProtectedKey, err)
	}
	if !cs.IsSymmetric() {
		return fmt.Errorf("%w: %w", ErrProtectedKey, cipherstring.ErrWrongType)
	}
	buf, err := cs.DecryptSymmetricLocked(stretch)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProtectedKey, err)
	}
	uk, err := keys.NewKeys(buf)
	if err != nil {
		buf.Destroy()
		return fmt.Errorf("%w: %w", ErrProtectedKey, err)
	}
	uk.Destroy()
	return nil
}

func (a *attempt) twoFactor() (*api.Tokens, error) {
	fido := a.d.Asserter != nil && a.d.Asserter.Present()
	order := twofactor.Order(a.d.Config.TwoFactorOrder, a.tf.Providers, fido)
	if len(order) == 0 {
		return nil, &twofactor.UnsupportedError{Offered: a.tf.Providers}
	}
	var last error
	for i, p := range order {
		var tok *api.Tokens
		var err error
		if p == api.WebAuthn {
			tok, err = a.webauthn()
		} else {
			tok, err = a.code(p)
		}
		if err == nil {
			return tok, nil
		}
		var tfe *TwoFactorError
		if !errors.As(err, &tfe) {
			return nil, err
		}
		last = err
		if errors.Is(err, errSkipped) {
			continue
		}
		if i < len(order)-1 {
			a.notice = SanitizePrompt(tfe.Message)
			a.d.Prompter.Warn(SanitizePrompt(err.Error()) + "; trying the next method")
		}
	}
	return nil, last
}

// grant sends the password grant, or the SSO grant when sso_id is set. An authorization code is single-use, so
// each SSO grant runs the browser step again, also for a second-factor retry (as rbw does).
func (a *attempt) grant(tf *api.TwoFactor) (*api.Tokens, error) {
	if a.d.Config.SSOID == nil {
		return a.d.API.LoginPassword(a.ctx, a.email, a.hash, tf)
	}
	obtain := a.d.SSO
	if obtain == nil {
		obtain = sso.Obtain
	}
	res, err := obtain(a.ctx, sso.Options{UIURL: a.d.Config.UIURL(), SSOID: *a.d.Config.SSOID, OnURL: a.d.OnSSOURL, Logf: a.d.Logf})
	if err != nil {
		return nil, err
	}
	return a.d.API.LoginSSO(a.ctx, a.email, res.Code, res.CodeVerifier, res.RedirectURI, tf)
}

// login sends the grant with a second factor. It tracks a new challenge from the server.
func (a *attempt) login(p api.TwoFactorProvider, token string) (*api.Tokens, error) {
	tok, err := a.grant(&api.TwoFactor{Token: token, Provider: p})
	var tf *api.ErrTwoFactorRequired
	if errors.As(err, &tf) {
		a.tf = tf
	}
	return tok, err
}

func (a *attempt) code(p api.TwoFactorProvider) (*api.Tokens, error) {
	if p == api.Email && a.tf.SSOEmail2FASessionToken != "" && !a.sentMail {
		if err := a.d.API.SendEmailLogin(a.ctx, a.email, a.tf.SSOEmail2FASessionToken); err != nil {
			return nil, err
		}
		a.sentMail = true
	}
	pr := twofactor.PromptFor(p, "")
	msg := ""
	for i := 1; i <= MaxAttempts; i++ {
		lastErr := a.notice
		a.notice = ""
		if i > 1 {
			lastErr = SanitizePrompt(fmt.Sprintf("%s (attempt %d/%d)", msg, i, MaxAttempts))
		}
		code, err := a.d.Prompter.TwoFactorCode(a.ctx, p, pr.Header, pr.Message, lastErr)
		if err != nil {
			locked.Wipe(code)
			return nil, err
		}
		if !utf8.Valid(code) || len(code) > maxCodeLen {
			locked.Wipe(code)
			return nil, &TwoFactorError{Provider: p, Message: "code was not valid utf8 or is too long"}
		}
		tok, err := a.login(p, string(code))
		locked.Wipe(code)
		var ip *api.ErrIncorrectPassword
		var tf *api.ErrTwoFactorRequired
		switch {
		case err == nil:
			return tok, nil
		case errors.As(err, &ip):
			msg = ip.Message
		case errors.As(err, &tf):
			// rbw: an empty code makes the server ask again.
			msg = "TOTP code is not a number"
		default:
			return nil, err
		}
	}
	return nil, &TwoFactorError{Provider: p, Message: SanitizePrompt(msg)}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// rpIDMismatchError is not a TwoFactorError: the login stops, no other method runs.
func rpIDMismatchError(req twofactor.WebAuthnRequest, origin string, err error) error {
	what := fmt.Sprintf("rpId %q", clip(api.SanitizeMessage(req.RPID), 50))
	if errors.Is(err, twofactor.ErrAppIDMismatch) {
		what = fmt.Sprintf("appid %q", clip(api.SanitizeMessage(req.AppID), 50))
	}
	host := origin
	if u, perr := url.Parse(origin); perr == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return &rpIDError{
		msg: fmt.Sprintf("login stopped: the server sent a WebAuthn challenge for %s, but the expected host is %q "+
			"(config key webauthn_origin); a server that asks for a different site can be hostile", what, clip(host, 60)),
		err: err,
	}
}

type rpIDError struct {
	msg string
	err error
}

func (e *rpIDError) Error() string { return e.msg }
func (e *rpIDError) Unwrap() error { return e.err }

func (a *attempt) webauthn() (*api.Tokens, error) {
	failMsg := func(msg string, err error) (*api.Tokens, error) {
		if a.ctx.Err() != nil {
			return nil, a.ctx.Err()
		}
		return nil, &TwoFactorError{Provider: api.WebAuthn, Message: SanitizePrompt(msg), Err: err}
	}
	fail := func(err error) (*api.Tokens, error) { return failMsg(err.Error(), err) }
	req, err := twofactor.ParseWebAuthnChallenge(a.tf.Providers2["7"])
	if err != nil {
		return fail(err)
	}
	origin, err := twofactor.NormalizeOrigin(a.d.Config.WebAuthnOrigin())
	if err != nil {
		return fail(err)
	}
	if err := req.Validate(origin); err != nil {
		if errors.Is(err, twofactor.ErrRPIDMismatch) {
			return nil, rpIDMismatchError(req, origin, err)
		}
		return fail(err)
	}
	if a.d.Asserter == nil || !a.d.Asserter.Present() {
		return failMsg("no security key found, although the server offered WebAuthn first", twofactor.ErrNoSecurityKey)
	}
	actx, cancel := context.WithTimeout(a.ctx, req.Timeout)
	defer cancel()
	dismiss, skipped, err := a.d.Prompter.TouchPrompt(actx, req.RPID)
	if err != nil {
		return fail(err)
	}
	var userSkipped atomic.Bool
	actx, stopAssert := context.WithCancel(actx)
	defer stopAssert()
	if skipped != nil {
		go func() {
			select {
			case <-skipped:
				userSkipped.Store(true)
				stopAssert()
			case <-actx.Done():
			}
		}()
	}
	clientData := twofactor.BuildClientDataJSON(req.Challenge, origin)
	as, err := a.d.Asserter.Assert(actx, req, clientData)
	if dismiss != nil {
		dismiss()
	}
	var demand *twofactor.KeyDemandsUVError
	if uv, ok := a.d.Asserter.(twofactor.UVAsserter); ok && errors.As(err, &demand) && !userSkipped.Load() && a.ctx.Err() == nil {
		// The PIN dialogue must open once only: a wrong PIN is final for this method.
		uctx, ucancel := context.WithTimeout(a.ctx, req.Timeout)
		as, err = uv.AssertUV(uctx, req, clientData)
		ucancel()
	}
	if err != nil && userSkipped.Load() && a.ctx.Err() == nil {
		return nil, &TwoFactorError{Provider: api.WebAuthn, Message: errSkipped.Error(), Err: errSkipped}
	}
	if err != nil {
		return fail(err)
	}
	token, err := twofactor.EncodeToken(as)
	if err != nil {
		return fail(err)
	}
	tok, err := a.login(api.WebAuthn, token)
	var ip *api.ErrIncorrectPassword
	var tf *api.ErrTwoFactorRequired
	switch {
	case errors.As(err, &ip):
		return nil, &TwoFactorError{Provider: api.WebAuthn, Message: SanitizePrompt(ip.Message)}
	case errors.As(err, &tf):
		return nil, &TwoFactorError{Provider: api.WebAuthn, Message: "the server asked for the second factor again"}
	}
	var rf *api.ErrRequestFailed
	if errors.As(err, &rf) && rf.Status >= 400 && rf.Status < 500 && rf.Status != 429 {
		// Vaultwarden answers a refused assertion with a 400 that the rbw error classes do not name.
		return nil, &TwoFactorError{Provider: api.WebAuthn, Message: "the server refused the security key assertion", Err: err}
	}
	return tok, err
}
