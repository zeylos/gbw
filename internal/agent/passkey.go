package agent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/passkey"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

const (
	// textPinPrompt is the prompt of the PIN dialogue. It must never be "Master Password": a keyring helper answers that prompt.
	textPinPrompt       = "Security key PIN"
	textPasskeyPlatform = "passkey mode needs a security key, and this platform does not support security keys"
	textPasskeyNoServer = "the server does not support passkey login; use a server with passkey login, or set unlock_method to password"
	textPasskeyNoPIN    = "the PIN dialogue gave no PIN"
	textPinWarning      = "WARNING: a wrong PIN can block the security key. A blocked key must be reset, and a reset deletes all its passkeys."
	textKeyDifferent    = "the security key does not open the vault of this profile"
	textLoggedOut       = "logged out"
)

// passkeyPlatform is false where gbw has no hardware key transport. A test can replace it.
var passkeyPlatform = runtime.GOOS == "linux"

// logoutError asks the caller to log out after the flow ended. A flow must not call logout itself: the logout cancels the flow.
type logoutError struct{ err error }

func (e *logoutError) Error() string { return e.err.Error() }
func (e *logoutError) Unwrap() error { return e.err }

// withLogout logs out for a logoutError and returns the error with a context text.
func (a *Agent) withLogout(err error) error {
	var le *logoutError
	if errors.As(err, &le) {
		a.logout()
		return wrap(textLoggedOut, le.err)
	}
	return err
}

// syncLogoutError marks the sync errors that make the local db useless. In passkey mode a changed account key is
// one of them, because no master password can repair the db.
func syncLogoutError(cfg config.Config, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, login.ErrNoPRFOptions), errors.Is(err, login.ErrUnlockModeMismatch):
		return &logoutError{err}
	case cfg.UnlockMethod() == config.UnlockPasskey && errors.Is(err, login.ErrAccountKeyChanged):
		return &logoutError{err}
	}
	return err
}

// vaultPasskey is true when the unlocked vault comes from a passkey db.
func (a *Agent) vaultPasskey() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.snap != nil && a.snap.Passkey()
}

// storeModeMismatch is true when a complete db belongs to the other unlock mode than the config.
func storeModeMismatch(cfg config.Config, store *db.DB) bool {
	return !store.NeedsLogin() && store.Passkey() != (cfg.UnlockMethod() == config.UnlockPasskey)
}

// passkeyDesc is the text of the PIN dialogue. lead is clean: it comes from the agent texts.
func (a *Agent) passkeyDesc(cfg config.Config, lead string, r webauthn.PINRequest) string {
	var b strings.Builder
	b.WriteString(lead)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Profile:   %s\n", cleanField(a.profileLabel(), maxNameRunes))
	fmt.Fprintf(&b, "Server:    %s\n", cleanField(hostLabel(cfg), maxNameRunes))
	fmt.Fprintf(&b, "Site:      %s\n", cleanField(r.RPID, maxNameRunes))
	fmt.Fprintf(&b, "Key:       %s\n", cleanField(r.Device, maxNameRunes))
	fmt.Fprintf(&b, "Attempts:  %d remaining (one attempt for each command)", r.Retries)
	if r.Warn {
		b.WriteString("\n\n" + textPinWarning)
	}
	return b.String()
}

// passkeyUI builds the dialogues of one device operation. A cancel of the touch message calls cancelOp.
func (a *Agent) passkeyUI(cfg config.Config, cl client, lead string, cancelOp context.CancelFunc) webauthn.UI {
	return webauthn.UI{
		PIN: func(ctx context.Context, r webauthn.PINRequest) (*locked.Buffer, error) {
			pin, err := a.getPinDesc(ctx, cl, cfg, textPinPrompt, a.passkeyDesc(cfg, lead, r), "", true)
			if errors.Is(err, pinentry.ErrEmpty) {
				return nil, fmt.Errorf("%w: %w", pinentry.ErrEmpty, errors.New(textPasskeyNoPIN))
			}
			return pin, err
		},
		Touch: func(ctx context.Context, r webauthn.TouchRequest) func() {
			a.notePinentry(cfg.Pinentry)
			desc := "Touch your security key for " + cleanField(r.RPID, maxNameRunes) + " (" + cleanField(r.Device, maxNameRunes) + ")." + a.suffix(cfg)
			dismiss, cancelled, err := a.o.NewPinentry(cfg.Pinentry).ShowMessage(ctx, pinentry.Request{
				Prompt: "Security key", Desc: desc, OKText: "Keep waiting", CancelText: "Cancel", TTY: cl.tty, Env: cl.env,
			})
			if err != nil {
				a.logf("the touch message did not open: %v", err)
				return func() {}
			}
			if cancelled != nil && cancelOp != nil {
				done := make(chan struct{})
				go func() {
					select {
					case <-cancelled:
						cancelOp()
					case <-done:
					}
				}()
				return func() { close(done); dismiss() }
			}
			return dismiss
		},
	}
}

// twofactorAsserter gives the 2FA login a device with the PIN dialogue, so that a key that demands a PIN can work.
func (a *Agent) twofactorAsserter(cfg config.Config, cl client) twofactor.Asserter {
	if base, ok := a.o.Asserter.(*webauthn.Asserter); ok && base != nil {
		return &uvAsserter{Asserter: base, a: a, cfg: cfg, cl: cl}
	}
	return a.o.Asserter
}

// uvAsserter runs the UV assertion of the 2FA path with a touch message whose Cancel button ends that operation.
type uvAsserter struct {
	*webauthn.Asserter
	a   *Agent
	cfg config.Config
	cl  client
}

func (u *uvAsserter) AssertUV(ctx context.Context, req twofactor.WebAuthnRequest, clientDataJSON []byte) (twofactor.Assertion, error) {
	octx, cancel := context.WithCancel(ctx)
	defer cancel()
	ui := u.a.passkeyUI(u.cfg, u.cl, u.a.loginDesc(hostLabel(u.cfg)), cancel)
	as, err := webauthn.WithUI(u.Asserter, ui).AssertUV(octx, req, clientDataJSON)
	if err != nil && ctx.Err() == nil && octx.Err() != nil && errors.Is(err, context.Canceled) {
		return as, errors.New(textUVCancelled)
	}
	return as, err
}

func (a *Agent) prfDevice(ui webauthn.UI) (passkey.PRFAsserter, error) {
	switch d := a.o.Asserter.(type) {
	case *webauthn.Asserter:
		if d != nil && passkeyPlatform {
			return webauthn.WithUI(d, ui), nil
		}
	case passkey.PRFAsserter:
		return d, nil
	}
	return nil, errors.New(textPasskeyPlatform)
}

// passkeyOp runs fn with a device whose dialogues belong to this one operation.
func (a *Agent) passkeyOp(ctx context.Context, cfg config.Config, cl client, lead string, fn func(ctx context.Context, dev passkey.PRFAsserter) error) error {
	octx, cancel := context.WithCancel(ctx)
	defer cancel()
	dev, err := a.prfDevice(a.passkeyUI(cfg, cl, lead, cancel))
	if err != nil {
		return err
	}
	err = fn(octx, dev)
	if err != nil && ctx.Err() == nil && octx.Err() != nil && errors.Is(err, context.Canceled) {
		return pinentry.ErrCancelled
	}
	return err
}

// passkeyError gives the user text of a passkey error. The typed errors of the device layer already have one.
func passkeyError(text string, err error) error {
	switch {
	case errors.Is(err, passkey.ErrServerNoPasskey):
		return wrap(text, errors.New(textPasskeyNoServer))
	case errors.Is(err, twofactor.ErrRPIDMismatch):
		return wrap(text, fmt.Errorf("stopped: %s (config key webauthn_origin); a server that asks for a different site can be hostile", err))
	case errors.Is(err, pinentry.ErrCancelled):
		return pinError("failed to read PIN from pinentry", err)
	}
	return wrap(text, err)
}

func (a *Agent) loginPasskey(ctx context.Context, cl client, cfg config.Config, host string, epoch uint64) error {
	client, err := a.newAPI(cfg)
	if err != nil {
		return wrap(textLoginContext, err)
	}
	deps, err := a.deps(client, cfg, cl)
	if err != nil {
		return err
	}
	var sess *passkey.Session
	err = a.passkeyOp(ctx, cfg, cl, a.loginDesc(host), func(ctx context.Context, dev passkey.PRFAsserter) error {
		var err error
		sess, err = passkey.Login(ctx, passkey.Deps{API: client, Asserter: dev, Origin: cfg.WebAuthnOrigin()}, *cfg.Email)
		return err
	})
	if err != nil {
		return passkeyError(textLoginContext, err)
	}
	store := passkey.NewDB(sess)
	vault, warns, err := login.EstablishPasskey(ctx, deps, store, sess.UserKey)
	if err != nil {
		return passkeyError(textUnlockContext, err)
	}
	for _, w := range warns {
		a.logf("sync warning: %s", w)
	}
	return a.finishLogin(cfg, store, vault, epoch)
}

func (a *Agent) unlockPasskey(ctx context.Context, cl client, cfg config.Config, store *db.DB) (*keys.Vault, error) {
	switch {
	case store.RPID == "":
		return nil, errors.New("failed to find rp id in db")
	case len(store.PRFOptions) == 0:
		return nil, errors.New("failed to find passkey key set in db")
	case store.ProtectedPrivateKey == nil:
		return nil, errors.New("failed to find protected private key in db")
	}
	var vault *keys.Vault
	err := a.passkeyOp(ctx, cfg, cl, a.unlockDesc(cfg), func(ctx context.Context, dev passkey.PRFAsserter) error {
		user, err := passkey.Unlock(ctx, dev, store, cfg.WebAuthnOrigin())
		if err != nil {
			return err
		}
		vault, err = login.UnlockPasskey(store, user)
		return err
	})
	if err != nil {
		return nil, passkeyError(textUnlockContext, err)
	}
	return vault, nil
}

// repromptPasskey approves a reprompt with one PIN and touch run. The derived user key must equal the vault key.
// Each failure counts for the back-off, a cancel of the PIN dialogue excepted: the caller counts it.
func (a *Agent) repromptPasskey(ctx context.Context, cl client, cfg config.Config, snap *db.DB, v *keys.Vault, lead string) error {
	err := a.passkeyOp(ctx, cfg, cl, lead, func(ctx context.Context, dev passkey.PRFAsserter) error {
		user, err := passkey.Unlock(ctx, dev, snap, cfg.WebAuthnOrigin())
		if err != nil {
			return err
		}
		same := v.SameUserKey(user)
		user.Destroy()
		if !same {
			return errors.New(textKeyDifferent)
		}
		return nil
	})
	if err == nil {
		return nil
	}
	err = passkeyError(textUnlockContext, err)
	if ctx.Err() == nil && !errors.Is(err, pinentry.ErrCancelled) {
		_ = a.guard.fail()
	}
	return err
}

func samePRFOptions(a, b []db.PRFOption) bool { return slices.Equal(a, b) }
