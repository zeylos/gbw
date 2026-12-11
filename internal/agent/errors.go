package agent

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/twofactor"
)

// These texts are the rbw texts. The CLI prints them, and the differential tests compare them.
const (
	textNoDecryptKeys = "failed to find decryption keys in in-memory state"
	textNoEncryptKeys = "failed to find encryption keys in in-memory state"
	textLocked        = "agent is locked"
	textWrongPassword = "Password is incorrect. Try again."
	textWrongLogin    = "Username or password is incorrect. Try again"
	textLoginContext  = "failed to log in to bitwarden instance"
	textUnlockContext = "failed to unlock database"
	// The next texts are new: rbw has no offline mode and no encrypt with an entry id.
	textUnknownEntry      = "failed to encrypt plaintext secret: the agent does not know this entry"
	textEntryMismatch     = "failed to encrypt plaintext secret: the request does not match the entry"
	textEncryptOffline    = "failed to encrypt plaintext secret: offline mode, no sync succeeded yet; run `gbw sync` when the server is reachable"
	textEncryptUnverified = "failed to encrypt plaintext secret: the local cache is not verified and the server is not reachable; run `gbw sync` when the server is reachable"
	textUnverified        = "the local cache is not verified and the server is not reachable; run `gbw sync` when the server is reachable"
	textLogoutFailed      = "the logout is not complete: gbw cannot remove the local db files; fix the cache directory and try again"
	textUVCancelled       = "the security key request was cancelled"
	textLockedDuring      = "the agent was locked while the request waited"
	maxAttempts           = 3
	maxErrorRunes         = 4096
)

// ctxError adds a context text in front of an error, as the anyhow chain of rbw does.
type ctxError struct {
	text string
	err  error
}

func (e *ctxError) Error() string { return e.text + ": " + e.err.Error() }
func (e *ctxError) Unwrap() error { return e.err }

func wrap(text string, err error) error { return &ctxError{text: text, err: err} }

// cleanText removes the control characters that could drive a terminal, line breaks included: an error text can
// come from the server or from a certificate.
func cleanText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxErrorRunes {
			b.WriteString("...")
			break
		}
		n++
		switch {
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// errText is the text of an error for the CLI. It maps the gbw errors to the rbw texts.
func errText(err error) string {
	var rf *api.ErrRequestFailed
	var ik *api.ErrIncorrectAPIKey
	switch {
	case errors.As(err, &rf):
		return cleanText(strings.Replace(err.Error(), rf.Error(), fmt.Sprintf("api request returned error: %d", rf.Status), 1))
	case errors.As(err, &ik):
		return cleanText(strings.Replace(err.Error(), ik.Error(), "incorrect api key", 1))
	}
	return cleanText(err.Error())
}

// loginError maps the error of login.Login to the text of rbw.
func loginError(err error) error {
	var ce *ctxError
	var ue *twofactor.UnsupportedError
	var tfe *login.TwoFactorError
	switch {
	case errors.As(err, &ce), errors.As(err, &ue):
		return err
	case errors.As(err, &tfe) && tfe.Message != "":
		return wrap(textLoginContext, errors.New(tfe.Message))
	}
	return wrap(textLoginContext, err)
}

// decryptError maps an error of keys.Vault.Decrypt to the text of rbw.
func decryptError(err error) error {
	switch {
	case errors.Is(err, keys.ErrLocked), errors.Is(err, keys.ErrUnknownOrg):
		return errors.New(textNoDecryptKeys)
	case errors.Is(err, cipherstring.ErrInvalid), errors.Is(err, cipherstring.ErrTooOld), errors.Is(err, cipherstring.ErrUnsupportedType):
		return wrap("failed to parse encrypted secret", err)
	}
	return wrap("failed to decrypt encrypted secret", err)
}

// pinError maps the error of a pinentry call. The text of ErrCancelled is the rbw text.
func pinError(text string, err error) error {
	if errors.Is(err, pinentry.ErrCancelled) {
		return wrap(text, pinentry.ErrCancelled)
	}
	return wrap(text, err)
}
