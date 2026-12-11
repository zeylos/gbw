package api

import (
	"encoding/json"
	"errors"
	"github.com/zeylos/gbw/internal/sanitize"
	"strconv"
	"strings"
)

// MaxMessageRunes is the length limit of SanitizeMessage.
const MaxMessageRunes = sanitize.MaxMessageRunes

// Sentinel errors.
var (
	ErrRequestUnauthorized = errors.New("request unauthorized (HTTP 401)")
	ErrResponseTooLarge    = errors.New("response from the server is too large")
	ErrBadResponse         = errors.New("invalid response from the server")
	ErrRedirected          = errors.New("the HTTP client followed a redirect to another host")
)

// ErrIncorrectPassword means that the server refused the password or the two-factor code.
type ErrIncorrectPassword struct{ Message string }

func (e *ErrIncorrectPassword) Error() string {
	if e.Message == "" {
		return "incorrect password"
	}
	return "incorrect password: " + e.Message
}

// ErrTwoFactorRequired means that the server asks for a second factor.
type ErrTwoFactorRequired struct {
	Providers []TwoFactorProvider
	// Providers2 is the raw TwoFactorProviders2 object. rbw ignores it. The WebAuthn challenge is in key "7".
	Providers2              map[string]json.RawMessage
	SSOEmail2FASessionToken string
}

func (e *ErrTwoFactorRequired) Error() string {
	names := make([]string, len(e.Providers))
	for i, p := range e.Providers {
		names[i] = p.String()
	}
	return "two-factor authentication required: " + strings.Join(names, ", ")
}

// Has reports whether the server offered the provider.
func (e *ErrTwoFactorRequired) Has(p TwoFactorProvider) bool {
	for _, q := range e.Providers {
		if q == p {
			return true
		}
	}
	return false
}

// ErrRegistrationRequired means that the server asks for a captcha: the device must register with an API key.
type ErrRegistrationRequired struct{}

func (*ErrRegistrationRequired) Error() string {
	return "registration required: run `gbw register` first"
}

// ErrIncorrectAPIKey means that the server refused the API key.
type ErrIncorrectAPIKey struct{}

func (*ErrIncorrectAPIKey) Error() string { return "incorrect API key" }

// ErrRequestFailed is any other failure. Status is the HTTP status.
type ErrRequestFailed struct{ Status int }

func (e *ErrRequestFailed) Error() string {
	return "api request failed with HTTP status " + strconv.Itoa(e.Status)
}

// SanitizeMessage prepares a server string for a terminal or a pinentry dialog.
// It replaces line breaks with spaces, removes control and format characters,
// replaces invalid UTF-8, and limits the length to MaxMessageRunes.
func SanitizeMessage(s string) string { return sanitize.Message(s) }

type errorBody struct {
	hasError         bool
	errorCode        string
	errorDescription *string
	message          *string
	providers        []TwoFactorProvider
	hasProviders     bool
	providers2       map[string]json.RawMessage
	ssoToken         string
}

func lowerKeys(raw []byte) map[string]json.RawMessage {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return nil
	}
	m := make(map[string]json.RawMessage, len(top))
	for k, v := range top {
		m[strings.ToLower(k)] = v
	}
	return m
}

func rawString(r json.RawMessage) (string, bool) {
	var s string
	if len(r) == 0 || json.Unmarshal(r, &s) != nil {
		return "", false
	}
	return s, true
}

func parseErrorBody(body []byte) (errorBody, bool) {
	var eb errorBody
	m := lowerKeys(body)
	if m == nil {
		return eb, false
	}
	eb.errorCode, eb.hasError = rawString(m["error"])
	if !eb.hasError {
		return eb, false
	}
	if d, ok := rawString(m["error_description"]); ok {
		eb.errorDescription = &d
	}
	if em := lowerKeys(m["errormodel"]); em != nil {
		if msg, ok := rawString(em["message"]); ok {
			eb.message = &msg
		}
	}
	if list, ok := parseProviderList(m["twofactorproviders"]); ok {
		eb.providers, eb.hasProviders = list, true
	}
	var p2 map[string]json.RawMessage
	if json.Unmarshal(m["twofactorproviders2"], &p2) == nil && p2 != nil {
		eb.providers2 = p2
	}
	eb.ssoToken, _ = rawString(m["ssoemail2fasessiontoken"])
	return eb, true
}

// classifyLogin applies the rules of rbw classify_login_error.
func classifyLogin(body []byte, status int) error {
	eb, ok := parseErrorBody(body)
	if !ok {
		return &ErrRequestFailed{Status: status}
	}
	desc := ""
	if eb.errorDescription != nil {
		desc = *eb.errorDescription
	}
	switch eb.errorCode {
	case "invalid_grant":
		switch desc {
		case "invalid_username_or_password":
			if eb.message != nil {
				return &ErrIncorrectPassword{Message: SanitizeMessage(*eb.message)}
			}
		case "Two factor required.":
			providers, has := eb.providers, eb.hasProviders
			if !has && eb.providers2 != nil {
				providers, has = providersFromMap(eb.providers2), true
			}
			if has {
				return &ErrTwoFactorRequired{Providers: providers, Providers2: eb.providers2, SSOEmail2FASessionToken: eb.ssoToken}
			}
		case "Captcha required.":
			return &ErrRegistrationRequired{}
		}
	case "invalid_client":
		return &ErrIncorrectAPIKey{}
	case "":
		if (eb.errorDescription == nil || desc == "") && eb.message != nil {
			msg := *eb.message
			if msg == "Username or password is incorrect. Try again" || msg == "TOTP code is not a number" ||
				strings.HasPrefix(msg, "Invalid TOTP code! Server time: ") {
				return &ErrIncorrectPassword{Message: SanitizeMessage(msg)}
			}
		}
	}
	return &ErrRequestFailed{Status: status}
}
