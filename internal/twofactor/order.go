// Package twofactor chooses the second-factor method for a login and relays WebAuthn assertions.
// It has no CTAP code: an Asserter talks to the security key.
package twofactor

import (
	"strings"

	"github.com/zeylos/gbw/internal/api"
)

// Provider names of the two_factor_order config key.
const (
	NameWebAuthn      = "webauthn"
	NameAuthenticator = "authenticator"
	NameYubikey       = "yubikey"
	NameEmail         = "email"
)

// ProviderByName maps a config name to the server provider number.
func ProviderByName(name string) (api.TwoFactorProvider, bool) {
	switch name {
	case NameWebAuthn:
		return api.WebAuthn, true
	case NameAuthenticator:
		return api.Authenticator, true
	case NameYubikey:
		return api.Yubikey, true
	case NameEmail:
		return api.Email, true
	}
	return 0, false
}

// Supported reports whether gbw implements the provider.
func Supported(p api.TwoFactorProvider) bool {
	switch p {
	case api.WebAuthn, api.Authenticator, api.Yubikey, api.Email:
		return true
	}
	return false
}

func has(list []api.TwoFactorProvider, p api.TwoFactorProvider) bool {
	for _, q := range list {
		if q == p {
			return true
		}
	}
	return false
}

// Order returns the providers that gbw tries, in order. Without a config order it puts WebAuthn first
// when the server offers it and a security key is present, then uses the rbw order: authenticator, yubikey,
// email. WebAuthn without a key stays only when no other supported provider exists, so that the user
// gets the "no security key" error. A config order is used as given, filtered by the server offer.
func Order(configOrder []string, offered []api.TwoFactorProvider, fidoPresent bool) []api.TwoFactorProvider {
	var out []api.TwoFactorProvider
	add := func(p api.TwoFactorProvider) {
		if has(offered, p) && !has(out, p) {
			out = append(out, p)
		}
	}
	if len(configOrder) > 0 {
		for _, name := range configOrder {
			if p, ok := ProviderByName(strings.ToLower(name)); ok {
				add(p)
			}
		}
		return out
	}
	if fidoPresent {
		add(api.WebAuthn)
	}
	add(api.Authenticator)
	add(api.Yubikey)
	add(api.Email)
	if len(out) == 0 {
		add(api.WebAuthn)
	}
	return out
}

// UnsupportedError is the error when no offered provider is usable. Its text is the rbw text.
type UnsupportedError struct{ Offered []api.TwoFactorProvider }

func (e *UnsupportedError) Error() string {
	names := make([]string, len(e.Offered))
	for i, p := range e.Offered {
		names[i] = debugName(p)
	}
	return "unsupported two factor methods: [" + strings.Join(names, ", ") + "]"
}

// debugName is the Rust Debug name of the rbw enum variant.
func debugName(p api.TwoFactorProvider) string {
	switch p {
	case api.Authenticator:
		return "Authenticator"
	case api.Email:
		return "Email"
	case api.Duo:
		return "Duo"
	case api.Yubikey:
		return "Yubikey"
	case api.U2f:
		return "U2f"
	case api.Remember:
		return "Remember"
	case api.OrganizationDuo:
		return "OrganizationDuo"
	case api.WebAuthn:
		return "WebAuthn"
	}
	return "Unknown(" + p.String()[len("unknown("):]
}

// Prompt is the text of a code prompt.
type Prompt struct {
	Header  string
	Message string
	// Grab is true when the prompt must grab the keyboard (rbw: every provider except email).
	Grab bool
}

// PromptFor returns the prompt text of a provider. rpID is used only for WebAuthn.
func PromptFor(p api.TwoFactorProvider, rpID string) Prompt {
	switch p {
	case api.Authenticator:
		return Prompt{"Authenticator App", "Enter the 6 digit verification code from your authenticator app.", true}
	case api.Yubikey:
		return Prompt{"Yubikey", "Insert your Yubikey and push the button.", true}
	case api.Email:
		return Prompt{"Email Code", "Enter the PIN you received via email.", false}
	case api.WebAuthn:
		return Prompt{"Security key", "Touch your security key for " + api.SanitizeMessage(rpID) + ".", true}
	}
	return Prompt{"Two Factor Authentication", "Enter the code.", true}
}
