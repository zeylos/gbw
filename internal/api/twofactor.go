package api

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
)

// TwoFactorProvider is a Bitwarden two-factor provider number.
type TwoFactorProvider int

// Provider numbers of the Bitwarden server.
const (
	Authenticator   TwoFactorProvider = 0
	Email           TwoFactorProvider = 1
	Duo             TwoFactorProvider = 2
	Yubikey         TwoFactorProvider = 3
	U2f             TwoFactorProvider = 4
	Remember        TwoFactorProvider = 5
	OrganizationDuo TwoFactorProvider = 6
	WebAuthn        TwoFactorProvider = 7
)

// String returns the lower-case name, or unknown(N) for a number that gbw does not know.
func (p TwoFactorProvider) String() string {
	switch p {
	case Authenticator:
		return "authenticator"
	case Email:
		return "email"
	case Duo:
		return "duo"
	case Yubikey:
		return "yubikey"
	case U2f:
		return "u2f"
	case Remember:
		return "remember"
	case OrganizationDuo:
		return "organization_duo"
	case WebAuthn:
		return "webauthn"
	}
	return "unknown(" + strconv.Itoa(int(p)) + ")"
}

// Known reports whether the number is one of the eight provider numbers.
func (p TwoFactorProvider) Known() bool { return p >= Authenticator && p <= WebAuthn }

func parseProviderNumber(raw json.RawMessage) (TwoFactorProvider, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 32)
		return TwoFactorProvider(n), err == nil
	}
	var num json.Number
	if json.Unmarshal(raw, &num) != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(num.String(), 10, 32)
	return TwoFactorProvider(n), err == nil
}

// parseProviderList reads a JSON array of numbers or numeric strings. It skips elements of another form.
func parseProviderList(raw json.RawMessage) ([]TwoFactorProvider, bool) {
	var items []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil || items == nil {
		return nil, false
	}
	out := make([]TwoFactorProvider, 0, len(items))
	for _, it := range items {
		if p, ok := parseProviderNumber(it); ok {
			out = append(out, p)
		}
	}
	return out, true
}

func providersFromMap(m map[string]json.RawMessage) []TwoFactorProvider {
	out := make([]TwoFactorProvider, 0, len(m))
	for k := range m {
		if n, err := strconv.ParseInt(k, 10, 32); err == nil {
			out = append(out, TwoFactorProvider(n))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
