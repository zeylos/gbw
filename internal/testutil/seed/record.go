package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Recording holds the raw server answers that a client sees when it logs in and syncs.
type Recording struct {
	Prelogin []byte
	// TwoFactorRequired is the answer (HTTP 400) to a login without a second factor. It is set for accounts with TwoFactor.
	TwoFactorRequired []byte
	Token             []byte
	Sync              []byte
}

// rbw 1.15.0 sends these values (api.rs). Vaultwarden hides SSH key entries from a sync with an older client version,
// so the sync version must be the one that rbw sends for /sync.
const (
	rbwClientVersion = "1.15.0"
	rbwSyncVersion   = "2024.12.0"
)

func rbwHeaders(version string, extra map[string]string) map[string]string {
	h := map[string]string{
		"Accept":                   "*/*",
		"Bitwarden-Client-Name":    "cli",
		"Bitwarden-Client-Version": version,
		"Device-Type":              "8",
		"User-Agent":               "rbw/" + rbwClientVersion,
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

// Record logs in as the account with the password grant and returns the raw answers. The requests have the
// headers and paths of rbw. The call does not change the vault. Options.TwoFactorCode must return a valid
// code for an account with TwoFactor.
func Record(ctx context.Context, opt Options, acct Account) (*Recording, error) {
	hc := opt.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	c := &apiClient{base: strings.TrimRight(opt.BaseURL, "/"), hc: hc}
	mk, err := MasterKey(acct.MasterPassword, acct.Email, acct.KDF)
	if err != nil {
		return nil, err
	}
	hash, err := MasterPasswordHash(mk, acct.MasterPassword)
	if err != nil {
		return nil, err
	}
	rec := &Recording{}
	prelogin := strings.NewReader(`{"email":` + jsonString(acct.Email) + `}`)
	if rec.Prelogin, err = c.doRaw(ctx, http.MethodPost, "/identity/accounts/prelogin", "", "application/json", prelogin,
		rbwHeaders(rbwClientVersion, nil)); err != nil {
		return nil, fmt.Errorf("prelogin: %w", err)
	}
	device := newUUID()
	token := func(code string) ([]byte, error) {
		form := url.Values{
			"grant_type": {"password"}, "scope": {"api offline_access"}, "client_id": {"cli"}, "deviceType": {"8"},
			"deviceIdentifier": {device}, "deviceName": {"rbw"}, "devicePushToken": {""},
			"username": {acct.Email}, "password": {hash},
		}
		if code != "" {
			form.Set("twoFactorToken", code)
			form.Set("twoFactorProvider", "0")
		}
		return c.doRaw(ctx, http.MethodPost, "/identity/connect/token", "", "application/x-www-form-urlencoded",
			strings.NewReader(form.Encode()), rbwHeaders(rbwClientVersion, map[string]string{"auth-email": b64url(acct.Email)}))
	}
	code := ""
	if acct.TwoFactor != nil {
		if opt.TwoFactorCode == nil {
			return nil, fmt.Errorf("account %s has two-factor and Options.TwoFactorCode is nil", acct.Name)
		}
		_, err := token("")
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
			return nil, fmt.Errorf("login without second factor: want HTTP 400, got %v", err)
		}
		rec.TwoFactorRequired = []byte(he.Body)
		if code, err = opt.TwoFactorCode(acct); err != nil {
			return nil, err
		}
	}
	if rec.Token, err = token(code); err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	tr, err := decodeToken(rec.Token)
	if err != nil {
		return nil, err
	}
	if rec.Sync, err = c.doRaw(ctx, http.MethodGet, "/api/sync", tr.AccessToken, "", nil,
		rbwHeaders(rbwClientVersion, map[string]string{"Bitwarden-Client-Version": rbwSyncVersion})); err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	if err := rec.Verify(acct); err != nil {
		return nil, err
	}
	return rec, nil
}

// Verify checks that the sync answer holds every seeded cipher that is not deleted, with its type.
func (r *Recording) Verify(acct Account) error {
	var doc struct {
		Ciphers []struct {
			ID   string `json:"id"`
			Type int    `json:"type"`
		} `json:"ciphers"`
	}
	if err := json.Unmarshal(r.Sync, &doc); err != nil {
		return fmt.Errorf("sync of %s: %w", acct.Name, err)
	}
	have := map[string]int{}
	for _, c := range doc.Ciphers {
		have[strings.ToLower(c.ID)] = c.Type
	}
	for _, c := range acct.Ciphers {
		if c.Deleted {
			continue
		}
		typ, ok := have[strings.ToLower(c.ID)]
		switch {
		case !ok:
			return fmt.Errorf("sync of %s has no cipher %q (%s)", acct.Name, c.Name, c.ID)
		case typ != c.Type:
			return fmt.Errorf("sync of %s: cipher %q has type %d, want %d", acct.Name, c.Name, typ, c.Type)
		}
	}
	return nil
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
