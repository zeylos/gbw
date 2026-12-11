package seed

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Created is an account that CreateAccount made on a running server.
type Created struct {
	Account
	UserKey     Key
	Hash        string
	AccessToken string
}

// CreateAccount registers one account with the given items (no organization items) on a server that runs.
func CreateAccount(ctx context.Context, opt Options, email, password string, kdf KDF, items []Item) (*Created, error) {
	hc := opt.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	c := &apiClient{base: strings.TrimRight(opt.BaseURL, "/"), hc: hc}
	local, _, _ := strings.Cut(email, "@")
	a, err := c.createAccount(ctx, accountSpec{name: local, password: password, kdf: kdf, email: email})
	if err != nil {
		return nil, err
	}
	if err := c.fillVault(ctx, a, items, nil, Key{}); err != nil {
		return nil, err
	}
	return &Created{Account: *a.result, UserKey: a.userKey, Hash: a.hash, AccessToken: a.token}, nil
}
