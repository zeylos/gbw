package api

import (
	"context"
	"errors"
)

// WithRefresh calls fn with the access token. When fn returns ErrRequestUnauthorized, it exchanges the
// refresh token and calls fn one more time, as rbw with_exchange_refresh_token does. It returns the new
// access token when the exchange worked, also when the second call fails, so that the caller can store it.
// It checks the status of the refresh response; rbw does not.
func (c *Client) WithRefresh(ctx context.Context, access, refresh string, fn func(access string) error) (newAccess string, err error) {
	err = fn(access)
	if !errors.Is(err, ErrRequestUnauthorized) {
		return "", err
	}
	newAccess, rerr := c.RefreshToken(ctx, refresh)
	if rerr != nil {
		return "", rerr
	}
	return newAccess, fn(newAccess)
}
