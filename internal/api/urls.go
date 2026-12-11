package api

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// NotificationsHubURL returns the WebSocket URL of the notifications hub. It maps https to wss and http to ws.
// The result holds the access token: never log it, or an error that contains it.
func (c *Client) NotificationsHubURL(accessToken string) (string, error) {
	return NotificationsHubURL(c.o.NotificationsURL, accessToken)
}

// NotificationsHubURL builds <notifications>/hub?access_token=<token> with the WebSocket scheme.
func NotificationsHubURL(notificationsURL, accessToken string) (string, error) {
	u, err := url.Parse(strings.TrimRight(notificationsURL, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("api: invalid notifications URL")
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("api: the notifications URL must use http or https")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/hub"
	u.RawPath = ""
	u.RawQuery = "access_token=" + url.QueryEscape(accessToken)
	u.Fragment = ""
	return u.String(), nil
}

// SSOChallenge returns the PKCE S256 code challenge of a verifier.
func SSOChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func escapeComponent(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// SSOURL returns the web vault URL that the browser opens for the SSO login.
func (c *Client) SSOURL(ssoID, state, challenge, redirectURI string) string {
	return SSOURL(c.o.UIURL, ssoID, state, challenge, redirectURI)
}

// SSOURL builds <ui>/#/sso?clientId=cli&redirectUri=...&state=...&codeChallenge=...&identifier=...
func SSOURL(uiURL, ssoID, state, challenge, redirectURI string) string {
	return uiURL + "/#/sso?clientId=cli&redirectUri=" + escapeComponent(redirectURI) +
		"&state=" + escapeComponent(state) + "&codeChallenge=" + escapeComponent(challenge) +
		"&identifier=" + escapeComponent(ssoID)
}
