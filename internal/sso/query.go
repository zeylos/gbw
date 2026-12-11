package sso

import (
	"net/url"
	"strings"
)

// parseQuery decodes a query string without the semicolon rule of net/url. A semicolon in the string is an error.
func parseQuery(raw string) (map[string][]string, error) {
	if strings.Contains(raw, ";") {
		return nil, errBadQuery{}
	}
	return url.ParseQuery(raw)
}

type errBadQuery struct{}

func (errBadQuery) Error() string { return "sso: bad query" }
