package totp

import (
	"net/netip"
	"strings"
)

// urlInfo holds the parts of a URL that rbw reads through the url crate.
type urlInfo struct {
	scheme  string
	host    string
	hasHost bool
	query   string
}

func isSpecialScheme(s string) bool {
	switch s {
	case "http", "https", "ws", "wss", "ftp", "file":
		return true
	}
	return false
}

// parseURL mimics url::Url::parse of the url crate 2.5.7 for the cases that
// matter here: whether the text parses, the scheme, the host and the query.
func parseURL(input string) (urlInfo, bool) {
	input = strings.TrimFunc(input, func(r rune) bool { return r <= 0x20 })
	input = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, input)

	end := 0
	for end < len(input) {
		c := input[end]
		isAlpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !isAlpha && (end == 0 || !(c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			break
		}
		end++
	}
	if end == 0 || end >= len(input) || input[end] != ':' {
		return urlInfo{}, false
	}
	u := urlInfo{scheme: strings.ToLower(input[:end])}
	rest := input[end+1:]
	special := isSpecialScheme(u.scheme)

	var hostPort string
	switch {
	case u.scheme == "file":
		return u, true
	case special:
		rest = strings.TrimLeft(rest, "/\\")
		hostPort, rest = splitAuthority(rest, true)
	case strings.HasPrefix(rest, "//"):
		hostPort, rest = splitAuthority(rest[2:], false)
	default:
		u.query = queryOf(rest)
		return u, true
	}

	if at := strings.LastIndexByte(hostPort, '@'); at >= 0 {
		hostPort = hostPort[at+1:]
		if hostPort == "" {
			return urlInfo{}, false
		}
	}
	host, ok := splitHostPort(hostPort, special)
	if !ok {
		return urlInfo{}, false
	}
	if special && host == "" {
		return urlInfo{}, false
	}
	u.host, u.hasHost = host, host != ""
	u.query = queryOf(rest)
	return u, true
}

func splitAuthority(s string, special bool) (authority, rest string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '/', '?', '#':
			return s[:i], s[i:]
		case '\\':
			if special {
				return s[:i], s[i:]
			}
		}
	}
	return s, ""
}

func queryOf(rest string) string {
	if h := strings.IndexByte(rest, '#'); h >= 0 {
		rest = rest[:h]
	}
	q := strings.IndexByte(rest, '?')
	if q < 0 {
		return ""
	}
	// An opaque path ends at the first '?' only; a hierarchical one too.
	return rest[q+1:]
}

func splitHostPort(hp string, special bool) (string, bool) {
	var host, port string
	if strings.HasPrefix(hp, "[") {
		closeIdx := strings.IndexByte(hp, ']')
		if closeIdx < 0 {
			return "", false
		}
		host = hp[:closeIdx+1]
		addr, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false
		}
		after := hp[closeIdx+1:]
		if after != "" {
			if after[0] != ':' {
				return "", false
			}
			port = after[1:]
		}
	} else {
		host = hp
		if c := strings.IndexByte(hp, ':'); c >= 0 {
			host, port = hp[:c], hp[c+1:]
		}
		if strings.ContainsAny(host, " #/<>?@[\\]^|\x00") {
			return "", false
		}
		if special && strings.ContainsAny(host, "%\x7f") {
			return "", false
		}
	}
	return host, validPort(port)
}

func validPort(p string) bool {
	if p == "" {
		return true
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
		if n > 65535 {
			return false
		}
	}
	return true
}

// queryPairs returns the last value of each key, like collecting
// url::Url::query_pairs into a HashMap.
func queryPairs(q string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		m[formDecode(k)] = formDecode(v)
	}
	return m
}

func formDecode(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return strings.ToValidUTF8(string(b), "�")
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}
