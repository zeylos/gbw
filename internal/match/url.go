package match

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrURL is the error of ParseURL.
var ErrURL = errors.New("invalid URL")

// URL is a parsed absolute URL. It follows the WHATWG URL Standard as the
// Rust url crate (2.5.7) implements it. A relative reference is an error.
type URL struct {
	scheme       string
	username     string
	password     string
	hasAuthority bool
	host         string
	port         int
	hasPort      bool
	path         []string
	opaque       string
	hasOpaque    bool
	query        string
	hasQuery     bool
	fragment     string
	hasFragment  bool
	// rawHost is the percent-decoded host text. It is set only when the host
	// has a non-ASCII rune; such a host matches by exact equality only.
	rawHost  string
	nonASCII bool
}

// maxURLLen is the longest input that ParseURL accepts. The Rust url crate has
// no limit.
const maxURLLen = 8192

var specialPorts = map[string]int{
	"ftp": 21, "file": -1, "http": 80, "https": 443, "ws": 80, "wss": 443,
}

func isSpecialScheme(s string) bool {
	_, ok := specialPorts[s]
	return ok
}

// IsSpecial reports whether the scheme is http, https, ws, wss, ftp or file.
func (u *URL) IsSpecial() bool { return isSpecialScheme(u.scheme) }

// Scheme returns the lowercase scheme.
func (u *URL) Scheme() string { return u.scheme }

// HostStr returns the serialised host. Like the Rust host_str, it reports no
// host when the host is empty.
func (u *URL) HostStr() (string, bool) {
	if !u.hasAuthority || u.host == "" {
		return "", false
	}
	return u.host, true
}

// Port returns the explicit port. A default port is elided at parse time.
func (u *URL) Port() (int, bool) { return u.port, u.hasPort }

// Path returns the serialised path.
func (u *URL) Path() string {
	if u.hasOpaque {
		return u.opaque
	}
	var b strings.Builder
	for _, s := range u.path {
		b.WriteByte('/')
		b.WriteString(s)
	}
	return b.String()
}

// Query returns the query without the leading question mark.
func (u *URL) Query() (string, bool) { return u.query, u.hasQuery }

// Fragment returns the fragment without the leading number sign.
func (u *URL) Fragment() (string, bool) { return u.fragment, u.hasFragment }

// String returns the serialisation (the href).
func (u *URL) String() string {
	var b strings.Builder
	b.WriteString(u.scheme)
	b.WriteByte(':')
	if u.hasAuthority {
		b.WriteString("//")
		if u.username != "" || u.password != "" {
			b.WriteString(u.username)
			if u.password != "" {
				b.WriteByte(':')
				b.WriteString(u.password)
			}
			b.WriteByte('@')
		}
		b.WriteString(u.host)
		if u.hasPort {
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(u.port))
		}
	} else if !u.hasOpaque && len(u.path) > 1 && u.path[0] == "" {
		b.WriteString("/.")
	}
	b.WriteString(u.Path())
	if u.hasQuery {
		b.WriteByte('?')
		b.WriteString(u.query)
	}
	if u.hasFragment {
		b.WriteByte('#')
		b.WriteString(u.fragment)
	}
	return b.String()
}

type urlState int

const (
	stSchemeStart urlState = iota
	stScheme
	stSpecialAuthoritySlashes
	stSpecialAuthorityIgnoreSlashes
	stPathOrAuthority
	stAuthority
	stHost
	stPort
	stFile
	stFileSlash
	stFileHost
	stPathStart
	stPath
	stOpaquePath
	stQuery
	stFragment
)

const eof rune = -1

func isASCIIAlpha(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }

func isWindowsDriveLetter(s string) bool {
	return len(s) == 2 && isASCIIAlpha(rune(s[0])) && (s[1] == ':' || s[1] == '|')
}

func isNormalizedWindowsDriveLetter(s string) bool {
	return isWindowsDriveLetter(s) && s[1] == ':'
}

func isSingleDot(s string) bool { return s == "." || strings.EqualFold(s, "%2e") }

func isDoubleDot(s string) bool {
	switch strings.ToLower(s) {
	case "..", ".%2e", "%2e.", "%2e%2e":
		return true
	}
	return false
}

// ParseURL parses an absolute URL as the WHATWG basic URL parser does,
// without a base URL.
func ParseURL(input string) (*URL, error) {
	if len(input) > maxURLLen {
		return nil, ErrURL
	}
	return parseURLUncapped(input)
}

func parseURLUncapped(input string) (*URL, error) {
	input = strings.Trim(input, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	rs := make([]rune, 0, len(input))
	for _, r := range input {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		rs = append(rs, r)
	}

	u := &URL{}
	var userB, passB, opaqueB, queryB, fragB strings.Builder
	state := stSchemeStart
	var buf strings.Builder
	atSeen, insideBrackets, passwordSeen := false, false, false
	special := false

	at := func(i int) rune {
		if i >= 0 && i < len(rs) {
			return rs[i]
		}
		return eof
	}
	remainingStartsWith := func(p int, r rune) bool { return at(p+1) == r }

	for p := 0; ; p++ {
		c := at(p)
		switch state {
		case stSchemeStart:
			if !isASCIIAlpha(c) {
				return nil, ErrURL
			}
			if c >= 'A' && c <= 'Z' {
				c += 0x20
			}
			buf.WriteRune(c)
			state = stScheme

		case stScheme:
			switch {
			case isASCIIAlpha(c) || isASCIIDigit(c) || c == '+' || c == '-' || c == '.':
				if c >= 'A' && c <= 'Z' {
					c += 0x20
				}
				buf.WriteRune(c)
			case c == ':':
				u.scheme = buf.String()
				buf.Reset()
				special = isSpecialScheme(u.scheme)
				switch {
				case u.scheme == "file":
					state = stFile
				case special:
					state = stSpecialAuthoritySlashes
				case remainingStartsWith(p, '/'):
					state = stPathOrAuthority
					p++
				default:
					u.hasOpaque = true
					state = stOpaquePath
				}
			default:
				return nil, ErrURL
			}

		case stSpecialAuthoritySlashes:
			state = stSpecialAuthorityIgnoreSlashes
			if c == '/' && remainingStartsWith(p, '/') {
				p++
			} else {
				p--
			}

		case stSpecialAuthorityIgnoreSlashes:
			if c != '/' && c != '\\' {
				state = stAuthority
				p--
			}

		case stPathOrAuthority:
			if c == '/' {
				state = stAuthority
			} else {
				state = stPath
				p--
			}

		case stAuthority:
			switch {
			case c == '@':
				b := buf.String()
				if atSeen {
					b = "%40" + b
				}
				atSeen = true
				var user, pass strings.Builder
				for _, r := range b {
					if r == ':' && !passwordSeen {
						passwordSeen = true
						continue
					}
					if passwordSeen {
						writeEncoded(&pass, r, userinfoSet)
					} else {
						writeEncoded(&user, r, userinfoSet)
					}
				}
				userB.WriteString(user.String())
				passB.WriteString(pass.String())
				buf.Reset()
			case c == eof || c == '/' || c == '?' || c == '#' || (special && c == '\\'):
				if atSeen && buf.Len() == 0 {
					return nil, ErrURL
				}
				p -= utf8.RuneCountInString(buf.String()) + 1
				buf.Reset()
				state = stHost
			default:
				buf.WriteRune(c)
			}

		case stHost:
			switch {
			case c == ':' && !insideBrackets:
				if buf.Len() == 0 {
					return nil, ErrURL
				}
				h, raw, err := parseHost(buf.String(), !special)
				if err != nil {
					return nil, ErrURL
				}
				u.host, u.hasAuthority = h, true
				u.rawHost, u.nonASCII = raw, raw != ""
				buf.Reset()
				state = stPort
			case c == eof || c == '/' || c == '?' || c == '#' || (special && c == '\\'):
				p--
				if special && buf.Len() == 0 {
					return nil, ErrURL
				}
				h, raw, err := parseHost(buf.String(), !special)
				if err != nil {
					return nil, ErrURL
				}
				u.host, u.hasAuthority = h, true
				u.rawHost, u.nonASCII = raw, raw != ""
				buf.Reset()
				state = stPathStart
			default:
				if c == '[' {
					insideBrackets = true
				}
				if c == ']' {
					insideBrackets = false
				}
				buf.WriteRune(c)
			}

		case stPort:
			switch {
			case isASCIIDigit(c):
				buf.WriteRune(c)
			case c == eof || c == '/' || c == '?' || c == '#' || (special && c == '\\'):
				if buf.Len() != 0 {
					n := 0
					for _, d := range buf.String() {
						n = n*10 + int(d-'0')
						if n > 65535 {
							return nil, ErrURL
						}
					}
					if def, ok := specialPorts[u.scheme]; !ok || def != n {
						u.port, u.hasPort = n, true
					}
					buf.Reset()
				}
				state = stPathStart
				p--
			default:
				return nil, ErrURL
			}

		case stFile:
			u.hasAuthority = true
			u.host = ""
			if c == '/' || c == '\\' {
				state = stFileSlash
			} else {
				state = stPath
				p--
			}

		case stFileSlash:
			if c == '/' || c == '\\' {
				state = stFileHost
			} else {
				state = stPath
				p--
			}

		case stFileHost:
			if c == eof || c == '/' || c == '\\' || c == '?' || c == '#' {
				p--
				switch {
				case isWindowsDriveLetter(buf.String()):
					state = stPath
				case buf.Len() == 0:
					u.host = ""
					state = stPathStart
				default:
					h, raw, err := parseHost(buf.String(), false)
					if err != nil {
						return nil, ErrURL
					}
					if h == "localhost" {
						h = ""
					}
					u.host = h
					u.rawHost, u.nonASCII = raw, raw != ""
					buf.Reset()
					state = stPathStart
				}
			} else {
				buf.WriteRune(c)
			}

		case stPathStart:
			switch {
			case special:
				state = stPath
				if c != '/' && c != '\\' {
					p--
				}
			case c == '?':
				u.hasQuery = true
				state = stQuery
			case c == '#':
				u.hasFragment = true
				state = stFragment
			case c != eof:
				state = stPath
				if c != '/' {
					p--
				}
			}

		case stPath:
			if c == eof || c == '/' || (special && c == '\\') || c == '?' || c == '#' {
				seg := buf.String()
				slash := c == '/' || (special && c == '\\')
				switch {
				case isDoubleDot(seg):
					u.shorten()
					if !slash {
						u.path = append(u.path, "")
					}
				case isSingleDot(seg):
					if !slash {
						u.path = append(u.path, "")
					}
				default:
					if u.scheme == "file" && len(u.path) == 0 && isWindowsDriveLetter(seg) {
						seg = seg[:1] + ":"
					}
					u.path = append(u.path, seg)
				}
				buf.Reset()
				switch c {
				case '?':
					u.hasQuery = true
					state = stQuery
				case '#':
					u.hasFragment = true
					state = stFragment
				}
			} else {
				writeEncoded(&buf, c, pathSet)
			}

		case stOpaquePath:
			switch c {
			case '?':
				u.hasQuery = true
				state = stQuery
			case '#':
				u.hasFragment = true
				state = stFragment
			case eof:
			default:
				writeEncoded(&opaqueB, c, c0Set)
			}

		case stQuery:
			switch c {
			case '#':
				u.hasFragment = true
				state = stFragment
			case eof:
			default:
				if special {
					writeEncoded(&queryB, c, specialQuerySet)
				} else {
					writeEncoded(&queryB, c, querySet)
				}
			}

		case stFragment:
			if c != eof {
				writeEncoded(&fragB, c, fragmentSet)
			}
		}
		if p >= len(rs) {
			break
		}
	}
	u.username, u.password = userB.String(), passB.String()
	u.opaque, u.query, u.fragment = opaqueB.String(), queryB.String(), fragB.String()
	return u, nil
}

func (u *URL) shorten() {
	if u.scheme == "file" && len(u.path) == 1 && isNormalizedWindowsDriveLetter(u.path[0]) {
		return
	}
	if len(u.path) > 0 {
		u.path = u.path[:len(u.path)-1]
	}
}
