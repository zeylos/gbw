package match

import "strings"

// NeedleKind tells which form a needle has.
type NeedleKind int

// Needle kinds, in the order that ParseNeedle tests them.
const (
	NeedleName NeedleKind = iota
	NeedleURI
	NeedleUUID
)

// Needle is a parsed search argument.
type Needle struct {
	Kind NeedleKind
	// Raw is the argument as typed. It is the name for the UUID fallback.
	Raw string
	URL *URL
	// UUID holds the 16 bytes when Kind is NeedleUUID.
	UUID [16]byte
}

// String returns the text that rbw shows in error messages: the normalised
// URL for a URI needle, the argument for the other kinds.
func (n Needle) String() string {
	if n.Kind == NeedleURI {
		return n.URL.String()
	}
	return n.Raw
}

// ParseNeedle classifies the argument like rbw: UUID, then special-scheme URL,
// then name.
func ParseNeedle(s string) Needle {
	if id, ok := ParseUUID(s); ok {
		return Needle{Kind: NeedleUUID, Raw: s, UUID: id}
	}
	if u, err := ParseURL(s); err == nil && u.IsSpecial() {
		return Needle{Kind: NeedleURI, Raw: s, URL: u}
	}
	return Needle{Kind: NeedleName, Raw: s}
}

// ParseUUID accepts the forms of Rust Uuid::parse_str: simple, hyphenated,
// braced and urn:uuid:, in any case.
func ParseUUID(s string) ([16]byte, bool) {
	switch {
	case len(s) == 32:
		return parseHex(s, false)
	case len(s) == 36:
		return parseHex(s, true)
	case len(s) == 38 && s[0] == '{' && s[37] == '}':
		return parseHex(s[1:37], true)
	case len(s) == 45 && strings.HasPrefix(s, "urn:uuid:"):
		return parseHex(s[9:], true)
	}
	return [16]byte{}, false
}

func parseHex(s string, hyphens bool) ([16]byte, bool) {
	var out [16]byte
	if hyphens {
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return out, false
		}
		s = s[:8] + s[9:13] + s[14:18] + s[19:23] + s[24:]
	}
	for i := 0; i < 16; i++ {
		h, l := unhex(s[2*i]), unhex(s[2*i+1])
		if h < 0 || l < 0 {
			return out, false
		}
		out[i] = byte(h<<4 | l)
	}
	return out, true
}
