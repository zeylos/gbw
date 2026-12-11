package match

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errHost = errors.New("invalid host")

func isForbiddenHostRune(r rune) bool {
	switch r {
	case 0, '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|':
		return true
	}
	return false
}

func isForbiddenDomainRune(r rune) bool {
	return isForbiddenHostRune(r) || r <= 0x1f || r == '%' || r == 0x7f
}

// parseHost follows the WHATWG host parser. It returns the serialised host.
// The second result is the raw host text, set only for a non-ASCII domain.
func parseHost(input string, opaque bool) (string, string, error) {
	if strings.HasPrefix(input, "[") {
		if !strings.HasSuffix(input, "]") {
			return "", "", errHost
		}
		addr, ok := parseIPv6(input[1 : len(input)-1])
		if !ok {
			return "", "", errHost
		}
		return "[" + serializeIPv6(addr) + "]", "", nil
	}
	if opaque {
		for _, r := range input {
			if isForbiddenHostRune(r) {
				return "", "", errHost
			}
		}
		return percentEncode(input, c0Set), "", nil
	}
	domain := strings.ToValidUTF8(string(percentDecode(input)), "�")
	ascii, ok := domainToASCII(domain)
	raw := ""
	if !isASCII(domain) {
		raw = asciiLower(domain)
	}
	if !ok || ascii == "" {
		return "", "", errHost
	}
	for _, r := range ascii {
		if isForbiddenDomainRune(r) {
			return "", "", errHost
		}
	}
	if endsInANumber(ascii) {
		v, ok := parseIPv4(ascii)
		if !ok {
			return "", "", errHost
		}
		return serializeIPv4(v), "", nil
	}
	return ascii, raw, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 0x20
		}
		b.WriteByte(c)
	}
	return b.String()
}

// domainToASCII lowercases ASCII letters only and encodes each label with a
// non-ASCII rune as raw punycode. It applies no Unicode case folding and no
// compatibility mapping, so it never maps a non-ASCII host onto an ASCII host
// that the Rust url crate keeps distinct. The matcher compares such hosts by
// exact text.
func domainToASCII(domain string) (string, bool) {
	if isASCII(domain) {
		return asciiLower(domain), true
	}
	var out []string
	for _, label := range strings.Split(domain, ".") {
		if isASCII(label) {
			out = append(out, asciiLower(label))
			continue
		}
		enc, ok := punycodeEncode([]rune(asciiLower(label)))
		if !ok {
			return "", false
		}
		out = append(out, "xn--"+enc)
	}
	return strings.Join(out, "."), true
}

func endsInANumber(s string) bool {
	parts := strings.Split(s, ".")
	if parts[len(parts)-1] == "" {
		if len(parts) == 1 {
			return false
		}
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last != "" && strings.Trim(last, "0123456789") == "" {
		return true
	}
	_, ok := parseIPv4Number(last)
	return ok
}

// parseIPv4Number saturates the value at 1<<40 so that overflow is detected later.
func parseIPv4Number(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	radix := 10
	if len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X") {
		s, radix = s[2:], 16
	} else if len(s) >= 2 && s[0] == '0' {
		s, radix = s[1:], 8
	}
	if s == "" {
		return 0, true
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		d := unhex(s[i])
		if d < 0 || d >= radix {
			return 0, false
		}
		if v < 1<<40 {
			v = v*uint64(radix) + uint64(d)
		}
	}
	if v > 1<<40 {
		v = 1 << 40
	}
	return v, true
}

func parseIPv4(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if parts[len(parts)-1] == "" && len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return 0, false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, ok := parseIPv4Number(p)
		if !ok {
			return 0, false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return 0, false
		}
	}
	last := nums[len(nums)-1]
	limit := uint64(1) << (8 * uint(5-len(nums)))
	if last >= limit {
		return 0, false
	}
	v := last
	for i, n := range nums[:len(nums)-1] {
		v += n << (8 * uint(3-i))
	}
	return uint32(v), true
}

func serializeIPv4(v uint32) string {
	return strconv.Itoa(int(v>>24)) + "." + strconv.Itoa(int(v>>16&255)) + "." +
		strconv.Itoa(int(v>>8&255)) + "." + strconv.Itoa(int(v&255))
}

func parseIPv6(in string) ([8]uint16, bool) {
	var addr [8]uint16
	piece := 0
	compress := -1
	p := 0
	at := func(i int) int {
		if i < len(in) {
			return int(in[i])
		}
		return -1
	}
	if at(p) == ':' {
		if at(p+1) != ':' {
			return addr, false
		}
		p += 2
		piece++
		compress = piece
	}
	for at(p) != -1 {
		if piece == 8 {
			return addr, false
		}
		if at(p) == ':' {
			if compress != -1 {
				return addr, false
			}
			p++
			piece++
			compress = piece
			continue
		}
		value, length := 0, 0
		for length < 4 && at(p) != -1 && unhex(byte(at(p))) >= 0 {
			value = value*16 + unhex(byte(at(p)))
			p++
			length++
		}
		if at(p) == '.' {
			if length == 0 {
				return addr, false
			}
			p -= length
			if piece > 6 {
				return addr, false
			}
			seen := 0
			for at(p) != -1 {
				v4 := -1
				if seen > 0 {
					if at(p) == '.' && seen < 4 {
						p++
					} else {
						return addr, false
					}
				}
				if at(p) == -1 || at(p) < '0' || at(p) > '9' {
					return addr, false
				}
				for at(p) >= '0' && at(p) <= '9' {
					n := at(p) - '0'
					switch {
					case v4 == -1:
						v4 = n
					case v4 == 0:
						return addr, false
					default:
						v4 = v4*10 + n
					}
					if v4 > 255 {
						return addr, false
					}
					p++
				}
				addr[piece] = addr[piece]*0x100 + uint16(v4)
				seen++
				if seen == 2 || seen == 4 {
					piece++
				}
			}
			if seen != 4 {
				return addr, false
			}
			break
		} else if at(p) == ':' {
			p++
			if at(p) == -1 {
				return addr, false
			}
		} else if at(p) != -1 {
			return addr, false
		}
		addr[piece] = uint16(value)
		piece++
	}
	if compress != -1 {
		swaps := piece - compress
		piece = 7
		for piece != 0 && swaps > 0 {
			addr[piece], addr[compress+swaps-1] = addr[compress+swaps-1], addr[piece]
			piece--
			swaps--
		}
	} else if piece != 8 {
		return addr, false
	}
	return addr, true
}

func serializeIPv6(a [8]uint16) string {
	bestStart, bestLen := -1, 1
	for i := 0; i < 8; {
		if a[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && a[j] == 0 {
			j++
		}
		if j-i > bestLen {
			bestStart, bestLen = i, j-i
		}
		i = j
	}
	var b strings.Builder
	ignore0 := false
	for i := 0; i < 8; i++ {
		if ignore0 && a[i] == 0 {
			continue
		}
		ignore0 = false
		if bestStart == i {
			if i == 0 {
				b.WriteString("::")
			} else {
				b.WriteString(":")
			}
			ignore0 = true
			continue
		}
		b.WriteString(strconv.FormatUint(uint64(a[i]), 16))
		if i != 7 {
			b.WriteByte(':')
		}
	}
	return b.String()
}
