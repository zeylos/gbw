package totp

import (
	"errors"
	"strings"
	"unicode"
)

// Inverse tables of the base32 crate 0.5.1, indexed by byte minus '0'.
// A value of -1 marks a byte that is not valid.
var (
	invUpper    = buildInv(false, false)
	invUpperPad = buildInv(false, true)
	invLower    = buildInv(true, false)
	invLowerPad = buildInv(true, true)
)

func buildInv(lower, pad bool) [75]int8 {
	var t [75]int8
	for i := range t {
		t[i] = -1
	}
	for c := byte('2'); c <= '7'; c++ {
		t[c-'0'] = int8(c-'2') + 26
	}
	first := byte('A')
	if lower {
		first = 'a'
	}
	for i := range byte(26) {
		t[first+i-'0'] = int8(i)
	}
	if pad {
		t['='-'0'] = 0
	}
	return t
}

// decodeBase32 follows base32::decode of the base32 crate 0.5.1: it checks
// no length, no padding position and no trailing bits.
func decodeBase32(table *[75]int8, data string) ([]byte, bool) {
	for i := 0; i < len(data); i++ {
		if data[i] >= 0x80 {
			return nil, false
		}
	}
	unpadded := len(data)
	for i := 1; i <= min(6, len(data)); i++ {
		if data[len(data)-i] != '=' {
			break
		}
		unpadded--
	}
	outLen := unpadded * 5 / 8
	ret := make([]byte, 0, (len(data)+7)/8*5)
	for off := 0; off < len(data); off += 8 {
		chunk := data[off:min(off+8, len(data))]
		var buf [8]byte
		for i := 0; i < len(chunk); i++ {
			idx := int(chunk[i]) - '0'
			if idx < 0 || idx >= len(table) || table[idx] == -1 {
				clear(ret)
				return nil, false
			}
			buf[i] = byte(table[idx])
		}
		ret = append(ret,
			buf[0]<<3|buf[1]>>2,
			buf[1]<<6|buf[2]<<1|buf[3]>>4,
			buf[3]<<4|buf[4]>>1,
			buf[4]<<7|buf[5]<<2|buf[6]>>3,
			buf[6]<<5|buf[7],
		)
	}
	return ret[:outLen], true
}

// DecodeSecret decodes a base32 TOTP secret like rbw decode_totp_secret.
func DecodeSecret(s string) ([]byte, error) {
	s = strings.TrimFunc(s, unicode.IsSpace)
	s = strings.ReplaceAll(s, " ", "")
	for _, table := range []*[75]int8{&invUpper, &invUpperPad, &invLower, &invLowerPad} {
		if b, ok := decodeBase32(table, s); ok {
			return b, nil
		}
	}
	return nil, errors.New("totp secret was not valid base32")
}
