package ctap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func header(flags byte, counter uint32) []byte {
	d := make([]byte, 37)
	for i := 0; i < 32; i++ {
		d[i] = byte(i)
	}
	d[32] = flags
	binary.BigEndian.PutUint32(d[33:], counter)
	return d
}

func attested(t testing.TB, idLen int, coseKey []byte) []byte {
	b := make([]byte, 16)
	b = binary.BigEndian.AppendUint16(b, uint16(idLen))
	b = append(b, make([]byte, idLen)...)
	return append(b, coseKey...)
}

func TestParseAuthDataFlags(t *testing.T) {
	ext := mustCBOR(t, map[string]any{"hmac-secret": []byte{1, 2}})
	keyAT := mustCBOR(t, map[int]any{1: 2, 3: -7})
	cases := []struct {
		name    string
		data    []byte
		flags   byte
		uv, up  bool
		entries int
		fail    bool
	}{
		{"UP only", header(FlagUP, 5), FlagUP, false, true, 0, false},
		{"UP and UV", header(FlagUP|FlagUV, 5), FlagUP | FlagUV, true, true, 0, false},
		{"no UP", header(0, 5), 0, false, false, 0, false},
		{"ED with a map", append(header(FlagUP|FlagED, 5), ext...), FlagUP | FlagED, false, true, 1, false},
		{"ED without bytes", header(FlagUP|FlagED, 5), 0, false, false, 0, true},
		{"ED with an array", append(header(FlagUP|FlagED, 5), 0x81, 0x01), 0, false, false, 0, true},
		{"ED with null", append(header(FlagUP|FlagED, 5), 0xf6), 0, false, false, 0, true},
		{"ED with a map and trailing byte", append(append(header(FlagUP|FlagED, 5), ext...), 0), 0, false, false, 0, true},
		{"ED with two maps", append(append(header(FlagUP|FlagED, 5), ext...), ext...), 0, false, false, 0, true},
		{"bytes without ED", append(header(FlagUP, 5), ext...), 0, false, false, 0, true},
		{"AT skipped", append(header(FlagUP|FlagAT, 5), attested(t, 3, keyAT)...), FlagUP | FlagAT, false, true, 0, false},
		{"AT and ED", append(append(header(FlagUP|FlagAT|FlagED, 5), attested(t, 3, keyAT)...), ext...), FlagUP | FlagAT | FlagED, false, true, 1, false},
		{"AT and trailing", append(append(header(FlagUP|FlagAT, 5), attested(t, 3, keyAT)...), 0), 0, false, false, 0, true},
		{"AT cut in the header", append(header(FlagAT, 5), make([]byte, 10)...), 0, false, false, 0, true},
		{"AT id longer than data", append(header(FlagAT, 5), attested(t, 300, nil)[:40]...), 0, false, false, 0, true},
		{"AT id length zero", append(header(FlagAT, 5), attested(t, 0, keyAT)...), 0, false, false, 0, true},
		{"AT id too long", append(header(FlagAT, 5), attested(t, 1024, keyAT)...), 0, false, false, 0, true},
		{"AT without key", append(header(FlagAT, 5), attested(t, 3, nil)...), 0, false, false, 0, true},
		{"AT with a cut key", append(header(FlagAT, 5), attested(t, 3, keyAT[:3])...), 0, false, false, 0, true},
		{"short", make([]byte, 36), 0, false, false, 0, true},
		{"empty", nil, 0, false, false, 0, true},
		{"too long", append(header(FlagUP, 0), make([]byte, 5000)...), 0, false, false, 0, true},
		{"duplicate extension name", append(header(FlagED, 5), 0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02), 0, false, false, 0, true},
	}
	for _, c := range cases {
		a, err := ParseAuthData(c.data)
		if c.fail {
			if err == nil || !errors.Is(err, ErrMalformedResponse) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if a.Flags != c.flags || a.UserVerified() != c.uv || a.UserPresent() != c.up || len(a.Extensions) != c.entries || a.Counter != 5 {
			t.Errorf("%s: %+v", c.name, a)
		}
		if !bytes.Equal(a.RPIDHash[:], header(0, 0)[:32]) {
			t.Errorf("%s: rpIdHash", c.name)
		}
	}
}

func TestParseAuthDataRefusesTooManyExtensions(t *testing.T) {
	m := map[string]any{}
	for i := 0; i < 17; i++ {
		m[string(rune('a'+i))] = 1
	}
	if _, err := ParseAuthData(append(header(FlagED, 0), mustCBOR(t, m)...)); err == nil {
		t.Error("17 entries")
	}
	if _, err := ParseAuthData(append(header(FlagED, 0), mustCBOR(t, map[string]any{string(make([]byte, 65)): 1})...)); err == nil {
		t.Error("long name")
	}
}

func FuzzAuthData(f *testing.F) {
	ext := mustCBOR(f, map[string]any{"hmac-secret": make([]byte, 48)})
	f.Add(header(FlagUP, 1))
	f.Add(append(header(FlagUP|FlagED, 1), ext...))
	f.Add(append(header(FlagAT|FlagED, 1), attested(f, 3, mustCBOR(f, map[int]any{1: 2}))...))
	f.Add(append(header(FlagUP, 1), 0xa0))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ParseAuthData(data)
		if err != nil {
			return
		}
		if len(data) < 37 || len(data) > maxAuthData || len(a.Extensions) > maxExtensionEntries {
			t.Fatalf("bounds: %d bytes, %d extensions", len(data), len(a.Extensions))
		}
		if a.Flags&FlagED == 0 && a.Extensions != nil {
			t.Fatal("extensions without ED")
		}
	})
}
