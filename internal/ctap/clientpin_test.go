package ctap

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/locked"
)

func pinBuf(t testing.TB, s string) *locked.Buffer {
	t.Helper()
	b, err := locked.FromBytes([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	return b
}

var protocols = []PINProtocol{PINProtocol1, PINProtocol2}

func TestGetPINRetries(t *testing.T) {
	for _, p := range protocols {
		a := newSoftAuth(t, int(p), "1234")
		a.retries = 5
		r, err := GetPINRetries(context.Background(), a, p)
		if err != nil || r.Count != 5 || r.PowerCycle {
			t.Fatalf("%d: %v %+v", p, err, r)
		}
	}
}

func TestGetPINRetriesPowerCycle(t *testing.T) {
	ch := fakeCBOR(func([]byte) []byte { return ok(t, map[int]any{3: 0, 4: true}) })
	r, err := GetPINRetries(context.Background(), ch, PINProtocol2)
	if err != nil || r.Count != 0 || !r.PowerCycle {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestGetPINRetriesRefusesBadAnswers(t *testing.T) {
	for name, resp := range map[string][]byte{
		"no retries": ok(t, map[int]any{4: true}),
		"too many":   ok(t, map[int]any{3: 256}),
		"wrong type": ok(t, map[int]any{3: "x"}),
		"empty":      {},
		"no body":    {0},
		"trailing":   append(ok(t, map[int]any{3: 1}), 0),
	} {
		ch := fakeCBOR(func([]byte) []byte { return resp })
		if _, err := GetPINRetries(context.Background(), ch, PINProtocol1); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := GetPINRetries(context.Background(), fakeCBOR(nil), 5); !errors.Is(err, ErrUnsupportedPINProtocol) {
		t.Error("protocol 5")
	}
}

type fakeCBOR func(req []byte) []byte

func (f fakeCBOR) CBOR(_ context.Context, p []byte, _ func(byte)) ([]byte, error) { return f(p), nil }

func TestSessionAndTokenRoundTrip(t *testing.T) {
	for _, p := range protocols {
		a := newSoftAuth(t, int(p), "1234")
		s, err := NewSession(context.Background(), a, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, perm := range []bool{false, true} {
			tok, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{RPID: "example.com", Permissions: perm})
			if err != nil {
				t.Fatalf("protocol %d permissions %v: %v", p, perm, err)
			}
			if !bytes.Equal(bufBytes(t, tok.secret), a.token) {
				t.Errorf("protocol %d: wrong token", p)
			}
			tok.Destroy()
		}
		s.Destroy()
	}
}

func TestPINTokenRequestEncoding(t *testing.T) {
	fixedScalarKey(t, 2)
	fixedIV(t)
	a := newSoftAuth(t, 2, "1234")
	s, err := NewSession(context.Background(), a, PINProtocol2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{RPID: "example.com", Permissions: true}); err != nil {
		t.Fatal(err)
	}
	req := a.requests[len(a.requests)-1]
	head := unhex(t, "06"+"a6"+"0102"+"0209"+"03a5"+"0102"+"033818"+"2001")
	if !bytes.HasPrefix(req, head) {
		t.Fatalf("head %x", req[:24])
	}
	for _, want := range [][]byte{append([]byte{0x06, 0x58, 0x20}, seq(0, 16)...), {0x09, 0x02, 0x0a, 0x6b}} {
		if !bytes.Contains(req, want) {
			t.Errorf("no %x in %x", want, req)
		}
	}
	if !bytes.HasSuffix(req, []byte("example.com")) {
		t.Error("rpId is not last")
	}
}

func TestPINTokenWithoutPermissionsUsesSubcommand5(t *testing.T) {
	a := newSoftAuth(t, 1, "1234")
	s, _ := NewSession(context.Background(), a, PINProtocol1)
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); err != nil {
		t.Fatal(err)
	}
	req := a.requests[len(a.requests)-1]
	if req[1] != 0xa4 || req[2] != 0x01 || req[4] != 0x02 || req[5] != 0x05 {
		t.Fatalf("%x", req[:8])
	}
	if bytes.Contains(req, []byte("example.com")) {
		t.Error("rpId sent")
	}
}

func TestWrongPINGivesErrorAndDeadSession(t *testing.T) {
	for _, p := range protocols {
		a := newSoftAuth(t, int(p), "1234")
		s, _ := NewSession(context.Background(), a, p)
		_, err := s.PINToken(context.Background(), a, pinBuf(t, "9999"), TokenRequest{})
		var se *StatusError
		if !errors.As(err, &se) || se.Code != StatusPINInvalid || !errors.Is(err, ErrPINInvalid) || !errors.Is(err, ErrUserVerificationRequired) {
			t.Fatalf("%v", err)
		}
		if a.retries != 7 {
			t.Errorf("retries %d", a.retries)
		}
		n := len(a.requests)
		if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); !errors.Is(err, ErrSessionUsed) {
			t.Fatalf("second use: %v", err)
		}
		if len(a.requests) != n {
			t.Error("a dead session did device I/O")
		}
		if _, err := s.HMACSecretOutput(nil); !errors.Is(err, ErrSessionUsed) {
			t.Errorf("output: %v", err)
		}
	}
}

func TestPINTokenStatusCodes(t *testing.T) {
	cases := []struct {
		code byte
		is   error
		uv   bool
	}{
		{0x31, ErrPINInvalid, true}, {0x32, ErrPINBlocked, true}, {0x33, ErrPINAuthInvalid, true},
		{0x34, ErrPINAuthBlocked, true}, {0x35, ErrPINNotSet, true}, {0x36, ErrPINRequired, true},
		{0x37, ErrPINPolicyViolation, false}, {0x30, ErrNotAllowed, false}, {0x40, ErrUnauthorizedPermission, false},
	}
	for _, c := range cases {
		a := newSoftAuth(t, 2, "1234")
		s, err := NewSession(context.Background(), a, PINProtocol2)
		if err != nil {
			t.Fatal(err)
		}
		a.forceCode = c.code
		_, err = s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{})
		var se *StatusError
		if !errors.As(err, &se) || se.Code != c.code || !errors.Is(err, c.is) || errors.Is(err, ErrUserVerificationRequired) != c.uv {
			t.Errorf("0x%02x: %v", c.code, err)
		}
		if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); !errors.Is(err, ErrSessionUsed) {
			t.Errorf("0x%02x: session alive", c.code)
		}
	}
}

func TestBlockedPINAfterRetriesRunOut(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	a.retries = 0
	s, _ := NewSession(context.Background(), a, PINProtocol2)
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); !errors.Is(err, ErrPINBlocked) {
		t.Fatalf("%v", err)
	}
}

func TestPINFormatIsCheckedBeforeDeviceIO(t *testing.T) {
	cases := []struct {
		name, pin string
		err       error
	}{
		{"three characters", "123", ErrPINTooShort},
		{"one character", "x", ErrPINTooShort},
		{"four characters", "1234", nil},
		{"63 bytes", strings.Repeat("a", 63), nil},
		{"64 bytes", strings.Repeat("a", 64), ErrPINTooLong},
		{"accent", "12é4", nil},
		{"umlauts", "pässwört", nil},
		{"trailing accent", "1234é", nil},
		{"four wide characters", "日本語字", nil},
		{"four emoji", "😀😀😀😀", nil},
		{"63 bytes with multi-byte characters", strings.Repeat("é", 31) + "a", nil},
		{"64 bytes with multi-byte characters", strings.Repeat("é", 32), ErrPINTooLong},
		{"three code points, six bytes", "ééé", ErrPINTooShort},
		{"three emoji, twelve bytes", "😀😀😀", ErrPINTooShort},
		{"0xff byte", "1234\xff", ErrPINInvalidChars},
		{"truncated sequence", "1234\xc3", ErrPINInvalidChars},
		{"overlong sequence", "1234\xc0\xaf", ErrPINInvalidChars},
		{"surrogate", "1234\xed\xa0\x80", ErrPINInvalidChars},
		{"newline", "1234\n", ErrPINInvalidChars},
		{"tab", "12\t34", ErrPINInvalidChars},
		{"NUL", "1234\x00", ErrPINInvalidChars},
		{"delete", "1234\x7f", ErrPINInvalidChars},
		{"U+0085", "1234\u0085", ErrPINInvalidChars},
		{"space is allowed", "12 34", nil},
		{"U+FFFD itself is valid UTF-8", "123\ufffd", nil},
		{"invalid beats length", "\xff", ErrPINInvalidChars},
		{"invalid beats too long", strings.Repeat("é", 40) + "\xff", ErrPINInvalidChars},
		{"too long", strings.Repeat("é", 40), ErrPINTooLong},
	}
	for _, c := range cases {
		if err := ValidatePIN(pinBuf(t, c.pin)); !errors.Is(err, c.err) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	a := newSoftAuth(t, 2, "1234")
	s, _ := NewSession(context.Background(), a, PINProtocol2)
	n := len(a.requests)
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "12\n4"), TokenRequest{}); !errors.Is(err, ErrPINInvalidChars) {
		t.Fatalf("%v", err)
	}
	if len(a.requests) != n {
		t.Error("device I/O for a bad PIN format")
	}
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); err != nil {
		t.Errorf("session lost after a format error: %v", err)
	}
	if err := ValidatePIN(nil); err == nil {
		t.Error("nil buffer")
	}
}

func TestPINTokenRefusesBadRPID(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, _ := NewSession(context.Background(), a, PINProtocol2)
	for _, id := range []string{"", strings.Repeat("a", 256)} {
		if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{RPID: id, Permissions: true}); !errors.Is(err, ErrBadRPID) {
			t.Errorf("%d: %v", len(id), err)
		}
	}
}

func TestNewSessionRefusesBadKeys(t *testing.T) {
	good := newSoftAuth(t, 2, "1234").coseKey()
	bad := map[int]any{1: 2, 3: -25, -1: 1, -2: good[-2], -3: bytes.Repeat([]byte{1}, 32)}
	for name, resp := range map[string][]byte{
		"off curve":     ok(t, map[int]any{1: bad}),
		"no key":        ok(t, map[int]any{2: 1}),
		"key is a text": ok(t, map[int]any{1: "x"}),
		"status":        {0x36},
	} {
		if _, err := NewSession(context.Background(), fakeCBOR(func([]byte) []byte { return resp }), PINProtocol2); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := NewSession(context.Background(), fakeCBOR(nil), 0); !errors.Is(err, ErrUnsupportedPINProtocol) {
		t.Error("protocol 0")
	}
}

func TestPINTokenRefusesBadTokenAnswers(t *testing.T) {
	for name, tokenResp := range map[string]func(a *softAuth) []byte{
		"no token":          func(a *softAuth) []byte { return ok(t, map[int]any{3: 1}) },
		"short":             func(a *softAuth) []byte { return ok(t, map[int]any{2: make([]byte, 20)}) },
		"huge":              func(a *softAuth) []byte { return ok(t, map[int]any{2: make([]byte, 200)}) },
		"token is text":     func(a *softAuth) []byte { return ok(t, map[int]any{2: "abc"}) },
		"token of 48 bytes": func(a *softAuth) []byte { return ok(t, map[int]any{2: make([]byte, 32+16)}) },
	} {
		a := newSoftAuth(t, 2, "1234")
		s, _ := NewSession(context.Background(), a, PINProtocol2)
		ch := fakeCBOR(func([]byte) []byte { return tokenResp(a) })
		if name == "token of 48 bytes" {
			ch = fakeCBOR(func([]byte) []byte { return ok(t, map[int]any{2: make([]byte, 16+48)}) })
		}
		if _, err := s.PINToken(context.Background(), ch, pinBuf(t, "1234"), TokenRequest{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSessionDestroy(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, _ := NewSession(context.Background(), a, PINProtocol2)
	s.Destroy()
	s.Destroy()
	if _, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{}); !errors.Is(err, ErrSessionUsed) {
		t.Fatalf("%v", err)
	}
	var nilSession *Session
	nilSession.Destroy()
	(*Token)(nil).Destroy()
}

func TestInfoHelpers(t *testing.T) {
	i, err := ParseInfo(yubiInfo())
	if err != nil {
		t.Fatal(err)
	}
	if !i.ClientPINSupported() || !i.ClientPINSet() || i.PinUvAuthTokenSupported() || !i.ResidentKeys() || !i.HasHMACSecret() || i.HasExtension("x") {
		t.Fatalf("%+v", i)
	}
	if i.ForcePINChange {
		t.Error("forcePinChange")
	}
	m := map[int]any{1: []string{"FIDO_2_1"}, 4: map[string]bool{"clientPin": false, "pinUvAuthToken": true}, 12: true}
	i, err = ParseInfo(ok(t, m))
	if err != nil || !i.ClientPINSupported() || i.ClientPINSet() || !i.PinUvAuthTokenSupported() || !i.ForcePINChange {
		t.Fatalf("%v %+v", err, i)
	}
}

func FuzzClientPINResponse(f *testing.F) {
	key := newSoftAuth(f, 2, "1234").coseKey()
	f.Add(ok(f, map[int]any{3: 8, 4: false}))
	f.Add(ok(f, map[int]any{1: key}))
	f.Add(ok(f, map[int]any{2: make([]byte, 48)}))
	f.Add([]byte{0, 0xa1, 0x02, 0x58, 0x30})
	f.Add([]byte{0x31})
	z, _ := locked.FromBytes(seq(1, 32))
	shared2, _ := newSharedSecret(PINProtocol2, z)
	z2, _ := locked.FromBytes(seq(1, 32))
	shared1, _ := newSharedSecret(PINProtocol1, z2)
	f.Fuzz(func(t *testing.T, resp []byte) {
		body, err := splitStatus(resp)
		if err != nil {
			return
		}
		if r, err := parseRetries(body); err == nil && r.Count > maxRetries {
			t.Fatalf("retries %d", r.Count)
		}
		if k, err := parseKeyAgreement(body); err == nil && !onCurve(k) {
			t.Fatal("key off the curve")
		}
		enc, err := parseEncryptedToken(body)
		if err != nil {
			return
		}
		for p, sh := range map[PINProtocol]*locked.Buffer{PINProtocol1: shared1, PINProtocol2: shared2} {
			sh.With(func(s []byte) error {
				if buf, err := p.decrypt(s, enc); err == nil {
					if buf.Len() == 0 || buf.Len() > maxCipherBytes {
						t.Fatalf("plaintext of %d bytes", buf.Len())
					}
					buf.Destroy()
				}
				return nil
			})
		}
	})
}

func TestTokenLengthDependsOnTheProtocol(t *testing.T) {
	for _, c := range []struct {
		proto, n int
		wantOK   bool
	}{{1, 16, true}, {1, 32, true}, {2, 32, true}, {2, 16, false}} {
		a := newSoftAuth(t, c.proto, "1234")
		a.token = bytes.Repeat([]byte{0x42}, c.n)
		s, err := NewSession(context.Background(), a, PINProtocol(c.proto))
		if err != nil {
			t.Fatal(err)
		}
		tok, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{})
		if (err == nil) != c.wantOK {
			t.Errorf("protocol %d, %d bytes: %v", c.proto, c.n, err)
		}
		tok.Destroy()
		s.Destroy()
	}
}

func TestPINMinimumLengthOfTheDevice(t *testing.T) {
	if err := ValidatePINMin(pinBuf(t, "12345"), 6); !errors.Is(err, ErrPINTooShort) {
		t.Errorf("short for the device: %v", err)
	}
	if err := ValidatePINMin(pinBuf(t, "123456"), 6); err != nil {
		t.Errorf("exact: %v", err)
	}
	if err := ValidatePINMin(pinBuf(t, "äöüßéà"), 6); err != nil {
		t.Errorf("six code points, twelve bytes: %v", err)
	}
	if err := ValidatePINMin(pinBuf(t, "äöüßé"), 6); !errors.Is(err, ErrPINTooShort) {
		t.Errorf("five code points, ten bytes: %v", err)
	}
	if err := ValidatePINMin(pinBuf(t, "1\n3456"), 4); !errors.Is(err, ErrPINInvalidChars) {
		t.Errorf("control character: %v", err)
	}
}

func TestInvalidCharsErrorTellsTheUserWhatHappened(t *testing.T) {
	msg := ErrPINInvalidChars.Error()
	if !strings.Contains(msg, "UTF-8") || !strings.Contains(msg, "control character") || !strings.Contains(msg, "not sent to the key") {
		t.Error(msg)
	}
}

func TestPINIsNotNormalized(t *testing.T) {
	composed, decomposed := "caf\u00e9!", "cafe\u0301!"
	for _, pin := range []string{composed, decomposed} {
		if err := ValidatePIN(pinBuf(t, pin)); err != nil {
			t.Fatalf("%q: %v", pin, err)
		}
	}
	for _, proto := range []int{1, 2} {
		a := newSoftAuth(t, proto, composed)
		s, err := NewSession(context.Background(), a, PINProtocol(proto))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.PINToken(context.Background(), a, pinBuf(t, decomposed), TokenRequest{}); !errors.Is(err, ErrPINInvalid) {
			t.Errorf("protocol %d, other Unicode form: %v", proto, err)
		}
		s.Destroy()
		a = newSoftAuth(t, proto, composed)
		s, _ = NewSession(context.Background(), a, PINProtocol(proto))
		tok, err := s.PINToken(context.Background(), a, pinBuf(t, composed), TokenRequest{})
		if err != nil {
			t.Errorf("protocol %d, same form: %v", proto, err)
		}
		tok.Destroy()
		s.Destroy()
	}
}

func FuzzValidatePIN(f *testing.F) {
	for _, s := range []string{"1234", "pässwört", "日本語字", "😀😀😀😀", "1234\n", "\xff\xfe", "", strings.Repeat("é", 32)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, pin []byte) {
		n, err := validatePINBytes(pin)
		if err != nil {
			return
		}
		if !utf8.Valid(pin) || n < MinPINLength || len(pin) > MaxPINBytes || n != utf8.RuneCount(pin) {
			t.Fatalf("accepted %q (%d code points)", pin, n)
		}
		for _, r := range string(pin) {
			if unicode.IsControl(r) {
				t.Fatalf("accepted control character in %q", pin)
			}
		}
	})
}

func TestRetriesIgnoreUVRetries(t *testing.T) {
	body := ok(t, map[int]any{3: 5, 4: true, 5: 3})
	r, err := parseRetries(body[1:])
	if err != nil || r.Count != 5 || !r.PowerCycle {
		t.Fatalf("%v %+v", err, r)
	}
}
