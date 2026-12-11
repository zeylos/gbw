package ctap

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func topKeys(t testing.TB, payload []byte) []uint64 {
	t.Helper()
	b := payload[1:]
	n := int(b[0] & 0x1f)
	if b[0]>>5 != 5 || n >= 24 {
		t.Fatalf("not a small map: %x", b[0])
	}
	b = b[1:]
	var keys []uint64
	for i := 0; i < n; i++ {
		var k uint64
		var err error
		if b, err = cbor.UnmarshalFirst(b, &k); err != nil {
			t.Fatal(err)
		}
		var skip cbor.RawMessage
		if b, err = cbor.UnmarshalFirst(b, &skip); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func openSession(t testing.TB, a *softAuth, p PINProtocol) (*Session, *Token) {
	t.Helper()
	s, err := NewSession(context.Background(), a, p)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.PINToken(context.Background(), a, pinBuf(t, "1234"), TokenRequest{RPID: "example.com", Permissions: true})
	if err != nil {
		t.Fatal(err)
	}
	return s, tok
}

func TestHMACSecretRoundTrip(t *testing.T) {
	for _, p := range protocols {
		a := newSoftAuth(t, int(p), "1234")
		s, tok := openSession(t, a, p)
		var salt [32]byte
		copy(salt[:], seq(0x10, 32))
		req := AssertionRequest{
			RPID: "example.com", UserPresence: true, Token: tok,
			AllowList: [][]byte{{1, 2, 3}}, HMACSecret: &HMACSecretInput{Session: s, Salt: salt},
		}
		as, err := GetAssertion(context.Background(), a, req, nil)
		if err != nil {
			t.Fatalf("protocol %d: %v", p, err)
		}
		if !as.UserPresent() || !as.UserVerified() {
			t.Errorf("flags %x", as.AuthData[32])
		}
		out, err := s.HMACSecretOutput(as.AuthData)
		if err != nil {
			t.Fatal(err)
		}
		want := refHMAC(a.credRandom[:], salt[:])
		if out.Len() != 32 || !bytes.Equal(bufBytes(t, out), want) {
			t.Errorf("protocol %d: wrong output", p)
		}
		if !bytes.Equal(a.lastSalt, salt[:]) {
			t.Errorf("protocol %d: device got another salt", p)
		}
		out.Destroy()
	}
}

func TestHMACSecretWithoutPINToken(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, _ := openSession(t, a, PINProtocol2)
	req := AssertionRequest{RPID: "example.com", UserPresence: true, AllowList: [][]byte{{1, 2, 3}}, HMACSecret: &HMACSecretInput{Session: s}}
	as, err := GetAssertion(context.Background(), a, req, nil)
	if err != nil || as.UserVerified() {
		t.Fatalf("%v", err)
	}
	if keys := topKeys(t, a.requests[len(a.requests)-1]); len(keys) != 4 {
		t.Errorf("keys %v", keys)
	}
}

func TestAssertionRequestKeyOrder(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, tok := openSession(t, a, PINProtocol2)
	req := AssertionRequest{
		RPID: "example.com", UserPresence: false, Token: tok, AllowList: [][]byte{{1, 2, 3}},
	}
	b, err := EncodeAssertionRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint64{1, 2, 3, 5, 6, 7}
	if got := topKeys(t, b); !equalU64(got, want) {
		t.Fatalf("up=false: %v", got)
	}
	req.UserPresence = true
	req.HMACSecret = &HMACSecretInput{Session: s}
	b, _ = EncodeAssertionRequest(req)
	if got := topKeys(t, b); !equalU64(got, []uint64{1, 2, 3, 4, 6, 7}) {
		t.Fatalf("hmac-secret: %v", got)
	}
	if bytes.Contains(b, []byte{0x62, 'u', 'v'}) || bytes.Contains(b, []byte("uv")) {
		t.Error("option uv in the request")
	}
	inner := bytes.Index(b, []byte("hmac-secret"))
	if inner < 0 {
		t.Fatal("no extension")
	}
	tail := b[inner+len("hmac-secret"):]
	if !bytes.HasPrefix(tail, []byte{0xa4, 0x01, 0xa5}) {
		t.Errorf("extension input %x", tail[:4])
	}
	var ext map[string]map[int]cbor.RawMessage
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b[1:], &m); err != nil {
		t.Fatal(err)
	}
	if err := cbor.Unmarshal(m[4], &ext); err != nil {
		t.Fatal(err)
	}
	if len(ext["hmac-secret"]) != 4 {
		t.Errorf("extension keys %d", len(ext["hmac-secret"]))
	}
}

func equalU64(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestHMACSecretProtocol1OmitsField4(t *testing.T) {
	a := newSoftAuth(t, 1, "1234")
	s, _ := openSession(t, a, PINProtocol1)
	req := AssertionRequest{RPID: "example.com", UserPresence: true, AllowList: [][]byte{{1, 2, 3}}, HMACSecret: &HMACSecretInput{Session: s}}
	if _, err := GetAssertion(context.Background(), a, req, nil); err != nil {
		t.Fatal(err)
	}
}

func TestHMACSecretInputKnownAnswer(t *testing.T) {
	for _, tc := range []struct {
		p         PINProtocol
		enc, auth string
	}{
		{PINProtocol1, katCipherV1, katSaltAuth1},
		{PINProtocol2, "000102030405060708090a0b0c0d0e0f" + katCipherV2, katSaltAuth2},
	} {
		fixedIV(t)
		s := &Session{proto: tc.p, shared: katShared(t, tc.p)}
		in := HMACSecretInput{Session: s}
		copy(in.Salt[:], seq(0xa0, 32))
		m, err := in.hmacSecretWire()
		if err != nil {
			t.Fatal(err)
		}
		if hexOf(m[2]) != tc.enc || hexOf(m[3]) != tc.auth {
			t.Errorf("protocol %d: %s %s", tc.p, hexOf(m[2]), hexOf(m[3]))
		}
	}
}

func hexOf(v any) string {
	b, _ := v.([]byte)
	return string(bytesToHex(b))
}

func bytesToHex(b []byte) []byte {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, d[c>>4], d[c&15])
	}
	return out
}

func TestHMACSecretRefusedWithoutUserPresence(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, _ := openSession(t, a, PINProtocol2)
	n := len(a.requests)
	req := AssertionRequest{RPID: "example.com", AllowList: [][]byte{{1, 2, 3}}, HMACSecret: &HMACSecretInput{Session: s}}
	if _, err := EncodeAssertionRequest(req); !errors.Is(err, ErrHMACSecretNeedsUP) {
		t.Fatalf("%v", err)
	}
	if _, err := GetAssertion(context.Background(), a, req, nil); !errors.Is(err, ErrHMACSecretNeedsUP) {
		t.Fatalf("%v", err)
	}
	if len(a.requests) != n {
		t.Error("device I/O")
	}
}

func TestHMACSecretRefusedWithDeadSessionOrMismatch(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	s, tok := openSession(t, a, PINProtocol2)
	a1 := newSoftAuth(t, 1, "1234")
	s1, _ := openSession(t, a1, PINProtocol1)
	req := AssertionRequest{RPID: "example.com", UserPresence: true, AllowList: [][]byte{{1, 2, 3}}, Token: tok, HMACSecret: &HMACSecretInput{Session: s1}}
	if _, err := EncodeAssertionRequest(req); !errors.Is(err, ErrPINProtocolMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	s.Destroy()
	req.HMACSecret.Session = s
	if _, err := EncodeAssertionRequest(req); !errors.Is(err, ErrSessionUsed) {
		t.Fatalf("dead: %v", err)
	}
	req.HMACSecret = &HMACSecretInput{}
	if _, err := EncodeAssertionRequest(req); !errors.Is(err, ErrSessionUsed) {
		t.Fatalf("nil session: %v", err)
	}
}

func extAuthData(flags byte, ext []byte) []byte {
	d := make([]byte, 37)
	d[32] = flags
	return append(d, ext...)
}

func extBlob(t testing.TB, v any) []byte {
	b, err := cbor.Marshal(map[string]any{"hmac-secret": v})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHMACSecretOutputKnownAnswer(t *testing.T) {
	for _, tc := range []struct {
		p  PINProtocol
		ct string
	}{
		{PINProtocol1, katCipherV1},
		{PINProtocol2, "000102030405060708090a0b0c0d0e0f" + katCipherV2},
	} {
		s := &Session{proto: tc.p, shared: katShared(t, tc.p)}
		out, err := s.HMACSecretOutput(extAuthData(FlagUP|FlagED, extBlob(t, unhex(t, tc.ct))))
		if err != nil || !bytes.Equal(bufBytes(t, out), seq(0xa0, 32)) {
			t.Errorf("protocol %d: %v", tc.p, err)
		}
	}
}

func TestHMACSecretOutputRefuses(t *testing.T) {
	s := &Session{proto: PINProtocol2, shared: katShared(t, PINProtocol2)}
	good := unhex(t, "000102030405060708090a0b0c0d0e0f"+katCipherV2)
	cases := map[string][]byte{
		"no ED flag":      extAuthData(FlagUP, extBlob(t, good)),
		"ED but no bytes": extAuthData(FlagUP|FlagED, nil),
		"other extension": extAuthData(FlagUP|FlagED, mustCBOR(t, map[string]any{"credBlob": good})),
		"short output":    extAuthData(FlagUP|FlagED, extBlob(t, good[:32])),
		"long output":     extAuthData(FlagUP|FlagED, extBlob(t, append(bytes.Clone(good), good[:16]...))),
		"protocol 1 size": extAuthData(FlagUP|FlagED, extBlob(t, good[16:])),
		"output is true":  extAuthData(FlagUP|FlagED, extBlob(t, true)),
		"trailing bytes":  extAuthData(FlagUP|FlagED, append(extBlob(t, good), 0)),
		"empty map":       extAuthData(FlagUP|FlagED, []byte{0xa0}),
		"truncated":       extAuthData(FlagUP|FlagED, extBlob(t, good)[:20]),
		"short data":      make([]byte, 20),
	}
	for name, ad := range cases {
		if out, err := s.HMACSecretOutput(ad); err == nil {
			out.Destroy()
			t.Errorf("%s: no error", name)
		}
	}
	out, err := s.HMACSecretOutput(extAuthData(FlagUP|FlagED, extBlob(t, good)))
	if err != nil {
		t.Fatal(err)
	}
	out.Destroy()
}

func mustCBOR(t testing.TB, v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
