package ctap

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestAssertionUserAndCount(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	a.next = [][]byte{ok(t, map[int]any{
		1: map[string]any{"type": "public-key", "id": []byte{4}},
		2: authData(), 3: []byte{1}, 4: map[string]any{"id": []byte{7}, "name": "bob"},
	})}
	as, err := GetAssertion(context.Background(), a, AssertionRequest{RPID: "example.com", UserPresence: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(as.UserID, []byte{9, 9}) || as.UserName != "alice" || as.Credentials != 2 {
		t.Fatalf("%+v", as)
	}
	next, err := GetNextAssertion(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(next.CredentialID, []byte{4}) || !bytes.Equal(next.UserID, []byte{7}) || next.UserName != "bob" || next.Credentials != 0 {
		t.Fatalf("%+v", next)
	}
	if got := a.requests[len(a.requests)-1]; !bytes.Equal(got, []byte{0x08}) {
		t.Errorf("request %x", got)
	}
	if _, err := GetNextAssertion(context.Background(), a); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("no more: %v", err)
	}
}

func TestGetNextAssertionRefusesAnswerWithoutCredential(t *testing.T) {
	ch := fakeCBOR(func([]byte) []byte { return okAssertion(nil) })
	if _, err := GetNextAssertion(context.Background(), ch); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("%v", err)
	}
}

func TestParseAssertionRefusesBigUserFields(t *testing.T) {
	base := func(user map[string]any, count int) []byte {
		m := map[int]any{1: map[string]any{"type": "public-key", "id": []byte{5}}, 2: authData(), 3: []byte{1}, 4: user}
		if count != 0 {
			m[5] = count
		}
		return ok(t, m)
	}
	if _, err := ParseAssertion(base(map[string]any{"id": []byte{1}, "name": string(make([]byte, 257))}, 0), nil); err == nil {
		t.Error("long name")
	}
	if _, err := ParseAssertion(base(map[string]any{"id": []byte{1}}, 1<<20), nil); err == nil {
		t.Error("huge count")
	}
	as, err := ParseAssertion(base(map[string]any{"id": []byte{1}, "displayName": "x"}, 3), nil)
	if err != nil || as.Credentials != 3 || as.UserName != "" {
		t.Errorf("%v %+v", err, as)
	}
}

func TestAssertionWithTokenSendsAuthParam(t *testing.T) {
	for _, p := range protocols {
		a := newSoftAuth(t, int(p), "1234")
		_, tok := openSession(t, a, p)
		var cdh [32]byte
		copy(cdh[:], seq(1, 32))
		as, err := GetAssertion(context.Background(), a, AssertionRequest{RPID: "example.com", ClientDataHash: cdh, UserPresence: true, Token: tok}, nil)
		if err != nil || !as.UserVerified() {
			t.Fatalf("protocol %d: %v", p, err)
		}
		req := a.requests[len(a.requests)-1]
		if bytes.Contains(req, []byte{0x62, 'u', 'v'}) {
			t.Error("option uv sent")
		}
		tok.Destroy()
		if _, err := EncodeAssertionRequest(AssertionRequest{RPID: "x", UserPresence: true, Token: tok}); err == nil {
			t.Error("destroyed token accepted")
		}
	}
}

func TestWrongTokenGivesPINAuthInvalid(t *testing.T) {
	a := newSoftAuth(t, 2, "1234")
	_, tok := openSession(t, a, PINProtocol2)
	a.token = bytes.Repeat([]byte{1}, 32)
	_, err := GetAssertion(context.Background(), a, AssertionRequest{RPID: "example.com", UserPresence: true, Token: tok}, nil)
	if !errors.Is(err, ErrPINAuthInvalid) || !errors.Is(err, ErrUserVerificationRequired) {
		t.Fatalf("%v", err)
	}
}
