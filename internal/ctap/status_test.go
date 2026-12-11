package ctap

import (
	"context"
	"errors"
	"testing"
)

func TestStatusValuesFollowTheSpecification(t *testing.T) {
	for name, c := range map[string][2]int{
		"NOT_ALLOWED": {StatusNotAllowed, 0x30}, "PIN_INVALID": {StatusPINInvalid, 0x31},
		"PIN_BLOCKED": {StatusPINBlocked, 0x32}, "PIN_AUTH_INVALID": {StatusPINAuthInvalid, 0x33},
		"PIN_AUTH_BLOCKED": {StatusPINAuthBlocked, 0x34}, "PIN_NOT_SET": {StatusPINNotSet, 0x35},
		"PUAT_REQUIRED": {StatusPINRequired, 0x36}, "PIN_POLICY_VIOLATION": {StatusPINPolicyViolation, 0x37},
		"UNAUTHORIZED_PERMISSION": {StatusUnauthorizedPermission, 0x40},
		"PIN_TOKEN_EXPIRED":       {StatusPINTokenExpired, 0x38}, "UP_REQUIRED": {StatusUserPresenceRequired, 0x3B},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: 0x%02x", name, c[0])
		}
	}
}

func TestEachPINStatusHasOneSentinel(t *testing.T) {
	sentinels := []error{ErrNotAllowed, ErrPINInvalid, ErrPINBlocked, ErrPINAuthInvalid, ErrPINAuthBlocked, ErrPINNotSet,
		ErrPINRequired, ErrPINPolicyViolation, ErrUnauthorizedPermission, ErrPINTokenExpired, ErrUserPresenceRequired}
	for i, code := range []byte{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x40, 0x38, 0x3B} {
		err := error(&StatusError{Code: code})
		for j, s := range sentinels {
			if errors.Is(err, s) != (i == j) {
				t.Errorf("0x%02x and sentinel %d", code, j)
			}
		}
	}
}

func TestUserVerificationRequiredKeepsItsCodes(t *testing.T) {
	want := map[byte]bool{0x27: true, 0x31: true, 0x32: true, 0x33: true, 0x34: true, 0x35: true, 0x36: true, 0x3C: true, 0x3F: true}
	for code := 0; code < 256; code++ {
		if got := errors.Is(&StatusError{Code: byte(code)}, ErrUserVerificationRequired); got != want[byte(code)] {
			t.Errorf("0x%02x: %v", code, got)
		}
	}
}

func TestPINFlowThroughTheCTAPHIDChannel(t *testing.T) {
	soft := newSoftAuth(t, 2, "1234")
	ch, _ := openFake(t, func(req []byte) []byte {
		resp, _ := soft.CBOR(context.Background(), req, nil)
		return resp
	})
	ctx := context.Background()
	r, err := GetPINRetries(ctx, ch, PINProtocol2)
	if err != nil || r.Count != 8 {
		t.Fatalf("%v %+v", err, r)
	}
	s, err := NewSession(ctx, ch, PINProtocol2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	tok, err := s.PINToken(ctx, ch, pinBuf(t, "1234"), TokenRequest{RPID: "example.com", Permissions: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Destroy()
	var salt [32]byte
	as, err := GetAssertion(ctx, ch, AssertionRequest{
		RPID: "example.com", UserPresence: true, Token: tok, HMACSecret: &HMACSecretInput{Session: s, Salt: salt},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.HMACSecretOutput(as.AuthData)
	if err != nil || out.Len() != 32 {
		t.Fatalf("%v", err)
	}
	out.Destroy()
}
