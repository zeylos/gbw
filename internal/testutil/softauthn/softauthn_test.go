package softauthn_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/zeylos/gbw/internal/ctap"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/u2f"
)

func open(t *testing.T, k *softauthn.Key) *ctaphid.Channel {
	t.Helper()
	h, err := k.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	return ch
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestGetInfo(t *testing.T) {
	k := softauthn.New(softauthn.Config{ClientPin: true, MaxCredentialCountInList: 8, MaxCredentialIDLength: 64})
	ch := open(t, k)
	if !ch.SupportsCBOR() || !ch.SupportsMsg() {
		t.Fatal("capabilities")
	}
	info, err := ctap.GetInfo(ctx(t), ch)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Options["clientPin"] || info.MaxCredentialCountInList != 8 || info.MaxCredentialIDLength != 64 || !info.HasVersion("FIDO_2_0") {
		t.Fatalf("%+v", info)
	}
}

func TestAssertionBothAlgorithms(t *testing.T) {
	for _, alg := range []int{softauthn.RS256, softauthn.ES256} {
		k := softauthn.New(softauthn.Config{Algorithms: []int{alg}, TouchDelay: 30 * time.Millisecond})
		c := k.AddCredential("example.com", 0)
		ch := open(t, k)
		cdh := sha256.Sum256([]byte("client data"))
		var ka int
		a, err := ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "example.com", ClientDataHash: cdh,
			AllowList: [][]byte{{1, 2, 3}, c.ID}, UserPresence: true}, func(s byte) {
			if s == 2 {
				ka++
			}
		})
		if err != nil {
			t.Fatal(alg, err)
		}
		if ka == 0 {
			t.Error("no keepalive")
		}
		if err := c.Verify(append(append([]byte(nil), a.AuthData...), cdh[:]...), a.Signature); err != nil {
			t.Fatal(alg, err)
		}
		if !a.UserPresent() {
			t.Error("up")
		}
		pre, err := ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "example.com", ClientDataHash: cdh, AllowList: [][]byte{c.ID}}, nil)
		if err != nil || pre.UserPresent() {
			t.Fatalf("pre-flight %v up=%v", err, pre.UserPresent())
		}
		_, err = ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "other.example", ClientDataHash: cdh, AllowList: [][]byte{c.ID}, UserPresence: true}, nil)
		if !errors.Is(err, ctap.ErrNoCredentials) {
			t.Fatal(err)
		}
	}
}

func TestAlwaysUv(t *testing.T) {
	k := softauthn.New(softauthn.Config{AlwaysUv: true})
	c := k.AddCredential("example.com", 0)
	ch := open(t, k)
	_, err := ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "example.com", AllowList: [][]byte{c.ID}, UserPresence: true}, nil)
	if !errors.Is(err, ctap.ErrUserVerificationRequired) {
		t.Fatal(err)
	}
}

func TestCancel(t *testing.T) {
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential("example.com", 0)
	ch := open(t, k)
	cx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)
	_, err := ctap.GetAssertion(cx, ch, ctap.AssertionRequest{RPID: "example.com", AllowList: [][]byte{c.ID}, UserPresence: true}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if k.Cancels() != 1 {
		t.Fatalf("cancels %d", k.Cancels())
	}
	if r := k.Requests(); !r[len(r)-1].Cancelled {
		t.Fatal("not cancelled")
	}
}

func TestPress(t *testing.T) {
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential("example.com", 0)
	ch := open(t, k)
	go func() { time.Sleep(50 * time.Millisecond); k.Press() }()
	if _, err := ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "example.com", AllowList: [][]byte{c.ID}, UserPresence: true}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestMakeCredentialAlgorithmChoice(t *testing.T) {
	k := softauthn.New(softauthn.Config{Algorithms: []int{softauthn.RS256}})
	ch := open(t, k)
	mk := func(algs ...int) ([]byte, error) {
		var params []map[string]any
		for _, a := range algs {
			params = append(params, map[string]any{"type": "public-key", "alg": a})
		}
		req, _ := cbor.Marshal(map[int]any{1: make([]byte, 32), 2: map[string]any{"id": "example.com"}, 3: map[string]any{"id": []byte{1}},
			4: params})
		return ch.CBOR(ctx(t), append([]byte{1}, req...), nil)
	}
	if r, err := mk(softauthn.ES256); err != nil || r[0] != softauthn.StatusUnsupportedAlg {
		t.Fatalf("%x %v", r, err)
	}
	r, err := mk(softauthn.ES256, softauthn.RS256)
	if err != nil || r[0] != 0 {
		t.Fatalf("%x %v", r, err)
	}
	var out struct {
		Fmt  string `cbor:"1,keyasint"`
		Auth []byte `cbor:"2,keyasint"`
	}
	if err := cbor.Unmarshal(r[1:], &out); err != nil || out.Fmt != "none" || out.Auth[32] != 0x41 {
		t.Fatalf("%v %+v", err, out)
	}
	if len(k.Credentials()) != 1 || k.Credentials()[0].Alg != softauthn.RS256 {
		t.Fatal("credential")
	}
}

func TestU2F(t *testing.T) {
	k := softauthn.New(softauthn.Config{U2FOnly: true, TouchDelay: 40 * time.Millisecond})
	app := "https://example.com/app-id.json"
	c := k.AddLegacyU2F(app)
	ch := open(t, k)
	if ch.SupportsCBOR() || !ch.SupportsMsg() {
		t.Fatal("capabilities")
	}
	req := u2f.AuthenticateRequest{ApplicationHash: sha256.Sum256([]byte(app)), ChallengeHash: sha256.Sum256([]byte("c")), KeyHandle: c.ID}
	known, err := u2f.CheckOnly(ctx(t), ch, req)
	if err != nil || !known {
		t.Fatal(known, err)
	}
	bad := req
	bad.KeyHandle = []byte{9, 9}
	if known, err := u2f.CheckOnly(ctx(t), ch, bad); err != nil || known {
		t.Fatal(known, err)
	}
	up, ctr, sig, err := u2f.Authenticate(ctx(t), ch, req, 10*time.Millisecond)
	if err != nil || up != 1 || ctr == 0 {
		t.Fatal(up, ctr, err)
	}
	msg := append(append(append([]byte(nil), req.ApplicationHash[:]...), up, byte(ctr>>24), byte(ctr>>16), byte(ctr>>8), byte(ctr)), req.ChallengeHash[:]...)
	if err := c.Verify(msg[:len(msg)-32], nil); err == nil {
		t.Fatal("verify must fail on nil")
	}
	if err := c.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
}

func TestU2FRegisterThenAuthenticate(t *testing.T) {
	k := softauthn.New(softauthn.Config{U2FOnly: true})
	ch := open(t, k)
	app := sha256.Sum256([]byte("https://example.com"))
	apdu := append([]byte{0, 1, 0, 0, 0, 0, 64}, make([]byte, 32)...)
	apdu = append(apdu, app[:]...)
	resp, err := ch.Msg(ctx(t), append(apdu, 0, 0))
	if err != nil || resp[0] != 5 || resp[len(resp)-2] != 0x90 {
		t.Fatalf("%v %x", err, resp[:1])
	}
	kh := resp[67 : 67+int(resp[66])]
	known, err := u2f.CheckOnly(ctx(t), ch, u2f.AuthenticateRequest{ApplicationHash: app, KeyHandle: kh})
	if err != nil || !known {
		t.Fatal(known, err)
	}
}

func TestFaults(t *testing.T) {
	cases := map[string]softauthn.Fault{
		"status":    {Status: 0x7F},
		"malformed": {MalformedCBOR: true},
	}
	for name, f := range cases {
		k := softauthn.New(softauthn.Config{Fault: f})
		c := k.AddCredential("example.com", 0)
		ch := open(t, k)
		_, err := ctap.GetAssertion(ctx(t), ch, ctap.AssertionRequest{RPID: "example.com", AllowList: [][]byte{c.ID}, UserPresence: true}, nil)
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestTwoHandlesAndClose(t *testing.T) {
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	k.AddCredential("example.com", 0)
	h, _ := k.Open()
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	if k.OpenHandles() != 1 {
		t.Fatal("handles")
	}
	ch.Close()
	if k.OpenHandles() != 0 {
		t.Fatal("handles after close")
	}
}
