package ctap

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/ctaphid/ctaphidtest"
)

func enc(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func openFake(t *testing.T, h func(req []byte) []byte) (*ctaphid.Channel, *ctaphidtest.Authenticator) {
	t.Helper()
	a := ctaphidtest.NewAuthenticator(0x04)
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) {
		a.Reply(cid, cmd, h(p))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch, err := ctaphid.Open(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	return ch, a
}

func authData() []byte {
	d := make([]byte, 37)
	d[32] = 0x01
	return d
}

func okAssertion(cred []byte) []byte {
	m := map[int]any{2: authData(), 3: []byte{0x30, 0x06, 1, 2, 3, 4, 5, 6}}
	if cred != nil {
		m[1] = map[string]any{"type": "public-key", "id": cred}
	}
	b, _ := cbor.Marshal(m)
	return append([]byte{0}, b...)
}

func TestRequestGolden(t *testing.T) {
	var req AssertionRequest
	req.RPID = "example.com"
	for i := range req.ClientDataHash {
		req.ClientDataHash[i] = 0x11
	}
	req.AllowList = [][]byte{{0xAA, 0xBB}}
	req.UserPresence = true
	got, err := EncodeAssertionRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	want := "02" + "a3" + "01" + "6b" + hex.EncodeToString([]byte("example.com")) +
		"02" + "5820" + hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)) +
		"03" + "81" + "a2" + "62" + hex.EncodeToString([]byte("id")) + "42aabb" +
		"64" + hex.EncodeToString([]byte("type")) + "6a" + hex.EncodeToString([]byte("public-key"))
	if hex.EncodeToString(got) != want {
		t.Fatalf("got %x\nwant %s", got, want)
	}
	var m map[any]any
	if err := cbor.Unmarshal(got[1:], &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || m[uint64(1)] != "example.com" {
		t.Fatalf("decoded %v", m)
	}
}

func TestRequestPreflightOption(t *testing.T) {
	req := AssertionRequest{RPID: "a.b", AllowList: [][]byte{{1}}}
	got, _ := EncodeAssertionRequest(req)
	// Option map comes last: key 5, map of one, text "up", false.
	if !bytes.HasSuffix(got, []byte{0x05, 0xa1, 0x62, 'u', 'p', 0xf4}) {
		t.Fatalf("no up=false: %x", got)
	}
	req.UserPresence = true
	got, _ = EncodeAssertionRequest(req)
	if bytes.Contains(got, []byte{0x62, 'u', 'p'}) {
		t.Fatalf("up sent: %x", got)
	}
	req.AllowList = nil
	got, _ = EncodeAssertionRequest(req)
	var m map[uint64]any
	if err := cbor.Unmarshal(got[1:], &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[3]; ok {
		t.Fatal("empty allow list sent")
	}
}

func yubiInfo() []byte {
	m := map[int]any{
		1:  []string{"U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"},
		2:  []string{"credProtect", "hmac-secret"},
		3:  bytes.Repeat([]byte{0xAB}, 16),
		4:  map[string]bool{"rk": true, "up": true, "plat": false, "clientPin": true, "alwaysUv": false},
		5:  1200,
		6:  []int{2, 1},
		7:  8,
		8:  128,
		9:  []string{"usb"},
		10: []map[string]any{{"alg": -7, "type": "public-key"}},
	}
	b, _ := cbor.Marshal(m)
	return append([]byte{0}, b...)
}

func TestParseInfoYubiKey(t *testing.T) {
	i, err := ParseInfo(yubiInfo())
	if err != nil {
		t.Fatal(err)
	}
	if !i.HasVersion("FIDO_2_0") || i.HasVersion("FIDO_3") || i.AlwaysUV() {
		t.Fatalf("%+v", i)
	}
	if !i.Options["rk"] || !i.Options["clientPin"] || i.Options["plat"] {
		t.Fatalf("options %v", i.Options)
	}
	if i.MaxMsgSize != 1200 || i.MaxCredentialCountInList != 8 || i.MaxCredentialIDLength != 128 || len(i.AAGUID) != 16 {
		t.Fatalf("%+v", i)
	}
	if len(i.PinUvAuthProtocols) != 2 || i.Transports[0] != "usb" {
		t.Fatalf("%+v", i)
	}
}

func TestGetInfoEndToEnd(t *testing.T) {
	var seen []byte
	ch, _ := openFake(t, func(p []byte) []byte { seen = p; return yubiInfo() })
	i, err := GetInfo(context.Background(), ch)
	if err != nil || !bytes.Equal(seen, []byte{0x04}) || len(i.Versions) != 3 {
		t.Fatalf("%v %x %+v", err, seen, i)
	}
}

func TestGetInfoErrors(t *testing.T) {
	cases := map[string][]byte{
		"empty":        {},
		"status only":  {0},
		"no versions":  append([]byte{0}, enc(t, map[int]any{4: map[string]bool{"up": true}})...),
		"bad aaguid":   append([]byte{0}, enc(t, map[int]any{1: []string{"FIDO_2_0"}, 3: []byte{1, 2}})...),
		"huge size":    append([]byte{0}, enc(t, map[int]any{1: []string{"FIDO_2_0"}, 5: uint64(1) << 40})...),
		"long version": append([]byte{0}, enc(t, map[int]any{1: []string{string(bytes.Repeat([]byte{'a'}, 100))}})...),
		"many strings": append([]byte{0}, enc(t, map[int]any{1: make([]string, 40)})...),
		"wrong type":   append([]byte{0}, enc(t, map[int]any{1: "FIDO_2_0"})...),
		"option type":  append([]byte{0}, enc(t, map[int]any{1: []string{"x"}, 4: map[string]int{"rk": 1}})...),
		"not a map":    append([]byte{0}, enc(t, []int{1})...),
		"trailing":     append(yubiInfo(), 0x00),
	}
	for name, resp := range cases {
		if _, err := ParseInfo(resp); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestStatusCodes(t *testing.T) {
	cases := []struct {
		code byte
		is   error
	}{
		{0x36, ErrUserVerificationRequired}, {0x31, ErrUserVerificationRequired}, {0x32, ErrUserVerificationRequired},
		{0x33, ErrUserVerificationRequired}, {0x34, ErrUserVerificationRequired}, {0x35, ErrUserVerificationRequired},
		{0x27, ErrUserVerificationRequired}, {0x3C, ErrUserVerificationRequired}, {0x3F, ErrUserVerificationRequired},
		{0x2E, ErrNoCredentials}, {0x3A, ErrActionTimeout}, {0x2D, ErrCancelled},
		{0x39, ErrRequestTooLarge}, {0x15, ErrRequestTooLarge}, {0x2F, ErrActionTimeout},
		{0x02, ErrRequestRejected}, {0x03, ErrRequestRejected}, {0x2B, ErrUnsupportedOption}, {0x2C, ErrUnsupportedOption},
		{0x7F, nil}, {0x01, nil}, {0x2A, nil},
	}
	for _, c := range cases {
		ch, _ := openFake(t, func([]byte) []byte { return []byte{c.code} })
		_, err := GetAssertion(context.Background(), ch, AssertionRequest{RPID: "a.b", AllowList: [][]byte{{1}}, UserPresence: true}, nil)
		var se *StatusError
		if !errors.As(err, &se) || se.Code != c.code {
			t.Fatalf("0x%02x: %v", c.code, err)
		}
		if c.is != nil && !errors.Is(err, c.is) {
			t.Errorf("0x%02x: not %v", c.code, c.is)
		}
		if c.is == nil && errors.Unwrap(err) != nil {
			t.Errorf("0x%02x: unexpected unwrap", c.code)
		}
	}
}

func TestGetAssertionKeepalive(t *testing.T) {
	a := ctaphidtest.NewAuthenticator(0x04)
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) {
		a.Keepalive(cid, 1)
		a.Keepalive(cid, 2)
		a.Reply(cid, cmd, okAssertion([]byte{7}))
	}
	ch, err := ctaphid.Open(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	as, err := GetAssertion(context.Background(), ch, AssertionRequest{RPID: "a.b", AllowList: [][]byte{{7}}, UserPresence: true},
		func(s byte) { got = append(got, s) })
	if err != nil || !bytes.Equal(got, []byte{1, 2}) || !as.UserPresent() || as.UserVerified() {
		t.Fatalf("%v %v %+v", err, got, as)
	}
	if !bytes.Equal(as.CredentialID, []byte{7}) {
		t.Fatal("credential")
	}
}

func TestCredentialFill(t *testing.T) {
	a, err := ParseAssertion(okAssertion(nil), [][]byte{{1, 2}})
	if err != nil || !bytes.Equal(a.CredentialID, []byte{1, 2}) {
		t.Fatalf("%v %+v", err, a)
	}
	if _, err := ParseAssertion(okAssertion(nil), [][]byte{{1}, {2}}); err == nil {
		t.Error("two entries: no error")
	}
	if _, err := ParseAssertion(okAssertion(nil), nil); err == nil {
		t.Error("empty list: no error")
	}
	if _, err := ParseAssertion(okAssertion([]byte{9}), [][]byte{{1}}); err == nil {
		t.Error("foreign credential accepted")
	}
	if a, err := ParseAssertion(okAssertion([]byte{9}), nil); err != nil || a.CredentialID[0] != 9 {
		t.Errorf("discoverable: %v", err)
	}
}

func TestParseAssertionUser(t *testing.T) {
	m := map[int]any{
		2: authData(), 3: []byte{1}, 4: map[string]any{"id": []byte{1, 2}, "name": "x"},
		5: 2, 7: []byte{1}, 1: map[string]any{"id": []byte{5}, "type": "public-key", "transports": []string{"usb"}},
	}
	if _, err := ParseAssertion(append([]byte{0}, enc(t, m)...), nil); err != nil {
		t.Fatal(err)
	}
	m[4] = map[string]any{"id": make([]byte, 65)}
	if _, err := ParseAssertion(append([]byte{0}, enc(t, m)...), nil); err == nil {
		t.Error("big user id")
	}
}

func TestParseAssertionAllowListIDBound(t *testing.T) {
	resp := append([]byte{0}, enc(t, map[int]any{2: authData(), 3: []byte{1}})...)
	if _, err := ParseAssertion(resp, [][]byte{make([]byte, 1023)}); err != nil {
		t.Errorf("id at the limit: %v", err)
	}
	for _, id := range [][]byte{make([]byte, 1024), {}} {
		if _, err := ParseAssertion(resp, [][]byte{id}); !errors.Is(err, ErrMalformedResponse) {
			t.Errorf("%d bytes: %v", len(id), err)
		}
	}
}

func TestHostileAssertion(t *testing.T) {
	good := okAssertion([]byte{1})
	cases := map[string][]byte{
		"empty":       {},
		"status only": {0},
		"dup keys":    {0, 0xa2, 0x02, 0x41, 0x00, 0x02, 0x41, 0x01},
		"indef map":   {0, 0xbf, 0x02, 0x41, 0x00, 0xff},
		"indef bytes": {0, 0xa1, 0x02, 0x5f, 0x41, 0x00, 0xff},
		"tag":         {0, 0xa1, 0x02, 0xc1, 0x41, 0x00},
		"nesting":     append(append([]byte{0, 0xa1, 0x01}, bytes.Repeat([]byte{0x81}, 20)...), 0x00),
		"huge bytes":  {0, 0xa1, 0x02, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"huge array":  {0, 0xa1, 0x01, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"huge map":    {0, 0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"big array":   append([]byte{0, 0xa1, 0x01, 0x99, 0x10, 0x00}, make([]byte, 4096)...),
		"wrong type":  append([]byte{0}, enc(t, map[int]any{2: "text", 3: []byte{1}})...),
		"short auth":  append([]byte{0}, enc(t, map[int]any{2: make([]byte, 36), 3: []byte{1}})...),
		"big auth":    append([]byte{0}, enc(t, map[int]any{2: make([]byte, 4097), 3: []byte{1}})...),
		"no sig":      append([]byte{0}, enc(t, map[int]any{2: authData()})...),
		"big sig":     append([]byte{0}, enc(t, map[int]any{2: authData(), 3: make([]byte, 1025)})...),
		"big cred":    append([]byte{0}, enc(t, map[int]any{1: map[string]any{"id": make([]byte, 1024), "type": "public-key"}, 2: authData(), 3: []byte{1}})...),
		"empty cred":  append([]byte{0}, enc(t, map[int]any{1: map[string]any{"id": []byte{}, "type": "public-key"}, 2: authData(), 3: []byte{1}})...),
		"bad utf8":    {0, 0xa1, 0x01, 0xa1, 0x62, 0xff, 0xfe, 0x00},
		"trailing":    append(append([]byte(nil), good...), 0),
		"truncated":   good[:len(good)-3],
	}
	for name, resp := range cases {
		if _, err := ParseAssertion(resp, nil); err == nil {
			t.Errorf("%s: no error", name)
		} else if !errors.Is(err, ErrMalformedResponse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSplitAllowList(t *testing.T) {
	id := func(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }
	list := [][]byte{id(10, 1), id(10, 2), id(10, 3), id(10, 4), id(10, 5)}
	b := SplitAllowList(Info{MaxCredentialCountInList: 2}, list)
	if len(b) != 3 || len(b[0]) != 2 || len(b[2]) != 1 {
		t.Fatalf("count: %v", b)
	}
	b = SplitAllowList(Info{}, list)
	if len(b) != 1 || len(b[0]) != 5 {
		t.Fatalf("unbounded: %v", b)
	}
	mixed := [][]byte{id(10, 1), id(200, 2), id(20, 3), nil}
	b = SplitAllowList(Info{MaxCredentialIDLength: 64}, mixed)
	if len(b) != 1 || len(b[0]) != 2 {
		t.Fatalf("filter: %v", b)
	}
	big := [][]byte{id(300, 1), id(300, 2), id(300, 3)}
	b = SplitAllowList(Info{MaxMsgSize: 1024}, big)
	if len(b) != 2 || len(b[0]) != 2 || len(b[1]) != 1 {
		t.Fatalf("budget: %d", len(b))
	}
	if SplitAllowList(Info{}, nil) != nil {
		t.Error("empty")
	}
}

func TestBatched(t *testing.T) {
	var batches [][]byte
	ch, _ := openFake(t, func(p []byte) []byte {
		batches = append(batches, p)
		if bytes.Contains(p, []byte{0xCC, 0xCC}) {
			return okAssertion([]byte{0xCC, 0xCC})
		}
		return []byte{0x2E}
	})
	info := Info{MaxCredentialCountInList: 1}
	req := AssertionRequest{RPID: "a.b", UserPresence: true, AllowList: [][]byte{{1, 1}, {2, 2}, {0xCC, 0xCC}, {3, 3}}}
	a, err := GetAssertionBatched(context.Background(), ch, info, req, nil)
	if err != nil || !bytes.Equal(a.CredentialID, []byte{0xCC, 0xCC}) || len(batches) != 3 {
		t.Fatalf("%v %d", err, len(batches))
	}
	req.AllowList = [][]byte{{1, 1}, {2, 2}}
	if _, err := GetAssertionBatched(context.Background(), ch, info, req, nil); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("%v", err)
	}
	req.AllowList = nil
	n := len(batches)
	if _, err := GetAssertionBatched(context.Background(), ch, info, req, nil); !errors.Is(err, ErrNoCredentials) || len(batches) != n {
		t.Fatalf("empty: %v", err)
	}
	// Another error stops the loop.
	ch2, _ := openFake(t, func([]byte) []byte { return []byte{0x36} })
	req.AllowList = [][]byte{{1}, {2}}
	if _, err := GetAssertionBatched(context.Background(), ch2, info, req, nil); !errors.Is(err, ErrUserVerificationRequired) {
		t.Fatalf("%v", err)
	}
}

func FuzzGetAssertionResponse(f *testing.F) {
	f.Add(okAssertion([]byte{1}), []byte{1})
	f.Add(okAssertion(nil), []byte{1})
	f.Add([]byte{0x2E}, []byte(nil))
	f.Add([]byte{0, 0xa1, 0x02, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, []byte(nil))
	f.Fuzz(func(t *testing.T, resp, id []byte) {
		a, err := ParseAssertion(resp, [][]byte{id})
		if err != nil {
			return
		}
		if len(a.AuthData) < 37 || len(a.AuthData) > 4096 || len(a.Signature) == 0 || len(a.Signature) > 1024 ||
			len(a.CredentialID) == 0 && len(id) != 0 || len(a.CredentialID) > 1023 {
			t.Fatalf("bounds: %+v", a)
		}
	})
}

func FuzzGetInfoResponse(f *testing.F) {
	f.Add(yubiInfo())
	f.Add([]byte{0})
	f.Add([]byte{0x7F})
	f.Add([]byte{0, 0xbf, 0xff})
	f.Fuzz(func(t *testing.T, resp []byte) {
		i, err := ParseInfo(resp)
		if err != nil {
			return
		}
		if len(i.Versions) == 0 || len(i.Versions) > 32 || len(i.Extensions) > 32 || len(i.Options) > 64 ||
			len(i.AAGUID) != 0 && len(i.AAGUID) != 16 {
			t.Fatalf("bounds: %+v", i)
		}
	})
}

func TestParseInfoMinPINLength(t *testing.T) {
	build := func(extra map[int]any) []byte {
		m := map[int]any{1: []string{"FIDO_2_1"}, 4: map[string]bool{"clientPin": true}}
		for k, v := range extra {
			m[k] = v
		}
		b, _ := cbor.Marshal(m)
		return append([]byte{0}, b...)
	}
	for name, c := range map[string]struct {
		extra map[int]any
		want  uint
	}{
		"absent":     {nil, 4},
		"six":        {map[int]any{13: 6}, 6},
		"below four": {map[int]any{13: 2}, 4},
		"sixty four": {map[int]any{13: 64}, 64},
	} {
		i, err := ParseInfo(build(c.extra))
		if err != nil || i.MinPINLength != c.want {
			t.Errorf("%s: %v %d", name, err, i.MinPINLength)
		}
	}
	if _, err := ParseInfo(build(map[int]any{13: uint64(1) << 40})); err == nil {
		t.Error("huge minimum")
	}
}
