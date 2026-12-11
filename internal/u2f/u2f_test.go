package u2f

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/ctaphid/ctaphidtest"
)

func testReq(kh []byte) AuthenticateRequest {
	var r AuthenticateRequest
	r.ChallengeHash = [32]byte(bytes.Repeat([]byte{0x11}, 32))
	r.ApplicationHash = [32]byte(bytes.Repeat([]byte{0x22}, 32))
	r.KeyHandle = kh
	return r
}

// newChannel returns a channel on a fake whose MSG answers come from answer.
func newChannel(t *testing.T, caps byte, answer func(apdu []byte) []byte) (*ctaphid.Channel, *ctaphidtest.Authenticator) {
	t.Helper()
	a := ctaphidtest.NewAuthenticator(caps)
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) {
		if cmd == 0x03 {
			a.Reply(cid, 0x03, answer(p))
		}
	}
	ch, err := ctaphid.Open(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return ch, a
}

func sw(body []byte, s uint16) []byte {
	return append(append([]byte(nil), body...), byte(s>>8), byte(s))
}

func okBody(sig int) []byte {
	return append([]byte{0x01, 0, 0, 0, 7}, bytes.Repeat([]byte{0xAB}, sig)...)
}

func TestAPDU(t *testing.T) {
	for _, p1 := range []byte{0x07, 0x03} {
		got, err := BuildAuthenticateAPDU(p1, testReq([]byte{1, 2, 3}))
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{0x00, 0x02, p1, 0x00, 0x00, 0x00, 0x44}
		want = append(want, bytes.Repeat([]byte{0x11}, 32)...)
		want = append(want, bytes.Repeat([]byte{0x22}, 32)...)
		want = append(want, 0x03, 1, 2, 3, 0x00, 0x00)
		if !bytes.Equal(got, want) {
			t.Fatalf("p1 %02x: got %x want %x", p1, got, want)
		}
	}
}

func TestKeyHandleBounds(t *testing.T) {
	ch, a := newChannel(t, 0x04, func([]byte) []byte { return sw(nil, 0x9000) })
	n := len(a.Received())
	for _, kh := range [][]byte{nil, make([]byte, 256)} {
		if _, err := CheckOnly(context.Background(), ch, testReq(kh)); !errors.Is(err, ErrKeyHandle) {
			t.Fatalf("CheckOnly: %v", err)
		}
		if _, _, _, err := Authenticate(context.Background(), ch, testReq(kh), time.Millisecond); !errors.Is(err, ErrKeyHandle) {
			t.Fatalf("Authenticate: %v", err)
		}
	}
	if len(a.Received()) != n {
		t.Fatal("request sent")
	}
	if _, err := BuildAuthenticateAPDU(3, testReq(make([]byte, 255))); err != nil {
		t.Fatal(err)
	}
}

func TestStatusWords(t *testing.T) {
	for _, tc := range []struct {
		sw   uint16
		is   error
		want bool
	}{
		{0x6985, ErrUserPresenceRequired, true},
		{0x6A80, ErrWrongData, true},
		{0x6700, nil, false}, {0x6D00, nil, false}, {0x6E00, nil, false}, {0x6F00, nil, false}, {0x1234, nil, false},
	} {
		ch, _ := newChannel(t, 0x04, func([]byte) []byte { return sw(nil, tc.sw) })
		if tc.sw == 0x6985 {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			_, _, _, err := Authenticate(ctx, ch, testReq([]byte{1}), time.Millisecond)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("6985: %v", err)
			}
			continue
		}
		_, _, _, err := Authenticate(context.Background(), ch, testReq([]byte{1}), time.Millisecond)
		var se *StatusWordError
		if !errors.As(err, &se) || se.SW != tc.sw {
			t.Fatalf("sw %04x: %v", tc.sw, err)
		}
		if tc.is != nil && !errors.Is(err, tc.is) {
			t.Fatalf("sw %04x: not %v", tc.sw, tc.is)
		}
	}
}

func TestCheckOnly(t *testing.T) {
	for _, tc := range []struct {
		sw    uint16
		known bool
		err   bool
	}{{0x6985, true, false}, {0x6A80, false, false}, {0x9000, true, false}, {0x6700, false, true}} {
		var got []byte
		ch, _ := newChannel(t, 0x04, func(p []byte) []byte { got = p; return sw(nil, tc.sw) })
		known, err := CheckOnly(context.Background(), ch, testReq([]byte{9}))
		if known != tc.known || (err != nil) != tc.err {
			t.Fatalf("sw %04x: %v %v", tc.sw, known, err)
		}
		if got[2] != 0x07 {
			t.Fatalf("P1 %02x", got[2])
		}
	}
}

func TestAuthenticatePollsUntilTouch(t *testing.T) {
	calls := 0
	ch, _ := newChannel(t, 0x04, func(p []byte) []byte {
		calls++
		if p[2] != 0x03 {
			t.Errorf("P1 %02x", p[2])
		}
		if calls <= 3 {
			return sw(nil, 0x6985)
		}
		return sw(okBody(70), 0x9000)
	})
	up, ctr, sig, err := Authenticate(context.Background(), ch, testReq([]byte{1, 2}), 2*time.Millisecond)
	if err != nil || up != 1 || ctr != 7 || len(sig) != 70 || calls != 4 {
		t.Fatalf("%v %v %v %v calls=%d", err, up, ctr, len(sig), calls)
	}
}

func TestAuthenticateContextEnd(t *testing.T) {
	ch, _ := newChannel(t, 0x04, func([]byte) []byte { return sw(nil, 0x6985) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, err := Authenticate(ctx, ch, testReq([]byte{1}), 5*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestShortResponse(t *testing.T) {
	ch, _ := newChannel(t, 0x04, func([]byte) []byte { return []byte{0x90} })
	if _, err := CheckOnly(context.Background(), ch, testReq([]byte{1})); !errors.Is(err, ErrMalformedResponse) {
		t.Fatal(err)
	}
}

func TestSignatureBounds(t *testing.T) {
	for _, n := range []int{0, 257} {
		ch, _ := newChannel(t, 0x04, func([]byte) []byte { return sw(okBody(n), 0x9000) })
		if _, _, _, err := Authenticate(context.Background(), ch, testReq([]byte{1}), time.Millisecond); !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
	for _, n := range []int{1, 256} {
		if _, _, sig, err := ParseResponse(sw(okBody(n), 0x9000)); err != nil || len(sig) != n {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
}

func TestParseResponse(t *testing.T) {
	up, ctr, sig, err := ParseResponse(sw([]byte{1, 0xDE, 0xAD, 0xBE, 0xEF, 0x30, 0x03, 1, 2, 3}, 0x9000))
	if err != nil || up != 1 || ctr != 0xDEADBEEF || !bytes.Equal(sig, []byte{0x30, 3, 1, 2, 3}) {
		t.Fatalf("%v %v %x %x", err, up, ctr, sig)
	}
	if _, _, _, err := ParseResponse([]byte{0x90}); !errors.Is(err, ErrMalformedResponse) {
		t.Fatal(err)
	}
	if _, _, _, err := ParseResponse(sw(nil, 0x6A80)); !errors.Is(err, ErrWrongData) {
		t.Fatal(err)
	}
}

func TestNoMsgCapability(t *testing.T) {
	ch, _ := newChannel(t, 0x04|0x08, func([]byte) []byte { return sw(nil, 0x9000) })
	if _, err := CheckOnly(context.Background(), ch, testReq([]byte{1})); !errors.Is(err, ctaphid.ErrNotSupported) {
		t.Fatal(err)
	}
}

func TestVersion(t *testing.T) {
	var got []byte
	ch, _ := newChannel(t, 0x04, func(p []byte) []byte { got = p; return sw([]byte("U2F_V2"), 0x9000) })
	v, err := Version(context.Background(), ch)
	if err != nil || v != "U2F_V2" {
		t.Fatal(v, err)
	}
	if !bytes.Equal(got, []byte{0, 3, 0, 0, 0, 0, 0}) {
		t.Fatalf("%x", got)
	}
	ch, _ = newChannel(t, 0x04, func([]byte) []byte { return sw(nil, 0x6D00) })
	if _, err := Version(context.Background(), ch); err == nil {
		t.Fatal("want error")
	}
}

func FuzzU2FResponse(f *testing.F) {
	f.Add(sw(okBody(70), 0x9000))
	f.Add([]byte{0x90})
	f.Add(sw(nil, 0x6985))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, sig, err := ParseResponse(b)
		if err == nil && (len(sig) < 1 || len(sig) > 256) {
			t.Fatalf("signature length %d", len(sig))
		}
	})
}
