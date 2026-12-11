package webauthn_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

const (
	rpID  = "vault.example.com"
	appID = "https://vault.example.com/app-id.json"
)

type shortClock struct{}

func (shortClock) WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 300*time.Millisecond)
}

var challenge = []byte("0123456789abcdef0123456789abcdef")

func cdj() []byte { return twofactor.BuildClientDataJSON(challenge, "https://vault.example.com") }

func request(allow ...[]byte) twofactor.WebAuthnRequest {
	return twofactor.WebAuthnRequest{Challenge: challenge, RPID: rpID, AllowCredentials: allow, UserVerification: "discouraged", Timeout: time.Minute}
}

func newAsserter(keys ...*softauthn.Key) (*webauthn.Asserter, *softauthn.Enumerator) {
	e := softauthn.NewEnumerator(keys...)
	return webauthn.New(webauthn.Options{Enumerator: e, Poll: 10 * time.Millisecond, Clock: shortClock{}, Logf: func(string, ...any) {}}), e
}

func verify(t *testing.T, as twofactor.Assertion, c *softauthn.Credential, rp string) {
	t.Helper()
	h := sha256.Sum256(as.ClientDataJSON)
	if string(as.CredentialID) != string(c.ID) {
		t.Fatal("credential id")
	}
	want := sha256.Sum256([]byte(rp))
	if string(as.AuthenticatorData[:32]) != string(want[:]) || as.AuthenticatorData[32]&1 == 0 {
		t.Fatal("authenticator data")
	}
	if err := c.Verify(append(append([]byte(nil), as.AuthenticatorData...), h[:]...), as.Signature); err != nil {
		t.Fatal(err)
	}
	if string(as.ClientDataJSON) != string(cdj()) {
		t.Fatal("client data")
	}
}

func TestSingleDevice(t *testing.T) {
	for _, alg := range []int{softauthn.RS256, softauthn.ES256} {
		k := softauthn.New(softauthn.Config{Algorithms: []int{alg}, TouchDelay: 20 * time.Millisecond})
		c := k.AddCredential(rpID, 0)
		a, _ := newAsserter(k)
		if !a.Present() {
			t.Fatal("present")
		}
		as, err := a.Assert(context.Background(), request([]byte("other"), c.ID), cdj())
		if err != nil {
			t.Fatal(err)
		}
		verify(t, as, c, rpID)
		if as.UsedAppID {
			t.Fatal("appid")
		}
		if k.OpenHandles() != 0 {
			t.Fatal("handle leak")
		}
	}
}

func TestU2FOnlyWithAppID(t *testing.T) {
	k := softauthn.New(softauthn.Config{U2FOnly: true, TouchDelay: 30 * time.Millisecond})
	c := k.AddLegacyU2F(appID)
	a, _ := newAsserter(k)
	r := request(c.ID)
	r.AppID = appID
	as, err := a.Assert(context.Background(), r, cdj())
	if err != nil {
		t.Fatal(err)
	}
	if !as.UsedAppID || len(as.AuthenticatorData) != 37 {
		t.Fatalf("appid=%v len=%d", as.UsedAppID, len(as.AuthenticatorData))
	}
	verify(t, as, c, appID)
	if k.RequestsOf("u2f-authenticate") < 2 {
		t.Fatal("the poll must repeat until the touch")
	}
}

func TestU2FOnlyWithRPID(t *testing.T) {
	k := softauthn.New(softauthn.Config{U2FOnly: true})
	c := k.AddLegacyU2F(rpID)
	a, _ := newAsserter(k)
	r := request(c.ID)
	r.AppID = appID
	as, err := a.Assert(context.Background(), r, cdj())
	if err != nil || as.UsedAppID {
		t.Fatal(err, as.UsedAppID)
	}
	verify(t, as, c, rpID)
}

func TestU2FOnlyNoCredential(t *testing.T) {
	k := softauthn.New(softauthn.Config{U2FOnly: true})
	k.AddLegacyU2F(appID)
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request([]byte("nope")), cdj())
	if !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
}

func TestFIDO2CredentialUnderAppID(t *testing.T) {
	k := softauthn.New(softauthn.Config{Algorithms: []int{softauthn.ES256}})
	c := k.AddCredential(appID, 0)
	a, _ := newAsserter(k)
	r := request(c.ID)
	r.AppID = appID
	as, err := a.Assert(context.Background(), r, cdj())
	if err != nil {
		t.Fatal(err)
	}
	if !as.UsedAppID {
		t.Fatal("UsedAppID")
	}
	verify(t, as, c, appID)
	// without the extension the credential is not found
	_, err = a.Assert(context.Background(), request(c.ID), cdj())
	if !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
}

func TestSecondDeviceHasCredential(t *testing.T) {
	k1 := softauthn.New(softauthn.Config{Name: "one"})
	k2 := softauthn.New(softauthn.Config{Name: "two"})
	c := k2.AddCredential(rpID, 0)
	a, _ := newAsserter(k1, k2)
	as, err := a.Assert(context.Background(), request(c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	if k1.RequestsOf("getAssertion") == 0 {
		t.Fatal("first key not asked")
	}
}

func TestFirstTouchWinsAndOtherIsCancelled(t *testing.T) {
	slow := softauthn.New(softauthn.Config{Name: "slow", NeverTouch: true})
	fast := softauthn.New(softauthn.Config{Name: "fast", TouchDelay: 30 * time.Millisecond})
	cs := slow.AddCredential(rpID, 0)
	cf := fast.AddCredential(rpID, 0)
	a, _ := newAsserter(slow, fast)
	as, err := a.Assert(context.Background(), request(cs.ID, cf.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, cf, rpID)
	if slow.Cancels() != 1 {
		t.Fatalf("cancels %d", slow.Cancels())
	}
	if slow.OpenHandles() != 0 || fast.OpenHandles() != 0 {
		t.Fatal("handles")
	}
	reqs := slow.Requests()
	if !reqs[len(reqs)-1].Cancelled {
		t.Fatal("slow key not cancelled")
	}
}

func TestNoDevice(t *testing.T) {
	a, _ := newAsserter()
	if a.Present() {
		t.Fatal("present")
	}
	if _, err := a.Assert(context.Background(), request([]byte("x")), cdj()); !errors.Is(err, twofactor.ErrNoSecurityKey) {
		t.Fatal(err)
	}
}

func TestEnumeratorError(t *testing.T) {
	a, e := newAsserter(softauthn.New(softauthn.Config{}))
	e.Err = errors.New("boom")
	if a.Present() {
		t.Fatal("present")
	}
	if _, err := a.Assert(context.Background(), request([]byte("x")), cdj()); err == nil {
		t.Fatal("error expected")
	}
}

func TestNoMatchingCredential(t *testing.T) {
	k := softauthn.New(softauthn.Config{})
	k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request([]byte("unknown")), cdj())
	if !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
	if _, err := a.Assert(context.Background(), request(), cdj()); !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatalf("empty allow list: %v", err)
	}
	for _, r := range k.Requests() {
		if r.Kind == "getAssertion" && r.UP {
			t.Fatal("a touch was requested without a match")
		}
	}
}

func TestUserVerification(t *testing.T) {
	cases := map[string]struct {
		cfg softauthn.Config
		uv  string
	}{
		"alwaysUv":           {softauthn.Config{AlwaysUv: true}, "discouraged"},
		"clientPin+required": {softauthn.Config{ClientPin: true}, "required"},
		"device lies":        {softauthn.Config{Fault: softauthn.Fault{PINRequired: true}}, "discouraged"},
	}
	for name, tc := range cases {
		k := softauthn.New(tc.cfg)
		c := k.AddCredential(rpID, 0)
		a, _ := newAsserter(k)
		r := request(c.ID)
		r.UserVerification = tc.uv
		if _, err := a.Assert(context.Background(), r, cdj()); !errors.Is(err, twofactor.ErrUserVerificationRequired) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key with a PIN works without it when the server does not require verification.
	k := softauthn.New(softauthn.Config{ClientPin: true})
	c := k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	if _, err := a.Assert(context.Background(), request(c.ID), cdj()); err != nil {
		t.Fatal(err)
	}
}

func TestPINDeviceAndGoodDevice(t *testing.T) {
	pin := softauthn.New(softauthn.Config{AlwaysUv: true})
	good := softauthn.New(softauthn.Config{})
	c := good.AddCredential(rpID, 0)
	a, _ := newAsserter(pin, good)
	as, err := a.Assert(context.Background(), request(c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
}

func TestTimeout(t *testing.T) {
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request(c.ID), cdj())
	if !errors.Is(err, webauthn.ErrTimeout) {
		t.Fatal(err)
	}
	if k.Cancels() == 0 || k.OpenHandles() != 0 {
		t.Fatalf("cancels %d handles %d", k.Cancels(), k.OpenHandles())
	}
}

func TestContextCancel(t *testing.T) {
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential(rpID, 0)
	a := webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k)})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := a.Assert(ctx, request(c.ID), cdj())
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second || k.OpenHandles() != 0 || k.Cancels() == 0 {
		t.Fatalf("slow or leaking: %v handles %d cancels %d", time.Since(start), k.OpenHandles(), k.Cancels())
	}
}

// recordClock keeps the timeout that Assert asks for and shortens the real one.
type recordClock struct {
	mu   sync.Mutex
	asks []time.Duration
	real time.Duration
}

func (c *recordClock) WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	c.mu.Lock()
	c.asks = append(c.asks, d)
	c.mu.Unlock()
	return context.WithTimeout(ctx, c.real)
}

func TestRequestTimeoutBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"below the floor", time.Millisecond, 10 * time.Second},
		{"zero", 0, twofactor.DefaultTimeout},
		{"in range", 30 * time.Second, 30 * time.Second},
		{"above the ceiling", time.Hour, 120 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := softauthn.New(softauthn.Config{NeverTouch: true})
			c := k.AddCredential(rpID, 0)
			clk := &recordClock{real: 100 * time.Millisecond}
			a := webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Clock: clk})
			r := request(c.ID)
			r.Timeout = tc.in
			_, err := a.Assert(context.Background(), r, cdj())
			if !errors.Is(err, webauthn.ErrTimeout) {
				t.Fatal(err)
			}
			if len(clk.asks) != 1 || clk.asks[0] != tc.want {
				t.Fatalf("asked %v, want %v", clk.asks, tc.want)
			}
		})
	}
}

func TestBatching(t *testing.T) {
	k := softauthn.New(softauthn.Config{MaxCredentialCountInList: 8, MaxCredentialIDLength: 64})
	var allow [][]byte
	for i := 0; i < 29; i++ {
		allow = append(allow, append([]byte{byte(i)}, make([]byte, 31)...))
	}
	c := k.AddCredential(rpID, 0)
	allow = append(allow, c.ID)
	a, _ := newAsserter(k)
	as, err := a.Assert(context.Background(), request(allow...), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	pre := 0
	for _, r := range k.Requests() {
		if r.Kind != "getAssertion" {
			continue
		}
		if len(r.Allow) > 8 {
			t.Fatalf("batch of %d", len(r.Allow))
		}
		if !r.UP {
			pre++
		}
	}
	if pre != 4 {
		t.Fatalf("pre-flight requests: %d", pre)
	}
}

func TestLongIDFiltered(t *testing.T) {
	k := softauthn.New(softauthn.Config{MaxCredentialCountInList: 8, MaxCredentialIDLength: 64})
	c := k.AddCredential(rpID, 0)
	long := make([]byte, 100)
	a, _ := newAsserter(k)
	if _, err := a.Assert(context.Background(), request(long, c.ID), cdj()); err != nil {
		t.Fatal(err)
	}
	for _, r := range k.Requests() {
		for _, id := range r.Allow {
			if len(id) > 64 {
				t.Fatal("long id sent")
			}
		}
	}
	if _, err := a.Assert(context.Background(), request(long), cdj()); !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
}

func TestRejectUPFalseFallback(t *testing.T) {
	k := softauthn.New(softauthn.Config{RejectUPFalse: true, MaxCredentialCountInList: 2})
	var allow [][]byte
	for i := 0; i < 3; i++ {
		allow = append(allow, []byte{byte(i), 9, 9})
	}
	c := k.AddCredential(rpID, 0)
	allow = append(allow, c.ID)
	a, _ := newAsserter(k)
	as, err := a.Assert(context.Background(), request(allow...), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
}

func TestMalformedDeviceDoesNotBlockOthers(t *testing.T) {
	faults := map[string]softauthn.Fault{
		"status":      {Status: 0x7F},
		"cbor":        {MalformedCBOR: true},
		"getinfo":     {GetInfoMalformed: true},
		"getinfo-err": {GetInfoStatus: 0x01},
		"wrong cid":   {WrongCID: true},
		"no answer":   {NoAnswer: true},
	}
	for name, f := range faults {
		bad := softauthn.New(softauthn.Config{Name: "bad", Fault: f})
		bad.AddCredential(rpID, 0)
		good := softauthn.New(softauthn.Config{Name: "good", TouchDelay: 20 * time.Millisecond})
		c := good.AddCredential(rpID, 0)
		a, _ := newAsserter(bad, good)
		as, err := a.Assert(context.Background(), request(c.ID), cdj())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		verify(t, as, c, rpID)
	}
}

func TestMalformedAloneGivesCleanError(t *testing.T) {
	for _, f := range []softauthn.Fault{{Status: 0x7F}, {MalformedCBOR: true}, {GetInfoMalformed: true}} {
		bad := softauthn.New(softauthn.Config{Fault: f})
		c := bad.AddCredential(rpID, 0)
		a, _ := newAsserter(bad)
		_, err := a.Assert(context.Background(), request(c.ID), cdj())
		if err == nil || errors.Is(err, webauthn.ErrNoCredentials) {
			t.Errorf("%+v: %v", f, err)
		}
	}
}

func TestBadAuthenticatorData(t *testing.T) {
	for name, f := range map[string]softauthn.Fault{"rpIdHash": {BadRPIDHash: true}, "up flag": {NoUPFlag: true}} {
		k := softauthn.New(softauthn.Config{Fault: f})
		c := k.AddCredential(rpID, 0)
		a, _ := newAsserter(k)
		_, err := a.Assert(context.Background(), request(c.ID), cdj())
		if err == nil || errors.Is(err, webauthn.ErrNoCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPermissionHint(t *testing.T) {
	k := softauthn.New(softauthn.Config{OpenError: &ctaphid.ErrPermission{Path: "/dev/hidraw7", Err: fs.ErrPermission}})
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request([]byte("x")), cdj())
	if err == nil || !strings.Contains(err.Error(), "/dev/hidraw7") || !strings.Contains(err.Error(), "plugdev") || !strings.Contains(err.Error(), "udev") {
		t.Fatal(err)
	}
	// One readable key is enough: the unreadable one is skipped.
	good := softauthn.New(softauthn.Config{})
	c := good.AddCredential(rpID, 0)
	a, _ = newAsserter(k, good)
	if _, err := a.Assert(context.Background(), request(c.ID), cdj()); err != nil {
		t.Fatal(err)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	settle := func() int {
		for i := 0; i < 50; i++ {
			runtime.GC()
			time.Sleep(20 * time.Millisecond)
		}
		return runtime.NumGoroutine()
	}
	before := settle()
	for i := 0; i < 5; i++ {
		slow := softauthn.New(softauthn.Config{NeverTouch: true})
		fast := softauthn.New(softauthn.Config{TouchDelay: 10 * time.Millisecond})
		u := softauthn.New(softauthn.Config{U2FOnly: true, NeverTouch: true})
		cs, cf, cu := slow.AddCredential(rpID, 0), fast.AddCredential(rpID, 0), u.AddLegacyU2F(rpID)
		a, _ := newAsserter(slow, fast, u)
		if _, err := a.Assert(context.Background(), request(cs.ID, cf.ID, cu.ID), cdj()); err != nil {
			t.Fatal(err)
		}
		a, _ = newAsserter(slow)
		if _, err := a.Assert(context.Background(), request(cs.ID), cdj()); !errors.Is(err, webauthn.ErrTimeout) {
			t.Fatal(err)
		}
	}
	if after := settle(); after > before+1 {
		buf := make([]byte, 1<<16)
		t.Fatalf("goroutines %d -> %d\n%s", before, after, buf[:runtime.Stack(buf, true)])
	}
}

func quickAsserter(quick time.Duration, keys ...*softauthn.Key) *webauthn.Asserter {
	return webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(keys...), Poll: 10 * time.Millisecond,
		Clock: &recordClock{real: 20 * time.Second}, QuickTimeout: quick, Logf: func(string, ...any) {}})
}

func TestSilentKeyDoesNotDelayTheFallback(t *testing.T) {
	nocred := softauthn.New(softauthn.Config{Name: "nocred"})
	dead := softauthn.New(softauthn.Config{Name: "dead", Fault: softauthn.Fault{NoAnswer: true}})
	start := time.Now()
	_, err := quickAsserter(300*time.Millisecond, nocred, dead).Assert(context.Background(), request([]byte("unknown-credential-id-123")), cdj())
	if !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the silent key delayed the result for %v (the overall timeout is 20 s)", d)
	}
	if nocred.OpenHandles() != 0 || dead.OpenHandles() != 0 {
		t.Fatal("handle leak")
	}
}

func TestSilentKeyDoesNotStopAnotherKey(t *testing.T) {
	good := softauthn.New(softauthn.Config{Name: "good", TouchDelay: 50 * time.Millisecond})
	c := good.AddCredential(rpID, 0)
	dead := softauthn.New(softauthn.Config{Name: "dead", Fault: softauthn.Fault{NoAnswer: true}})
	as, err := quickAsserter(200*time.Millisecond, dead, good).Assert(context.Background(), request(c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
}

func TestParentContextShorterThanTheMinimum(t *testing.T) {
	k := softauthn.New(softauthn.Config{TouchDelay: 50 * time.Millisecond})
	c := k.AddCredential(rpID, softauthn.ES256)
	a, _ := newAsserter(k)
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	_, err := a.Assert(ctx, request(c.ID), cdj())
	if !errors.Is(err, webauthn.ErrTimeout) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if k.OpenHandles() != 0 {
		t.Fatal("handle leak")
	}
}

func TestHostileAllowListOrder(t *testing.T) {
	for _, status := range []byte{0, softauthn.StatusInvalidLength, softauthn.StatusInvalidParameter} {
		k := softauthn.New(softauthn.Config{HiddenMaxIDLength: 100, HiddenMaxIDStatus: status, TouchDelay: 10 * time.Millisecond})
		c := k.AddCredential(rpID, 0)
		huge := bytes.Repeat([]byte{0xAA}, 1023)
		a, _ := newAsserter(k)
		as, err := a.Assert(context.Background(), request(huge, []byte("unknown-id"), c.ID), cdj())
		if err != nil {
			t.Fatalf("status 0x%02x: %v", status, err)
		}
		verify(t, as, c, rpID)
	}
}

// A key without a reported limit answers a whole batch with an error because of one id: the ids go singly.
func TestBatchWithOneBadIDIsRetriedSingly(t *testing.T) {
	k := softauthn.New(softauthn.Config{HiddenMaxIDLength: 40, TouchDelay: 10 * time.Millisecond})
	c := k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	as, err := a.Assert(context.Background(), request(bytes.Repeat([]byte{1}, 80), []byte("unknown-id"), c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	singles := 0
	for _, r := range k.Requests() {
		if r.Kind == "getAssertion" && len(r.Allow) == 1 {
			singles++
		}
	}
	if singles < 3 {
		t.Fatalf("single requests: %d", singles)
	}
}

func TestEveryBatchTooLargeGivesNoCredentials(t *testing.T) {
	k := softauthn.New(softauthn.Config{HiddenMaxIDLength: 10})
	k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request(bytes.Repeat([]byte{1}, 80), bytes.Repeat([]byte{2}, 81)), cdj())
	if !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatal(err)
	}
}
