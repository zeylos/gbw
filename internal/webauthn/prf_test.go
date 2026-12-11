package webauthn_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ctap"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/passkey"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

const (
	testPIN   = "123456"
	testEmail = "alice@example.com"
)

var userHandle = []byte("user-handle-0001")

// uiLog is a UI that records every call in order.
type uiLog struct {
	mu        sync.Mutex
	events    []string
	pins      []webauthn.PINRequest
	touches   []webauthn.TouchRequest
	pinOpen   bool
	overlap   bool
	answers   []string
	nilPIN    bool
	pinErr    error
	onTouch   func()
	answerIdx int
}

func (l *uiLog) ui() webauthn.UI {
	return webauthn.UI{
		PIN: func(_ context.Context, r webauthn.PINRequest) (*locked.Buffer, error) {
			l.mu.Lock()
			l.events = append(l.events, "pin-open")
			l.pins = append(l.pins, r)
			l.pinOpen = true
			ans := testPIN
			if l.answerIdx < len(l.answers) {
				ans = l.answers[l.answerIdx]
			}
			l.answerIdx++
			l.mu.Unlock()
			defer func() {
				l.mu.Lock()
				l.pinOpen = false
				l.events = append(l.events, "pin-close")
				l.mu.Unlock()
			}()
			if l.pinErr != nil {
				return nil, l.pinErr
			}
			if l.nilPIN {
				return nil, nil
			}
			return locked.FromBytes([]byte(ans))
		},
		Touch: func(_ context.Context, r webauthn.TouchRequest) func() {
			l.mu.Lock()
			l.events = append(l.events, "touch-open")
			l.touches = append(l.touches, r)
			if l.pinOpen {
				l.overlap = true
			}
			f := l.onTouch
			l.mu.Unlock()
			if f != nil {
				f()
			}
			return func() { l.mu.Lock(); l.events = append(l.events, "touch-close"); l.mu.Unlock() }
		},
	}
}

func (l *uiLog) eventList() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.events, ",")
}

func pinKeyConfig(mut func(*softauthn.Config)) softauthn.Config {
	c := softauthn.Config{Name: "key", Algorithms: []int{softauthn.ES256}, PIN: testPIN, HMACSecret: true, ResidentKey: true,
		PinUvAuthToken: true, PINProtocols: []int{2, 1}, Versions: []string{"FIDO_2_1"}}
	if mut != nil {
		mut(&c)
	}
	return c
}

func newPRFKey(mut func(*softauthn.Config)) (*softauthn.Key, *softauthn.Credential) {
	k := softauthn.New(pinKeyConfig(mut))
	c := k.AddResidentCredential(rpID, 0, softauthn.User{ID: userHandle, Name: testEmail}, true)
	return k, c
}

func unlockRequest(ids ...[]byte) passkey.PRFRequest {
	return passkey.PRFRequest{RPID: rpID, ClientDataHash: sha256.Sum256([]byte("random")), AllowCredentials: ids,
		Salt: passkey.Salt(), Timeout: time.Minute}
}

func loginRequest() passkey.PRFRequest {
	r := unlockRequest()
	r.Login, r.Email = true, testEmail
	return r
}

func subcommands(k *softauthn.Key) []byte { return k.ClientPINSubcommands() }

func tokenAttempts(k *softauthn.Key) int {
	n := 0
	for _, s := range subcommands(k) {
		if s == softauthn.SubGetPINToken || s == softauthn.SubGetTokenWithPerms {
			n++
		}
	}
	return n
}

func wantPRF(t *testing.T, res passkey.PRFResult, c *softauthn.Credential) {
	t.Helper()
	if res.PRF == nil || res.PRF.Len() != 32 {
		t.Fatal("PRF output")
	}
	salt := passkey.Salt()
	withUV, withoutUV := c.HMACOutput(true, salt[:]), c.HMACOutput(false, salt[:])
	_ = res.PRF.With(func(p []byte) error {
		if !bytes.Equal(p, withUV) {
			t.Error("the PRF output is not the output with UV")
		}
		if bytes.Equal(p, withoutUV) {
			t.Error("the PRF output is the output without UV")
		}
		return nil
	})
}

func TestPRFUnlockForEachKeyStyle(t *testing.T) {
	cases := map[string]struct {
		mut   func(*softauthn.Config)
		proto uint
		sub   byte
	}{
		"protocol 2 with permissions":      {nil, 2, softauthn.SubGetTokenWithPerms},
		"protocol 1 with permissions":      {func(c *softauthn.Config) { c.PINProtocols = []int{1} }, 1, softauthn.SubGetTokenWithPerms},
		"list one then two prefers two":    {func(c *softauthn.Config) { c.PINProtocols = []int{1, 2} }, 2, softauthn.SubGetTokenWithPerms},
		"CTAP 2.0 key with legacy token":   {func(c *softauthn.Config) { c.PINProtocols = nil; c.PinUvAuthToken = false; c.Versions = nil }, 1, softauthn.SubGetPINToken},
		"protocol 2 key without 2.1 token": {func(c *softauthn.Config) { c.PinUvAuthToken = false }, 2, softauthn.SubGetPINToken},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			k, c := newPRFKey(tc.mut)
			a, _ := newAsserter(k)
			l := &uiLog{}
			req := unlockRequest(c.ID)
			res, err := a.AssertPRF(context.Background(), req, l.ui())
			if err != nil {
				t.Fatal(err)
			}
			defer res.PRF.Destroy()
			wantPRF(t, res, c)
			if !bytes.Equal(res.CredentialID, c.ID) {
				t.Error("credential id")
			}
			h := append(append([]byte(nil), res.AuthenticatorData...), req.ClientDataHash[:]...)
			if err := c.Verify(h, res.Signature); err != nil {
				t.Error(err)
			}
			if got := subcommands(k); !bytes.Equal(got, []byte{softauthn.SubGetPINRetries, softauthn.SubGetKeyAgreement, tc.sub}) {
				t.Errorf("subcommands %v", got)
			}
			for _, r := range k.Requests() {
				if r.Kind == "clientPIN" && uint(r.Protocol) != tc.proto {
					t.Errorf("protocol %d", r.Protocol)
				}
			}
			if l.eventList() != "pin-open,pin-close,touch-open,touch-close" {
				t.Errorf("events %s", l.eventList())
			}
			if len(l.pins) != 1 || l.pins[0].RPID != rpID || l.pins[0].Retries != 8 || l.pins[0].Warn || l.pins[0].MinLength != 4 {
				t.Errorf("pin request %+v", l.pins)
			}
			if k.OpenHandles() != 0 {
				t.Error("handle left open")
			}
		})
	}
}

func TestDeviceLabelIsCleaned(t *testing.T) {
	k, c := newPRFKey(func(cfg *softauthn.Config) { cfg.Name = "Evil\x1b[31m‮ key " + strings.Repeat("x", 100) })
	a, _ := newAsserter(k)
	l := &uiLog{}
	res, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
	if err != nil {
		t.Fatal(err)
	}
	res.PRF.Destroy()
	d := l.pins[0].Device
	if strings.ContainsAny(d, "\x1b‮") || !strings.HasSuffix(d, "... (1209:0001)") || len(d) > 80 {
		t.Errorf("label %q", d)
	}
	if l.touches[0].Device != d || l.touches[0].RPID != rpID {
		t.Errorf("touch %+v", l.touches[0])
	}
}

func TestPRFLoginWithDiscoverableCredential(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	req := loginRequest()
	req.Email = "ALICE@Example.COM"
	res, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	defer res.PRF.Destroy()
	wantPRF(t, res, c)
	if !bytes.Equal(res.UserHandle, userHandle) || !bytes.Equal(res.CredentialID, c.ID) {
		t.Errorf("handle %q", res.UserHandle)
	}
}

func TestPRFLoginWithSeveralPasskeysOfOneSite(t *testing.T) {
	k, first := newPRFKey(nil)
	k.AddResidentCredential(rpID, 0, softauthn.User{ID: []byte("other-user-1"), Name: "bob@example.com"}, true)
	last := k.AddResidentCredential(rpID, 0, softauthn.User{ID: []byte("other-user-2"), Name: "carol@example.com"}, true)
	a, _ := newAsserter(k)
	for name, c := range map[string]struct {
		email string
		cred  *softauthn.Credential
		user  string
	}{
		"oldest, last in the list":  {testEmail, first, string(userHandle)},
		"newest, first in the list": {"carol@example.com", last, "other-user-2"},
	} {
		req := loginRequest()
		req.Email = c.email
		res, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantPRF(t, res, c.cred)
		if string(res.UserHandle) != c.user || !bytes.Equal(res.CredentialID, c.cred.ID) {
			t.Errorf("%s: wrong passkey", name)
		}
		h := append(append([]byte(nil), res.AuthenticatorData...), req.ClientDataHash[:]...)
		if err := c.cred.Verify(h, res.Signature); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		res.PRF.Destroy()
	}
	req := loginRequest()
	req.Email = "nobody@example.com"
	if _, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui()); !errors.Is(err, webauthn.ErrNoMatchingPasskey) {
		t.Errorf("no match: %v", err)
	}
	req.Email = ""
	if _, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui()); !errors.Is(err, webauthn.ErrNoMatchingPasskey) {
		t.Errorf("no email: %v", err)
	}
}

func TestPRFOutputOfTheSecondPasskeyFromGetNextAssertion(t *testing.T) {
	k := softauthn.New(pinKeyConfig(nil))
	k.AddResidentCredential(rpID, 0, softauthn.User{ID: []byte("other-user-1"), Name: testEmail}, true)
	other := k.AddResidentCredential(rpID, 0, softauthn.User{ID: []byte("other-user-2"), Name: "bob@example.com"}, true)
	a, _ := newAsserter(k)
	req := loginRequest()
	req.Email = "bob@example.com"
	res, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	defer res.PRF.Destroy()
	wantPRF(t, res, other)
	if got := k.RequestsOf("getNextAssertion"); got != 0 {
		t.Fatalf("the newest passkey is first: %d getNextAssertion requests", got)
	}

	res2, err := a.AssertPRF(context.Background(), func() passkey.PRFRequest { r := loginRequest(); r.Email = testEmail; return r }(), (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	defer res2.PRF.Destroy()
	if got := k.RequestsOf("getNextAssertion"); got != 1 {
		t.Fatalf("%d getNextAssertion requests, want 1", got)
	}
	if string(res2.UserHandle) != "other-user-1" {
		t.Errorf("handle %q", res2.UserHandle)
	}
	salt := passkey.Salt()
	var want []byte
	for _, c := range k.Credentials() {
		if bytes.Equal(c.ID, res2.CredentialID) {
			want = c.HMACOutput(true, salt[:])
		}
	}
	_ = res2.PRF.With(func(p []byte) error {
		if want == nil || !bytes.Equal(p, want) {
			t.Error("the PRF output of the second assertion is not the output with UV")
		}
		return nil
	})
}

func TestPRFLoginWithManyPasskeysOfOneSite(t *testing.T) {
	for name, c := range map[string]struct {
		count   int
		wantErr bool
	}{
		"20 passkeys, match is last":  {20, false},
		"64 passkeys, match is last":  {64, false},
		"65 passkeys, match too late": {65, true},
	} {
		k := softauthn.New(pinKeyConfig(nil))
		match := k.AddResidentCredential(rpID, 0, softauthn.User{ID: userHandle, Name: testEmail}, true)
		for i := 1; i < c.count; i++ {
			k.AddResidentCredential(rpID, 0, softauthn.User{ID: []byte(fmt.Sprintf("other-%d", i)), Name: fmt.Sprintf("u%d@example.com", i)}, true)
		}
		a, _ := newAsserter(k)
		res, err := a.AssertPRF(context.Background(), loginRequest(), (&uiLog{}).ui())
		if c.wantErr {
			if !errors.Is(err, webauthn.ErrNoMatchingPasskey) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantPRF(t, res, match)
		res.PRF.Destroy()
	}
}

func TestPRFLoginWithOnePasskeyOfAnotherUser(t *testing.T) {
	k, _ := newPRFKey(nil)
	a, _ := newAsserter(k)
	req := loginRequest()
	req.Email = "bob@example.com"
	if _, err := a.AssertPRF(context.Background(), req, (&uiLog{}).ui()); !errors.Is(err, webauthn.ErrNoMatchingPasskey) {
		t.Fatal(err)
	}
}

func TestSeveralKeysAtUnlock(t *testing.T) {
	t.Run("one holder", func(t *testing.T) {
		k1, _ := newPRFKey(func(c *softauthn.Config) { c.Name = "one" })
		k2 := softauthn.New(pinKeyConfig(func(c *softauthn.Config) { c.Name = "two" }))
		c2 := k2.AddResidentCredential(rpID, 0, softauthn.User{ID: userHandle, Name: testEmail}, true)
		other := []byte("credential-of-nobody-0000000000x")
		a, _ := newAsserter(k1, k2)
		res, err := a.AssertPRF(context.Background(), unlockRequest(other, c2.ID), (&uiLog{}).ui())
		if err != nil {
			t.Fatal(err)
		}
		defer res.PRF.Destroy()
		wantPRF(t, res, c2)
		if k1.ClientPINCalls() != 0 || k1.RequestsOf("getAssertion") != 1 {
			t.Errorf("key one: %d PIN calls", k1.ClientPINCalls())
		}
	})
	t.Run("a key without PIN is ignored", func(t *testing.T) {
		k1 := softauthn.New(softauthn.Config{Name: "nopin", PINSupported: true, HMACSecret: true})
		k2, c2 := newPRFKey(nil)
		a, _ := newAsserter(k1, k2)
		res, err := a.AssertPRF(context.Background(), unlockRequest(c2.ID), (&uiLog{}).ui())
		if err != nil {
			t.Fatal(err)
		}
		res.PRF.Destroy()
		if k1.ClientPINCalls() != 0 {
			t.Error("PIN call on a key without PIN")
		}
	})
	t.Run("two holders", func(t *testing.T) {
		k1, c := newPRFKey(func(cfg *softauthn.Config) { cfg.Name = "one" })
		k2 := softauthn.New(pinKeyConfig(func(cfg *softauthn.Config) { cfg.Name = "two" }))
		k2.AddResidentCredential(rpID, 0, softauthn.User{ID: userHandle, Name: testEmail}, true).ID = c.ID
		a, _ := newAsserter(k1, k2)
		l := &uiLog{}
		if _, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui()); !errors.Is(err, webauthn.ErrSeveralKeys) {
			t.Fatal(err)
		}
		if len(l.pins) != 0 {
			t.Error("dialogue opened")
		}
	})
	t.Run("no holder", func(t *testing.T) {
		k1, _ := newPRFKey(func(cfg *softauthn.Config) { cfg.Name = "one" })
		k2, _ := newPRFKey(func(cfg *softauthn.Config) { cfg.Name = "two" })
		a, _ := newAsserter(k1, k2)
		l := &uiLog{}
		_, err := a.AssertPRF(context.Background(), unlockRequest([]byte("credential-of-nobody-0000000000x")), l.ui())
		if !errors.Is(err, webauthn.ErrNoPasskeyKey) || len(l.pins) != 0 {
			t.Fatal(err)
		}
	})
	t.Run("one candidate with a hidden credential", func(t *testing.T) {
		k, c := newPRFKey(func(cfg *softauthn.Config) { cfg.Fault.CredProtectRefusal = true })
		a, _ := newAsserter(k)
		res, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), (&uiLog{}).ui())
		if err != nil {
			t.Fatal(err)
		}
		res.PRF.Destroy()
	})
}

func TestKeysThatAreNoCandidates(t *testing.T) {
	cases := map[string]struct {
		cfg  softauthn.Config
		want error
	}{
		"PIN not set":      {softauthn.Config{PINSupported: true, HMACSecret: true, Versions: []string{"FIDO_2_1"}}, webauthn.ErrPINNotSet},
		"no hmac-secret":   {pinKeyConfig(func(c *softauthn.Config) { c.HMACSecret = false }), webauthn.ErrNoCapableKey},
		"no PIN support":   {softauthn.Config{HMACSecret: true}, webauthn.ErrNoCapableKey},
		"U2F only":         {softauthn.Config{U2FOnly: true}, webauthn.ErrNoCapableKey},
		"PIN change first": {pinKeyConfig(func(c *softauthn.Config) { c.ForcePINChange = true }), webauthn.ErrPINChangeRequired},
	}
	for name, tc := range cases {
		k := softauthn.New(tc.cfg)
		a, _ := newAsserter(k)
		l := &uiLog{}
		_, err := a.AssertPRF(context.Background(), unlockRequest([]byte("some-credential-id-0000000000000")), l.ui())
		if !errors.Is(err, tc.want) || len(l.pins) != 0 || k.ClientPINCalls() > 1 {
			t.Errorf("%s: %v", name, err)
		}
	}
	a, _ := newAsserter()
	if _, err := a.AssertPRF(context.Background(), loginRequest(), (&uiLog{}).ui()); !errors.Is(err, twofactor.ErrNoSecurityKey) {
		t.Errorf("no key: %v", err)
	}
}

func TestLoginNeedsExactlyOneCandidate(t *testing.T) {
	k1, _ := newPRFKey(func(c *softauthn.Config) { c.Name = "one" })
	k2, _ := newPRFKey(func(c *softauthn.Config) { c.Name = "two" })
	a, _ := newAsserter(k1, k2)
	l := &uiLog{}
	if _, err := a.AssertPRF(context.Background(), loginRequest(), l.ui()); !errors.Is(err, webauthn.ErrSeveralKeys) || len(l.pins) != 0 {
		t.Fatal(err)
	}
	if err := webauthn.ErrSeveralKeys; err.Error() != "connect only one security key" {
		t.Error(err)
	}
	noRK := softauthn.New(pinKeyConfig(func(c *softauthn.Config) { c.ResidentKey = false }))
	a, _ = newAsserter(noRK)
	if _, err := a.AssertPRF(context.Background(), loginRequest(), (&uiLog{}).ui()); !errors.Is(err, webauthn.ErrNoCapableKey) {
		t.Errorf("no rk: %v", err)
	}
	k3, _ := newPRFKey(func(c *softauthn.Config) { c.Name = "three" })
	a, _ = newAsserter(k3, softauthn.New(softauthn.Config{PINSupported: true, HMACSecret: true, ResidentKey: true}))
	res, err := a.AssertPRF(context.Background(), loginRequest(), (&uiLog{}).ui())
	if err != nil {
		t.Fatalf("second key without PIN: %v", err)
	}
	res.PRF.Destroy()
}

func TestWrongPINCostsOneAttemptAndReturnsTheCount(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	l := &uiLog{answers: []string{"000000"}}
	_, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
	var w *webauthn.WrongPINError
	if !errors.As(err, &w) || w.Retries != 7 || w.PowerCycle || !errors.Is(err, ctap.ErrPINInvalid) {
		t.Fatalf("%v", err)
	}
	if w.Error() != "wrong PIN, 7 attempts remain" {
		t.Error(w.Error())
	}
	if len(l.pins) != 1 || tokenAttempts(k) != 1 || k.PINRetries() != 7 {
		t.Errorf("dialogues %d, token attempts %d, retries %d", len(l.pins), tokenAttempts(k), k.PINRetries())
	}
	if len(l.touches) != 0 || k.RequestsOf("getAssertion") != 0 {
		t.Error("touch or assertion after a wrong PIN")
	}
	if (&webauthn.WrongPINError{Retries: 1}).Error() != "wrong PIN, 1 attempt remains" {
		t.Error("singular")
	}
}

func TestThreeWrongPINsNeedANewConnection(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	var last error
	for range 3 {
		l := &uiLog{answers: []string{"000000"}}
		_, last = a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
	}
	var w *webauthn.WrongPINError
	if !errors.As(last, &w) || !w.PowerCycle {
		t.Fatalf("%v", last)
	}
	before := tokenAttempts(k)
	l := &uiLog{}
	if _, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui()); !errors.Is(err, webauthn.ErrPowerCycle) {
		t.Fatalf("%v", err)
	}
	if len(l.pins) != 0 || tokenAttempts(k) != before {
		t.Error("dialogue or token attempt in the power cycle state")
	}
	k.Reconnect()
	res, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	res.PRF.Destroy()
}

func TestBlockedPINOpensNoDialogue(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	var err error
	for range 8 {
		_, err = a.AssertPRF(context.Background(), unlockRequest(c.ID), (&uiLog{answers: []string{"000000"}}).ui())
		k.Reconnect()
	}
	if !errors.Is(err, webauthn.ErrPINBlocked) || k.PINRetries() != 0 {
		t.Fatalf("%v, retries %d", err, k.PINRetries())
	}
	before := tokenAttempts(k)
	l := &uiLog{}
	if _, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui()); !errors.Is(err, webauthn.ErrPINBlocked) {
		t.Fatalf("%v", err)
	}
	if len(l.pins) != 0 || tokenAttempts(k) != before {
		t.Error("dialogue or token attempt with 0 retries")
	}
}

func TestWarnAtThreeAttemptsOrFewer(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	for want := 8; want >= 3; want-- {
		l := &uiLog{answers: []string{"000000"}}
		_, _ = a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
		k.Reconnect()
		if got := l.pins[0]; got.Retries != uint(want) || got.Warn != (want <= 3) {
			t.Errorf("retries %d: %+v", want, got)
		}
	}
}

func TestUnicodePINRoundTrip(t *testing.T) {
	const decomposed = "p\u00e4sswo\u0308rt"
	const composed = "p\u00e4ssw\u00f6rt"
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("protocol %d", proto), func(t *testing.T) {
			mut := func(c *softauthn.Config) { c.PIN = composed; c.PINProtocols = []int{proto} }
			k, c := newPRFKey(mut)
			a, _ := newAsserter(k)
			res, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), (&uiLog{answers: []string{composed}}).ui())
			if err != nil {
				t.Fatal(err)
			}
			wantPRF(t, res, c)
			res.PRF.Destroy()
			k, c = newPRFKey(mut)
			a, _ = newAsserter(k)
			_, err = a.AssertPRF(context.Background(), unlockRequest(c.ID), (&uiLog{answers: []string{decomposed}}).ui())
			var w *webauthn.WrongPINError
			if !errors.As(err, &w) || w.Retries != 7 || !errors.Is(err, ctap.ErrPINInvalid) {
				t.Fatalf("other Unicode form: %v", err)
			}
		})
	}
}

func TestBadPINFormatSendsNoPINToTheKey(t *testing.T) {
	for name, pin := range map[string]string{"invalid UTF-8": "12\xff456", "too short": "123", "three code points": "ééé", "NUL": "123456\x00", "control": "123456\n", "too long": strings.Repeat("a", 64)} {
		k, c := newPRFKey(nil)
		a, _ := newAsserter(k)
		l := &uiLog{answers: []string{pin}}
		_, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
		if err == nil || !errors.Is(err, ctap.ErrPINInvalidChars) && !errors.Is(err, ctap.ErrPINTooShort) && !errors.Is(err, ctap.ErrPINTooLong) {
			t.Errorf("%s: %v", name, err)
		}
		if got := subcommands(k); !bytes.Equal(got, []byte{softauthn.SubGetPINRetries}) || k.PINRetries() != 8 {
			t.Errorf("%s: subcommands %v", name, got)
		}
		if len(l.touches) != 0 {
			t.Errorf("%s: touch", name)
		}
	}
	if !strings.Contains(ctap.ErrPINInvalidChars.Error(), "UTF-8") {
		t.Error("UTF-8 text")
	}
}

func TestCancelledPINDialogueSendsNothing(t *testing.T) {
	cancelled := errors.New("cancelled by the user")
	for name, l := range map[string]*uiLog{
		"nil buffer": {nilPIN: true},
		"error":      {pinErr: cancelled},
	} {
		k, c := newPRFKey(nil)
		a, _ := newAsserter(k)
		_, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui())
		want := webauthn.ErrPINCancelled
		if name == "error" {
			want = cancelled
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
		if got := subcommands(k); !bytes.Equal(got, []byte{softauthn.SubGetPINRetries}) || k.RequestsOf("getAssertion") != 0 || len(l.touches) != 0 {
			t.Errorf("%s: subcommands %v", name, got)
		}
	}
	a, _ := newAsserter(softauthn.New(pinKeyConfig(nil)))
	if _, err := a.AssertPRF(context.Background(), loginRequest(), webauthn.UI{}); !errors.Is(err, webauthn.ErrNoUI) {
		t.Errorf("no UI: %v", err)
	}
}

func TestFaultsGiveCleanErrors(t *testing.T) {
	cases := map[string]struct {
		fault softauthn.Fault
		login bool
		check func(error) bool
	}{
		"wrong key agreement key": {softauthn.Fault{WrongKeyAgreementKey: true}, false, func(e error) bool {
			var w *webauthn.WrongPINError
			return errors.As(e, &w) && w.Retries == 7
		}},
		"wrong length output": {softauthn.Fault{HMACOutputWrongLength: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrNoPRFOutput) }},
		"no ED flag":          {softauthn.Fault{NoEDFlag: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrNoPRFOutput) }},
		"no UV flag":          {softauthn.Fault{NoUVFlag: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrNotVerified) }},
		"token rejected": {softauthn.Fault{TokenRejected: true}, false, func(e error) bool {
			return errors.Is(e, ctap.ErrPINAuthInvalid) && strings.Contains(e.Error(), "rejected the PIN token")
		}},
		"garbage extension": {softauthn.Fault{ExtensionGarbage: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrBadAnswer) }},
		"dropped user id":   {softauthn.Fault{DropUserID: true}, true, func(e error) bool { return errors.Is(e, webauthn.ErrNoUserHandle) }},
		"no UP flag":        {softauthn.Fault{NoUPFlag: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrBadAnswer) }},
		"bad rpId hash":     {softauthn.Fault{BadRPIDHash: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrBadAnswer) }},
		"malformed answer":  {softauthn.Fault{MalformedCBOR: true}, false, func(e error) bool { return errors.Is(e, webauthn.ErrBadAnswer) }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			k, c := newPRFKey(func(cfg *softauthn.Config) { cfg.Fault = tc.fault })
			a, _ := newAsserter(k)
			req := unlockRequest(c.ID)
			if tc.login {
				req = loginRequest()
			}
			l := &uiLog{}
			res, err := a.AssertPRF(context.Background(), req, l.ui())
			if err == nil || !tc.check(err) {
				t.Fatalf("%v", err)
			}
			if res.PRF != nil || len(l.pins) != 1 || tokenAttempts(k) > 1 {
				t.Errorf("PRF %v, dialogues %d, token attempts %d", res.PRF, len(l.pins), tokenAttempts(k))
			}
			if l.overlap {
				t.Error("touch overlapped the PIN dialogue")
			}
			if n := strings.Count(l.eventList(), "touch-open"); n != strings.Count(l.eventList(), "touch-close") {
				t.Errorf("touch message left open: %s", l.eventList())
			}
		})
	}
}

func TestCancelDuringTheTouchWaitSendsCancel(t *testing.T) {
	k, c := newPRFKey(func(cfg *softauthn.Config) { cfg.NeverTouch = true })
	a, _ := newAsserter(k)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &uiLog{onTouch: func() { go func() { time.Sleep(60 * time.Millisecond); cancel() }() }}
	_, err := a.AssertPRF(ctx, unlockRequest(c.ID), l.ui())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if k.Cancels() != 1 || k.OpenHandles() != 0 {
		t.Errorf("cancels %d, handles %d", k.Cancels(), k.OpenHandles())
	}
	if l.eventList() != "pin-open,pin-close,touch-open,touch-close" {
		t.Errorf("events %s", l.eventList())
	}
}

func TestTimeoutDuringTheTouchWait(t *testing.T) {
	k, c := newPRFKey(func(cfg *softauthn.Config) { cfg.NeverTouch = true })
	a, _ := newAsserter(k)
	l := &uiLog{}
	if _, err := a.AssertPRF(context.Background(), unlockRequest(c.ID), l.ui()); !errors.Is(err, webauthn.ErrTimeout) {
		t.Fatalf("%v", err)
	}
	if k.Cancels() != 1 || !strings.HasSuffix(l.eventList(), "touch-close") {
		t.Errorf("cancels %d, events %s", k.Cancels(), l.eventList())
	}
}

func TestPRFRequestIsChecked(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	l := &uiLog{}
	bad := map[string]passkey.PRFRequest{
		"login with ids": {RPID: rpID, Login: true, AllowCredentials: [][]byte{c.ID}},
		"unlock, no ids": {RPID: rpID},
		"empty rpId":     {Login: true},
		"huge rpId":      {RPID: strings.Repeat("a", 256), Login: true},
	}
	for name, r := range bad {
		if _, err := a.AssertPRF(context.Background(), r, l.ui()); !errors.Is(err, webauthn.ErrBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if k.Requests() != nil && len(k.Requests()) != 0 {
		t.Error("device I/O for a bad request")
	}
}

func TestAdapterSatisfiesTheInterfaces(t *testing.T) {
	k, c := newPRFKey(nil)
	a, _ := newAsserter(k)
	l := &uiLog{}
	var p passkey.PRFAsserter = webauthn.WithUI(a, l.ui())
	res, err := p.AssertPRF(context.Background(), unlockRequest(c.ID))
	if err != nil {
		t.Fatal(err)
	}
	wantPRF(t, res, c)
	res.PRF.Destroy()
	var t2 twofactor.Asserter = webauthn.WithUI(a, l.ui())
	if !t2.Present() {
		t.Error("present")
	}
	if _, ok := t2.(twofactor.UVAsserter); !ok {
		t.Error("UVAsserter")
	}
}

func uvKey(mut func(*softauthn.Config)) (*softauthn.Key, *softauthn.Credential) {
	cfg := softauthn.Config{Name: "uv", Algorithms: []int{softauthn.ES256}, PIN: testPIN, AlwaysUv: true, PinUvAuthToken: true,
		PINProtocols: []int{2, 1}, Versions: []string{"FIDO_2_1"}}
	if mut != nil {
		mut(&cfg)
	}
	k := softauthn.New(cfg)
	return k, k.AddCredential(rpID, 0)
}

func TestAlwaysUVKeyGivesATypedErrorThenAssertUV(t *testing.T) {
	k, c := uvKey(nil)
	a, _ := newAsserter(k)
	_, err := a.Assert(context.Background(), request(c.ID), cdj())
	var demand *twofactor.KeyDemandsUVError
	if !errors.As(err, &demand) || !errors.Is(err, twofactor.ErrUserVerificationRequired) || !strings.Contains(demand.Device, "(1209:0001)") {
		t.Fatalf("%v", err)
	}
	l := &uiLog{}
	var uv twofactor.UVAsserter = webauthn.WithUI(a, l.ui())
	as, err := uv.AssertUV(context.Background(), request(c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	if as.AuthenticatorData[32]&ctap.FlagUV == 0 || as.UsedAppID {
		t.Error("UV flag or appid")
	}
	if l.eventList() != "pin-open,pin-close,touch-open,touch-close" || tokenAttempts(k) != 1 {
		t.Errorf("events %s", l.eventList())
	}
	if _, err := twofactor.EncodeToken(as); err != nil {
		t.Error(err)
	}
}

func TestAlwaysUVWithAnotherKeyWithoutCredential(t *testing.T) {
	k, c := uvKey(nil)
	other := softauthn.New(softauthn.Config{Name: "plain"})
	a, _ := newAsserter(k, other)
	if _, err := a.Assert(context.Background(), request(c.ID), cdj()); !errors.As(err, new(*twofactor.KeyDemandsUVError)) {
		t.Fatalf("%v", err)
	}
	pinned := softauthn.New(pinKeyConfig(func(cfg *softauthn.Config) { cfg.Name = "pinned" }))
	a, _ = newAsserter(k, pinned)
	as, err := a.AssertUV(context.Background(), request(c.ID), cdj(), (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	if pinned.ClientPINCalls() != 0 {
		t.Error("the other key got a PIN command")
	}
}

func TestTwoAlwaysUVKeysKeepTheOldError(t *testing.T) {
	k1, c := uvKey(func(cfg *softauthn.Config) { cfg.Name = "one" })
	k2, _ := uvKey(func(cfg *softauthn.Config) { cfg.Name = "two" })
	a, _ := newAsserter(k1, k2)
	_, err := a.Assert(context.Background(), request(c.ID), cdj())
	if !errors.Is(err, twofactor.ErrUserVerificationRequired) || errors.As(err, new(*twofactor.KeyDemandsUVError)) {
		t.Fatalf("%v", err)
	}
}

func TestAssertUVWithAppID(t *testing.T) {
	k := softauthn.New(pinKeyConfig(func(c *softauthn.Config) { c.HMACSecret = false }))
	c := k.AddCredential(appID, 0)
	a, _ := newAsserter(k)
	r := request(c.ID)
	r.AppID = appID
	as, err := a.AssertUV(context.Background(), r, cdj(), (&uiLog{}).ui())
	if err != nil || !as.UsedAppID {
		t.Fatal(err, as.UsedAppID)
	}
	verify(t, as, c, appID)
}

func TestAssertUVWithAWrongPIN(t *testing.T) {
	k, c := uvKey(nil)
	a, _ := newAsserter(k)
	l := &uiLog{answers: []string{"000000"}}
	_, err := a.AssertUV(context.Background(), request(c.ID), cdj(), l.ui())
	var w *webauthn.WrongPINError
	if !errors.As(err, &w) || w.Retries != 7 || len(l.pins) != 1 || tokenAttempts(k) != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := a.AssertUV(context.Background(), request(c.ID), nil, l.ui()); err == nil {
		t.Error("empty client data")
	}
}

func TestNormalKeyKeepsTheOldBehaviour(t *testing.T) {
	k := softauthn.New(pinKeyConfig(nil))
	c := k.AddCredential(rpID, 0)
	a, _ := newAsserter(k)
	as, err := a.Assert(context.Background(), request(c.ID), cdj())
	if err != nil {
		t.Fatal(err)
	}
	verify(t, as, c, rpID)
	if k.ClientPINCalls() != 0 {
		t.Error("PIN command in the touch-only path")
	}
}

func TestPRFRaceOfParallelKeys(t *testing.T) {
	keys := make([]*softauthn.Key, 4)
	var cred *softauthn.Credential
	for i := range keys {
		keys[i] = softauthn.New(pinKeyConfig(func(c *softauthn.Config) { c.Name = string(rune('a' + i)) }))
	}
	cred = keys[2].AddResidentCredential(rpID, 0, softauthn.User{ID: userHandle, Name: testEmail}, true)
	a, _ := newAsserter(keys...)
	res, err := a.AssertPRF(context.Background(), unlockRequest(cred.ID), (&uiLog{}).ui())
	if err != nil {
		t.Fatal(err)
	}
	defer res.PRF.Destroy()
	wantPRF(t, res, cred)
}
