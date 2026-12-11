package agent_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/webauthn"
)

// webauthnEnv builds an agent whose account has a WebAuthn second factor and whose Asserter is the real one
// over a software key. The mock server uses the rpId "localhost" because it listens on an IP address.
func webauthnEnv(t *testing.T, o envOpt) (*env, *softauthn.Key) {
	t.Helper()
	k := softauthn.New(softauthn.Config{TouchDelay: 150 * time.Millisecond})
	c := k.AddCredential("localhost", 0)
	o.tf = mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}, VerifySignature: softauthn.VerifyFunc(k)}}
	e := newEnv(t, o)
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	return e, k
}

func TestWebAuthnLoginShowsAndDismissesTouchPrompt(t *testing.T) {
	e, k := webauthnEnv(t, envOpt{})
	e.pin.Pin(testPassword)
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	msgs := e.pin.MessageRequests()
	if len(msgs) != 1 || !strings.Contains(msgs[0].Desc, "Touch your security key for localhost.") || msgs[0].Prompt != "Security key" {
		t.Fatalf("touch prompt: %+v", msgs)
	}
	if e.pin.Dismissed() != 1 {
		t.Fatalf("dismissed %d", e.pin.Dismissed())
	}
	if k.RequestsOf("getAssertion") == 0 || k.OpenHandles() != 0 {
		t.Fatalf("requests %d handles %d", k.RequestsOf("getAssertion"), k.OpenHandles())
	}
}

func TestWebAuthnLoginWithFakePinentryProcess(t *testing.T) {
	rules := []fakepinentry.Rule{{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{testPassword}},
		{Match: fakepinentry.Match{Prompt: "Security key"}}}
	k := softauthn.New(softauthn.Config{TouchDelay: 150 * time.Millisecond})
	c := k.AddCredential("localhost", 0)
	e, script := processEnv(t, envOpt{tf: mockserver.TwoFactor{WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}}}}, rules)
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	r := e.doEnv(map[string]string{"PINENTRY_USER_DATA": script}, ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	log, err := fakepinentry.ReadLog(script)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range log {
		if l.Action == "CONFIRM" {
			found = strings.Contains(l.Desc, "Touch your security key for localhost.") && l.Prompt == "Security key"
		}
	}
	if !found {
		t.Fatalf("no CONFIRM dialogue with the rpId: %+v", log)
	}
}

// skipEnv has a WebAuthn factor and an authenticator code. The key never gets a touch, so a login that does not
// cancel the key waits for the whole timeout of the challenge.
func skipEnv(t *testing.T, o envOpt, serverRPID string) (*env, *softauthn.Key) {
	t.Helper()
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential("localhost", 0)
	o.tf = mockserver.TwoFactor{TOTPSecret: testTOTP, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}, RPID: serverRPID}}
	e := newEnv(t, o)
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	return e, k
}

func checkSkipped(t *testing.T, e *env, start time.Time) {
	t.Helper()
	if time.Since(start) > 15*time.Second {
		t.Fatalf("login waited %v", time.Since(start))
	}
	msgs := e.pin.MessageRequests()
	if len(msgs) != 1 || msgs[0].OKText != "Keep waiting" || msgs[0].CancelText != "Use another method" {
		t.Fatalf("%+v", msgs)
	}
}

// A cancel before the key waits for a touch may come before any command reaches the key. Then nothing needs a
// CTAPHID_CANCEL, but no handle may stay open and the login must go to the next method.
func TestWebAuthnSkippedByEarlyCancelInProcess(t *testing.T) {
	e, k := skipEnv(t, envOpt{}, "")
	e.pin.MessageCancelled()
	e.pin.Pin(testPassword, mockserver.TOTPCode(testTOTP, time.Now()))
	start := time.Now()
	if r := e.do(ipc.Action{Type: ipc.ActionLogin}); r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	checkSkipped(t, e, start)
	if n := k.OpenHandles(); n != 0 {
		t.Fatalf("handles %d", n)
	}
	for _, r := range k.Requests() {
		if r.Kind == "getAssertion" && r.UP && !r.Cancelled {
			t.Fatalf("a touch request stayed active: %+v", r)
		}
	}
}

func TestWebAuthnSkippedByCancelWhileWaitingInProcess(t *testing.T) {
	e, k := skipEnv(t, envOpt{}, "")
	e.pin.Pin(testPassword, mockserver.TOTPCode(testTOTP, time.Now()))
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			for _, r := range k.Requests() {
				if r.Kind == "getAssertion" && r.UP {
					e.pin.CancelMessage(0)
					return
				}
			}
		}
	}()
	start := time.Now()
	if r := e.do(ipc.Action{Type: ipc.ActionLogin}); r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	checkSkipped(t, e, start)
	if k.Cancels() == 0 || k.OpenHandles() != 0 {
		t.Fatalf("cancels %d handles %d", k.Cancels(), k.OpenHandles())
	}
}

func TestWebAuthnSkipAndKeepWaitingWithFakePinentryProcess(t *testing.T) {
	code := mockserver.TOTPCode(testTOTP, time.Now())
	rules := []fakepinentry.Rule{
		{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{testPassword}},
		{Match: fakepinentry.Match{Prompt: "Security key"}, Confirm: "cancel"},
		{Match: fakepinentry.Match{Prompt: "Authenticator App"}, Responses: []string{code}},
	}
	e, script := skipEnv2(t, rules)
	start := time.Now()
	r := e.doEnv(map[string]string{"PINENTRY_USER_DATA": script}, ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("login waited %v", time.Since(start))
	}
	log, err := fakepinentry.ReadLog(script)
	if err != nil {
		t.Fatal(err)
	}
	var sawConfirm, sawTOTP bool
	for _, l := range log {
		sawConfirm = sawConfirm || l.Action == "CONFIRM" && l.Reply == "cancel" && strings.Contains(strings.Join(l.Commands, " "), "SETCANCEL")
		sawTOTP = sawTOTP || l.Action == "GETPIN" && l.Prompt == "Authenticator App" && l.Error == ""
	}
	if !sawConfirm || !sawTOTP {
		t.Fatalf("%+v", log)
	}
}

func skipEnv2(t *testing.T, rules []fakepinentry.Rule) (*env, string) {
	t.Helper()
	k := softauthn.New(softauthn.Config{NeverTouch: true})
	c := k.AddCredential("localhost", 0)
	e, script := processEnv(t, envOpt{tf: mockserver.TwoFactor{TOTPSecret: testTOTP, WebAuthn: &mockserver.WebAuthnFactor{CredentialIDs: [][]byte{c.ID}}}}, rules)
	_, origin := e.srv.WebAuthnOrigin()
	e.cfg.WebAuthnOriginRaw = &origin
	e.saveConfig()
	e.opts.Asserter = webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond})
	e.restart()
	return e, script
}

type failingAsserter struct{}

func (failingAsserter) Present() bool { return true }
func (failingAsserter) Assert(context.Context, twofactor.WebAuthnRequest, []byte) (twofactor.Assertion, error) {
	return twofactor.Assertion{}, errors.New("the security key reported an error MARKER-ordinary")
}

func TestWebAuthnOrdinaryFailureWarningReachesTheCodePrompt(t *testing.T) {
	e, _ := skipEnv(t, envOpt{}, "")
	e.opts.Asserter = failingAsserter{}
	e.restart()
	e.pin.Pin(testPassword, mockserver.TOTPCode(testTOTP, time.Now()))
	if r := e.do(ipc.Action{Type: ipc.ActionLogin}); r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	pins := e.pin.PinRequests()
	if len(pins) != 2 || !strings.Contains(pins[1].Error, "MARKER-ordinary") {
		t.Fatalf("%+v", pins)
	}
}

func TestWebAuthnRPIDMismatchAbortsTheLogin(t *testing.T) {
	e, _ := skipEnv(t, envOpt{}, "accounts.google.com")
	e.pin.Pin(testPassword, mockserver.TOTPCode(testTOTP, time.Now()))
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespError {
		t.Fatalf("the login went on: %+v", r)
	}
	for _, want := range []string{`rpId "accounts.google.com"`, "webauthn_origin", "login stopped"} {
		if !strings.Contains(r.Error, want) {
			t.Errorf("error lacks %q: %s", want, r.Error)
		}
	}
	if pins := e.pin.PinRequests(); len(pins) != 1 {
		t.Fatalf("a code prompt followed the mismatch: %d dialogues", len(pins))
	}
	if len(e.pin.MessageRequests()) != 0 {
		t.Fatal("the user got a touch prompt for a foreign site")
	}
}
