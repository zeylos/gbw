package webauthn_test

import (
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/softauthn"
	"github.com/zeylos/gbw/internal/webauthn"
)

func loginUVKey(alwaysUv bool) *softauthn.Key {
	return softauthn.New(softauthn.Config{Algorithms: []int{softauthn.ES256}, PIN: testPIN, AlwaysUv: alwaysUv, PinUvAuthToken: true,
		PINProtocols: []int{2, 1}, Versions: []string{"FIDO_2_1"}})
}

func loginUVAsserter(k *softauthn.Key, l *uiLog) *webauthn.UIAsserter {
	return webauthn.WithUI(webauthn.New(webauthn.Options{Enumerator: softauthn.NewEnumerator(k), Poll: 10 * time.Millisecond}), l.ui())
}

func loginUVEnv(t *testing.T, k *softauthn.Key, withTOTP bool) *e2e {
	return newE2E(t, func(rp, _, _ string) mockserver.TwoFactor {
		k.AddCredential(rp, 0)
		if withTOTP {
			return webauthnFactor(rp, []*softauthn.Key{k}, func(tf *mockserver.TwoFactor) { tf.TOTPSecret = totpSecret })
		}
		return webauthnFactor(rp, []*softauthn.Key{k})
	})
}

func TestAlwaysUvKeyAsksOnePIN(t *testing.T) {
	k := loginUVKey(true)
	e := loginUVEnv(t, k, false)
	l := &uiLog{}
	if _, err := e.login(loginUVAsserter(k, l)); err != nil {
		t.Fatal(err)
	}
	if len(l.pins) != 1 || e.prompt.codes != 0 {
		t.Fatalf("PIN dialogues %d, code prompts %d", len(l.pins), e.prompt.codes)
	}
	if e.prompt.dismiss != len(e.prompt.touches) {
		t.Fatal("the first touch message stayed open")
	}
	if k.PINRetries() != 8 || k.OpenHandles() != 0 {
		t.Fatalf("retries %d, handles %d", k.PINRetries(), k.OpenHandles())
	}
}

func TestWrongPINFallsToTheNextMethod(t *testing.T) {
	k := loginUVKey(true)
	e := loginUVEnv(t, k, true)
	e.prompt.code = func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }
	l := &uiLog{answers: []string{"000000"}}
	if _, err := e.login(loginUVAsserter(k, l)); err != nil {
		t.Fatal(err)
	}
	if len(l.pins) != 1 {
		t.Fatalf("%d PIN dialogues, want 1", len(l.pins))
	}
	if e.prompt.codes != 1 || len(e.prompt.warns) != 1 || k.PINRetries() != 7 {
		t.Fatalf("codes %d, warns %v, retries %d", e.prompt.codes, e.prompt.warns, k.PINRetries())
	}
}

func TestNormalKeyAsksNoPIN(t *testing.T) {
	k := loginUVKey(false)
	e := loginUVEnv(t, k, false)
	l := &uiLog{}
	if _, err := e.login(loginUVAsserter(k, l)); err != nil {
		t.Fatal(err)
	}
	if len(l.pins) != 0 || k.ClientPINCalls() != 0 {
		t.Fatalf("PIN dialogues %d, clientPIN calls %d", len(l.pins), k.ClientPINCalls())
	}
}

func TestPlainAsserterFallsBackWithoutPIN(t *testing.T) {
	k := loginUVKey(true)
	e := loginUVEnv(t, k, true)
	e.prompt.code = func() string { return mockserver.TOTPCode(totpSecret, time.Now()) }
	if _, err := e.login(realAsserter(k)); err != nil {
		t.Fatal(err)
	}
	if e.prompt.codes != 1 || k.ClientPINCalls() != 0 {
		t.Fatalf("codes %d, clientPIN calls %d", e.prompt.codes, k.ClientPINCalls())
	}
}
