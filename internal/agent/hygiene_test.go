package agent_test

import (
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
)

func TestLogNeverHoldsSecrets(t *testing.T) {
	e := newEnv(t, envOpt{tf: mockserver.TwoFactor{TOTPSecret: testTOTP}})
	code := mockserver.TOTPCode(testTOTP, time.Now())
	e.pin.Pin("wrong-marker-pw", testPassword, "000000", code)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	d := e.loadDB()
	careful := e.entry("careful")
	e.pin.Pin(testPassword)
	if r := e.decrypt(*careful.Login.Password); r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	enc := e.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "marker-plain-encrypt"})
	e.decrypt(enc.Cipherstring)
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "marker-clip-text"}))
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Pin("wrong-marker-pw2", testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.srv.Fault(mockserver.ServerError().On("GET", "/api/sync"))
	e.do(ipc.Action{Type: ipc.ActionSync})
	e.clk.Advance(48 * time.Hour)
	log := e.logs.text()
	if log == "" {
		t.Fatal("the log is empty: the test proves nothing")
	}
	markers := []string{testPassword, "wrong-marker-pw", testSecret, testTOTP, code, "careful-pw", "marker-plain-encrypt",
		"marker-clip-text", *d.AccessToken, *d.RefreshToken, *d.ProtectedKey, *d.ProtectedPrivateKey, "octo", e.acct.ClientSecret()}
	for _, m := range markers {
		if m != "" && strings.Contains(log, m) {
			t.Errorf("the log holds %.12q...", m)
		}
	}
}
