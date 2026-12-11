package agent_test

import (
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
)

const textUnverifiedPart = "the local cache is not verified and the server is not reachable"

// cooldown moves the fake clock past the window and the pause of the reprompt back-off.
func (e *env) cooldown() { e.clk.Advance(time.Minute) }

func (e *env) cancelOn(c *ipc.Conn, cs string) ipc.Response {
	e.t.Helper()
	e.pin.Cancel()
	return e.decryptOn(c, cs)
}

func TestBackoffThreeCancelsRefuseEveryConnection(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful, careful2 := e.entry("careful"), e.entry("careful2")
	for i := 0; i < 3; i++ {
		isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "pinentry cancelled")
		e.clk.Advance(time.Second)
	}
	n := e.prompts()
	r := e.decryptOn(&ipc.Conn{}, *careful2.Login.Password)
	isErr(t, r, "too many cancelled or failed master password prompts; try again in 29 seconds")
	if e.prompts() != n {
		t.Fatal("a refused request prompted")
	}
	// a free value and the unlock dialogue stay available
	if r := e.decrypt(careful.Name); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	e.clk.Advance(28 * time.Second)
	isErr(t, e.decryptOn(&ipc.Conn{}, *careful.Login.Password), "try again in 1 seconds")
	e.clk.Advance(time.Second)
	e.pin.Pin(testPassword)
	if r := e.decryptOn(&ipc.Conn{}, *careful.Login.Password); r.Plaintext != "careful-pw" {
		t.Fatalf("after the pause: %+v", r)
	}
}

func TestBackoffNoPromptKeepsItsText(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	for i := 0; i < 3; i++ {
		e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	}
	r := e.doOn(&ipc.Conn{}, ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password, NoPrompt: true})
	isErr(t, r, ipc.RepromptRequiredText)
}

func TestBackoffWindowExpires(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	e.clk.Advance(11 * time.Second)
	isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "pinentry cancelled")
	isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "pinentry cancelled")
	isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "pinentry cancelled")
	isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "too many cancelled")
}

func TestBackoffSuccessResetsCounter(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	e.pin.Pin(testPassword)
	if r := e.decrypt(*careful.Login.Password); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	isErr(t, e.cancelOn(&ipc.Conn{}, *careful.Login.Password), "pinentry cancelled")
	e.pin.Pin(testPassword)
	if r := e.decrypt(*careful.Login.Password); r.Type != ipc.RespDecrypt {
		t.Fatalf("a reset counter must not refuse: %+v", r)
	}
}

func TestBackoffWrongPasswordsCount(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.pin.Pin("a", "b", "c")
	isErr(t, e.decrypt(*careful.Login.Password), "failed to unlock database: Password is incorrect. Try again.")
	n := e.prompts()
	isErr(t, e.decrypt(*careful.Login.Password), "too many cancelled or failed master password prompts")
	if e.prompts() != n {
		t.Fatal("a refused request prompted")
	}
}

func TestBackoffStopsTheLoopAtOnce(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	n := e.prompts()
	e.pin.Pin("a", "b", "c")
	isErr(t, e.decrypt(*careful.Login.Password), "too many cancelled or failed master password prompts")
	if e.prompts() != n+1 {
		t.Fatalf("the loop went on after the threshold: %d prompts", e.prompts()-n)
	}
}

func TestBackoffDoesNotAffectUnlock(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	for i := 0; i < 3; i++ {
		e.cancelOn(&ipc.Conn{}, *careful.Login.Password)
	}
	isErr(t, e.decrypt(*careful.Login.Password), "too many cancelled")
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	// failed unlocks do not count either
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	e.pin.Pin("a", "b", "c")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "Password is incorrect")
	e.pin.Pin("a", "b", "c")
	isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "Password is incorrect")
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.cooldown()
	if strings.Contains(e.logs.text(), "too many") {
		t.Fatal("the log must not hold the back-off text")
	}
}

func TestBackoffDoesNotCountUnlockFailures(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	for i := 0; i < 3; i++ {
		ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
		e.pin.Cancel()
		isErr(t, e.do(ipc.Action{Type: ipc.ActionUnlock}), "pinentry cancelled")
	}
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionUnlock}))
	e.pin.Pin(testPassword)
	if r := e.decrypt(*careful.Login.Password); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
}
