package agent_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/pinentry"
)

func TestServeRefusesNonPrivateRuntimeDir(t *testing.T) {
	e := newEnv(t)
	if err := os.Chmod(e.paths.Runtime, 0o755); err != nil {
		t.Fatal(err)
	}
	err := e.a.Serve(context.Background())
	if err == nil || !strings.Contains(err.Error(), e.paths.Runtime) {
		t.Fatalf("want an error that names the directory, got %v", err)
	}
	select {
	case <-e.a.Ready():
		t.Fatal("ready after a refusal")
	default:
	}
	if _, err := os.Lstat(e.paths.Socket()); err == nil {
		t.Fatal("socket created in an unsafe directory")
	}
	// the agent does not repair the mode
	fi, _ := os.Stat(e.paths.Runtime)
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode changed to %v", fi.Mode().Perm())
	}
}

func TestServeCreatesMissingRuntimeDir(t *testing.T) {
	e := newEnv(t)
	if err := os.Remove(e.paths.Runtime); err != nil {
		t.Fatal(err)
	}
	e.start()
	fi, err := os.Stat(e.paths.Runtime)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", fi, err)
	}
}

func TestServeAlreadyRunning(t *testing.T) {
	e := newEnv(t)
	e.start()
	a2, err := agent.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	err = a2.Serve(context.Background())
	if !errors.Is(err, agent.ErrAlreadyRunning) {
		t.Fatalf("got %v", err)
	}
	// the first agent still answers, and its socket is intact
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := c.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionVersion}))
	if err != nil || r.Version != "test-1.0" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestServeOverSocket(t *testing.T) {
	e := newEnv(t)
	e.start()
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	do := func(a ipc.Action) ipc.Response {
		t.Helper()
		r, err := c.Do(ipc.NewRequest(a))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	e.pin.Pin(testPassword)
	ok(t, do(ipc.Action{Type: ipc.ActionLogin}))
	ok(t, do(ipc.Action{Type: ipc.ActionCheckLock}))
	// one connection keeps its approvals between requests
	careful := e.entry("careful")
	e.pin.Pin(testPassword)
	if r := do(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password}); r.Plaintext != "careful-pw" {
		t.Fatalf("%+v", r)
	}
	n := e.prompts()
	if r := do(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.TOTP}); r.Type != ipc.RespDecrypt {
		t.Fatalf("%+v", r)
	}
	if e.prompts() != n {
		t.Fatal("same connection prompted twice")
	}
	// another connection does not share the approval
	c2, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	e.pin.Cancel()
	r, err := c2.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *careful.Login.Password}))
	if err != nil || r.Type != ipc.RespError {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestQuitWipesAndRemovesSocket(t *testing.T) {
	e := newEnv(t).loggedIn()
	e.start()
	v := e.a.VaultForTest()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "quit-clip"}))
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionQuit}))
	if err != nil || r.Type != ipc.RespAck {
		t.Fatalf("%+v %v", r, err)
	}
	c.Close()
	select {
	case err := <-e.done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after quit")
	}
	if _, err := os.Lstat(e.paths.Socket()); err == nil {
		t.Fatal("socket left behind")
	}
	if e.a.VaultForTest() != nil {
		t.Fatal("vault kept")
	}
	if _, err := v.Decrypt("2.a|b|c", nil, ""); err == nil {
		t.Fatal("old vault works")
	}
	if e.clip.get() != "" {
		t.Fatal("clipboard kept the agent text after quit")
	}
	e.cancel = nil
}

func TestContextEndWipes(t *testing.T) {
	e := newEnv(t).loggedIn()
	e.start()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "ctx-clip"}))
	e.cancel()
	select {
	case err := <-e.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not end")
	}
	if e.a.VaultForTest() != nil || e.clip.get() != "" {
		t.Fatal("not wiped")
	}
	if _, err := os.Lstat(e.paths.Socket()); err == nil {
		t.Fatal("socket left behind")
	}
	e.cancel = nil
}

func TestClipboardNotClearedWhenChanged(t *testing.T) {
	e := newEnv(t).loggedIn()
	ok(t, e.do(ipc.Action{Type: ipc.ActionClipboardStore, Text: "ours"}))
	e.clip.Copy(context.Background(), []byte("the user copied this"))
	ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
	if e.clip.get() != "the user copied this" {
		t.Fatal("the agent cleared text that is not its own")
	}
}

func TestLastEnvironmentOnlyFromLoginAndUnlock(t *testing.T) {
	e := newEnv(t)
	handle := func(tty, display string, a ipc.Action) {
		e.a.Handle(context.Background(), &ipc.Conn{}, ipc.Request{TTY: tty, Env: map[string]string{"DISPLAY": display}, Action: a})
	}
	handle("/dev/pts/9", ":7", ipc.Action{Type: ipc.ActionVersion})
	if tty, env := e.a.LastEnvironment(); tty != "" || len(env) != 0 {
		t.Fatalf("a version request set the environment: %q %v", tty, env)
	}
	// the pinentry gets the tty and the display of the request
	e.pin.Cancel()
	handle("/dev/pts/3", ":1", ipc.Action{Type: ipc.ActionLogin})
	reqs := e.pin.PinRequests()
	if len(reqs) != 1 || reqs[0].TTY != "/dev/pts/3" || reqs[0].Env["DISPLAY"] != ":1" {
		t.Fatalf("%+v", reqs)
	}
	e.pin.Pin(testPassword)
	handle("/dev/pts/4", ":2", ipc.Action{Type: ipc.ActionLogin})
	for _, a := range []ipc.Action{{Type: ipc.ActionVersion}, {Type: ipc.ActionStatus}, {Type: ipc.ActionCheckLock},
		{Type: ipc.ActionDecrypt, Cipherstring: "2.x"}, {Type: ipc.ActionEncrypt, Plaintext: "x"}, {Type: ipc.ActionSync},
		{Type: ipc.ActionClipboardClear}, {Type: ipc.ActionLock}} {
		handle("/dev/pts/66", ":66", a)
	}
	if tty, env := e.a.LastEnvironment(); tty != "/dev/pts/4" || env["DISPLAY"] != ":2" {
		t.Fatalf("another request changed the environment: %q %v", tty, env)
	}
	e.pin.Pin(testPassword)
	handle("/dev/pts/5", ":3", ipc.Action{Type: ipc.ActionUnlock})
	if tty, env := e.a.LastEnvironment(); tty != "/dev/pts/5" || env["DISPLAY"] != ":3" {
		t.Fatalf("unlock must set the environment: %q %v", tty, env)
	}
}

func TestPinentryPathLoggedOnce(t *testing.T) {
	e := newEnv(t, envOpt{cfgEdit: func(c *config.Config) { c.Pinentry = fakePinentryBin }})
	e.login()
	e.lockAndUnlock()
	line := "pinentry program: " + fakePinentryBin
	if n := strings.Count(e.logs.text(), line); n != 1 {
		t.Fatalf("want one line %q, got %d in %q", line, n, e.logs.text())
	}
}

func TestNewChecksOptions(t *testing.T) {
	e := newEnv(t)
	o := e.opts
	o.Profile = "bad/name"
	if _, err := agent.New(o); err == nil {
		t.Fatal("bad profile accepted")
	}
	o = e.opts
	o.Paths.Runtime = ""
	if _, err := agent.New(o); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestProfilePromptTexts(t *testing.T) {
	e := newEnv(t, envOpt{profile: "work"})
	e.pin.Pin(testPassword)
	ok(t, e.do(ipc.Action{Type: ipc.ActionLogin}))
	e.lockAndUnlock()
	careful := e.entry("careful")
	e.pin.Cancel()
	e.decrypt(*careful.Login.Password)
	reqs := e.pin.PinRequests()
	want := []string{
		"Log in to 127.0.0.1 (profile 'gbw-work')",
		"Unlock the local database for 'gbw-work' (127.0.0.1)",
		"Entry:     careful\n\nAccessing this entry requires the master password for 'gbw-work' (127.0.0.1)",
	}
	if len(reqs) != 3 {
		t.Fatalf("%d prompts", len(reqs))
	}
	for i, w := range want {
		if reqs[i].Desc != w {
			t.Errorf("prompt %d: %q, want %q", i, reqs[i].Desc, w)
		}
	}
	if st := e.do(ipc.Action{Type: ipc.ActionStatus}).Status; st.Profile != "work" {
		t.Fatal(st.Profile)
	}
}

func TestLocaleKeysAgree(t *testing.T) {
	if ipc.LocaleKey != pinentry.LocaleKey {
		t.Fatalf("%q != %q", ipc.LocaleKey, pinentry.LocaleKey)
	}
}
