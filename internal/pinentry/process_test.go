package pinentry

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

func writeScript(t *testing.T, sc fakepinentry.Script) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script.json")
	if err := fakepinentry.WriteScriptFile(path, sc); err != nil {
		t.Fatal(err)
	}
	return path
}

func pinRule(responses ...string) fakepinentry.Script {
	return fakepinentry.Script{Strict: true, Rules: []fakepinentry.Rule{{Responses: responses}}}
}

func fakeReq(script string, env map[string]string) Request {
	e := map[string]string{"PINENTRY_USER_DATA": script}
	for k, v := range env {
		e[k] = v
	}
	return Request{Prompt: "Master Password", Desc: "Unlock", Env: e}
}

func secretOf(t *testing.T, b *locked.Buffer) string {
	t.Helper()
	return pinString(t, b)
}

func TestProcessHappyPath(t *testing.T) {
	script := writeScript(t, pinRule("hunter2"))
	pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Destroy()
	if got := secretOf(t, pin); got != "hunter2" {
		t.Fatalf("pin %q", got)
	}
	log, _ := fakepinentry.ReadLog(script)
	if len(log) != 2 || log[1].Action != "GETPIN" || log[1].Prompt != "Master Password" || log[1].Title != "gbw" {
		t.Fatalf("log %+v", log)
	}
	if want := []string{"SETTITLE", "SETPROMPT", "SETDESC", "GETPIN"}; !slices.Equal(log[1].Commands, want) {
		t.Fatalf("commands %v", log[1].Commands)
	}
}

func TestProcessSecrets(t *testing.T) {
	tests := []struct{ label, pin string }{
		{"percent", "pa%ss%25w%"},
		{"newline", "line1\nline2\r\nline3"},
		{"unicode", "pässwörd 世界 \U0001F511"},
		{"spaces", "  a b  "},
		{"hex lookalike", "%0A%0a%zz"},
		{"880 bytes", strings.Repeat("a", 880)},
	}
	for _, tc := range tests {
		script := writeScript(t, pinRule(tc.pin))
		pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
		if err != nil {
			t.Errorf("%s: %v", tc.label, err)
			continue
		}
		if got := secretOf(t, pin); got != tc.pin {
			t.Errorf("%s: got %q", tc.label, got)
		}
		pin.Destroy()
	}
}

func TestProcessSecretLimits(t *testing.T) {
	for _, tc := range []struct {
		n  int
		ok bool
	}{{4096, true}, {4097, false}} {
		prog, _ := helperProgram(t, "long:"+strconv.Itoa(tc.n))
		pin, err := New(prog).GetPin(context.Background(), Request{})
		if tc.ok {
			if err != nil || pin.Len() != tc.n {
				t.Errorf("%d: %v", tc.n, err)
			}
			pin.Destroy()
		} else if err == nil || !strings.Contains(err.Error(), "4096") {
			t.Errorf("%d: %v", tc.n, err)
		}
	}
}

func TestProcessCancelAndError(t *testing.T) {
	script := writeScript(t, fakepinentry.Script{Strict: true, Rules: []fakepinentry.Rule{{Cancel: true}}})
	pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if !errors.Is(err, ErrCancelled) || pin != nil {
		t.Fatalf("cancel: %v", err)
	}
	script = writeScript(t, fakepinentry.Script{Strict: true, Rules: []fakepinentry.Rule{{Error: "83886360 it \x1b[31mbroke"}}})
	_, err = New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	var e *Error
	if !errors.As(err, &e) || e.Code != 83886360 || strings.ContainsRune(e.Text, 0x1b) {
		t.Fatalf("error: %v", err)
	}
	script = writeScript(t, fakepinentry.Script{Strict: true, Rules: []fakepinentry.Rule{{}}})
	_, err = New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("no responses: %v", err)
	}
}

func TestProcessEmptyPin(t *testing.T) {
	script := writeScript(t, fakepinentry.Script{Rules: []fakepinentry.Rule{{}}})
	_, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if !errors.Is(err, ErrEmpty) {
		t.Fatalf("got %v", err)
	}
}

func TestProcessRetryShowsError(t *testing.T) {
	script := writeScript(t, pinRule("a", "b"))
	r := New(fakeBin)
	req := fakeReq(script, nil)
	for i, errText := range []string{"", "Incorrect password (attempt 1/3)\nSETDESC pwned"} {
		req.Error = errText
		pin, err := r.GetPin(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		pin.Destroy()
		log, _ := fakepinentry.ReadLog(script)
		last := log[len(log)-1]
		if i == 1 && (last.Error != req.Error || last.Desc != "Unlock" || len(last.Commands) != 5) {
			t.Fatalf("log %+v", last)
		}
	}
}

func TestProcessConfirm(t *testing.T) {
	script := writeScript(t, fakepinentry.Script{Rules: []fakepinentry.Rule{{}}})
	ok, err := New(fakeBin).Confirm(context.Background(), fakeReq(script, nil))
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	script = writeScript(t, fakepinentry.Script{Rules: []fakepinentry.Rule{{Cancel: true}}})
	ok, err = New(fakeBin).Confirm(context.Background(), fakeReq(script, nil))
	if err != nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
	log, _ := fakepinentry.ReadLog(script)
	if log[len(log)-1].Action != "CONFIRM" {
		t.Fatalf("log %+v", log)
	}
}

func startEntry(t *testing.T, script string) fakepinentry.LogEntry {
	t.Helper()
	log, err := fakepinentry.ReadLog(script)
	if err != nil || len(log) == 0 || log[0].Action != "START" {
		t.Fatalf("log %+v %v", log, err)
	}
	return log[0]
}

func TestProcessArgv(t *testing.T) {
	tests := []struct {
		label string
		req   func(Request) Request
		argv  []string
	}{
		{"default", func(r Request) Request { return r }, []string{"--timeout", "0", "--no-global-grab"}},
		{"grab", func(r Request) Request { r.Grab = true; return r }, []string{"--timeout", "0"}},
		{"tty", func(r Request) Request { r.TTY = "/dev/pts/7"; return r }, []string{"--timeout", "0", "--ttyname", "/dev/pts/7", "--no-global-grab"}},
		{"display", func(r Request) Request { r.Env["DISPLAY"] = ":1"; r.Grab = true; return r }, []string{"--timeout", "0", "--display", ":1"}},
		{"dash display", func(r Request) Request { r.Env["DISPLAY"] = "-x"; return r }, []string{"--timeout", "0", "--display", "-x", "--no-global-grab"}},
		{"all", func(r Request) Request { r.TTY = "/dev/tty1"; r.Env["DISPLAY"] = ":0"; return r },
			[]string{"--timeout", "0", "--ttyname", "/dev/tty1", "--display", ":0", "--no-global-grab"}},
	}
	for _, tc := range tests {
		script := writeScript(t, pinRule("x"))
		pin, err := New(fakeBin).GetPin(context.Background(), tc.req(fakeReq(script, nil)))
		if err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		pin.Destroy()
		if got := startEntry(t, script).Argv; !slices.Equal(got, tc.argv) {
			t.Errorf("%s: argv %v, want %v", tc.label, got, tc.argv)
		}
	}
}

func TestProcessEnvironment(t *testing.T) {
	t.Setenv("TERM", "agent-term")
	t.Setenv("WAYLAND_DISPLAY", "agent-wayland")
	t.Setenv("QT_IM_MODULE", "agent-qt")
	script := writeScript(t, pinRule("x"))
	req := fakeReq(script, map[string]string{
		"TERM":          "client-term",
		"DISPLAY":       ":9",
		"LD_PRELOAD":    "/tmp/evil.so",
		"PATH":          "/tmp/evil",
		"NOT_LISTED":    "x",
		"XAUTHORITY":    "/home/u/.Xauthority",
		"GTK_IM_MODULE": "",
	})
	pin, err := New(fakeBin).GetPin(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	env := startEntry(t, script).Env
	want := []string{"DISPLAY=:9", "GTK_IM_MODULE=", "TERM=client-term", "XAUTHORITY=/home/u/.Xauthority"}
	if !slices.Equal(env, want) {
		t.Fatalf("env %v, want %v", env, want)
	}
}

func TestProcessEnvironmentNotPassed(t *testing.T) {
	t.Setenv("AGENT_ONLY_VAR", "kept")
	t.Setenv("TERM", "agent-term")
	prog, out := helperProgram(t, "dump")
	req := Request{Env: map[string]string{"LD_PRELOAD": "/tmp/evil.so", "FOO": "bar", "DISPLAY": ":3", "XMODIFIERS": "x\ny"}}
	if _, err := New(prog).GetPin(context.Background(), req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
	delete(req.Env, "XMODIFIERS")
	pin, err := New(prog).GetPin(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	b, _ := os.ReadFile(out)
	text := string(b)
	for _, bad := range []string{"evil", "FOO=", "agent-term"} {
		if strings.Contains(text, bad) {
			t.Errorf("environment holds %q: %s", bad, text)
		}
	}
	for _, good := range []string{"DISPLAY=:3", "AGENT_ONLY_VAR=kept"} {
		if !strings.Contains(text, good) {
			t.Errorf("environment misses %q", good)
		}
	}
}

func TestInvalidRequests(t *testing.T) {
	long := "/dev/" + strings.Repeat("a", 4100)
	tests := []struct {
		label string
		req   Request
		ok    bool
	}{
		{"empty tty", Request{}, true},
		{"pts", Request{TTY: "/dev/pts/0"}, true},
		{"tty", Request{TTY: "/dev/tty"}, true},
		{"relative", Request{TTY: "dev/tty"}, false},
		{"wrong dir", Request{TTY: "/tmp/tty"}, false},
		{"prefix only", Request{TTY: "/devx/tty"}, false},
		{"dev root", Request{TTY: "/dev/"}, false},
		{"dotdot", Request{TTY: "/dev/../etc/passwd"}, false},
		{"dotdot end", Request{TTY: "/dev/pts/.."}, false},
		{"dotdot mid", Request{TTY: "/dev/pts/../../etc"}, false},
		{"dotdot name ok", Request{TTY: "/dev/a..b"}, true},
		{"LF", Request{TTY: "/dev/tty\n"}, false},
		{"CR", Request{TTY: "/dev/tty\r"}, false},
		{"NUL", Request{TTY: "/dev/tty\x00"}, false},
		{"long", Request{TTY: long}, false},
		{"env NUL", Request{Env: map[string]string{"TERM": "a\x00b"}}, false},
		{"env LF", Request{Env: map[string]string{"DISPLAY": ":0\nSETDESC x"}}, false},
		{"env CR", Request{Env: map[string]string{"WAYLAND_DISPLAY": "a\rb"}}, false},
		{"env long", Request{Env: map[string]string{"TERM": strings.Repeat("a", 4097)}}, false},
		{"env max", Request{Env: map[string]string{"TERM": strings.Repeat("a", 4096)}}, true},
		{"unlisted bad value ignored", Request{Env: map[string]string{"FOO": "a\nb"}}, true},
	}
	for _, tc := range tests {
		err := tc.req.Validate()
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidRequest)) {
			t.Errorf("%s: %v", tc.label, err)
		}
		if !tc.ok {
			script := writeScript(t, pinRule("x"))
			tc.req.Env = map[string]string{"PINENTRY_USER_DATA": script}
			if tc.req.TTY == "" {
				continue
			}
			if _, err := New(fakeBin).GetPin(context.Background(), tc.req); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("%s: GetPin gave %v", tc.label, err)
			}
			if log, _ := fakepinentry.ReadLog(script); len(log) != 0 {
				t.Errorf("%s: the program started", tc.label)
			}
		}
	}
}

func TestChildEnv(t *testing.T) {
	base := []string{"A=1", "TERM=old", "TERM=older", "DISPLAY=:0", "PATH=/bin", "NOEQUALS"}
	got := childEnv(base, map[string]string{"TERM": "new", "BAD": "x", "PINENTRY_GEOM_HINT": "h"})
	want := []string{"A=1", "PATH=/bin", "NOEQUALS", "TERM=new", "PINENTRY_GEOM_HINT=h"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestProgramMissing(t *testing.T) {
	for _, prog := range []string{"/nonexistent/pinentry", "no-such-pinentry-xyz"} {
		_, err := New(prog).GetPin(context.Background(), Request{})
		if err == nil || !strings.Contains(err.Error(), `"pinentry"`) {
			t.Errorf("%q: %v", prog, err)
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("%q: %v", prog, err)
		}
	}
	file := filepath.Join(t.TempDir(), "not-executable")
	_ = os.WriteFile(file, []byte("#!/bin/sh\n"), 0o600)
	if _, err := New(file).GetPin(context.Background(), Request{}); err == nil || !strings.Contains(err.Error(), `"pinentry"`) {
		t.Fatalf("got %v", err)
	}
}

func TestProgramIsNotSplit(t *testing.T) {
	prog := fakeBin + " --extra"
	if _, err := New(prog).GetPin(context.Background(), Request{}); err == nil {
		t.Fatal("the config value was split or run through a shell")
	}
}

func TestProgramExitsAtOnce(t *testing.T) {
	script := writeScript(t, fakepinentry.Script{Behavior: fakepinentry.BehaviorCrash})
	pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if !errors.Is(err, ErrExited) || pin != nil {
		t.Fatalf("got %v", err)
	}
	prog := filepath.Join(t.TempDir(), "exit3")
	_ = os.WriteFile(prog, []byte("#!/bin/sh\nexit 3\n"), 0o700)
	_, err = New(prog).GetPin(context.Background(), Request{})
	if !errors.Is(err, ErrExited) || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("got %v", err)
	}
	_, err = New(prog).Confirm(context.Background(), Request{})
	if !errors.Is(err, ErrExited) {
		t.Fatalf("got %v", err)
	}
}

func TestProgramPrintsGarbage(t *testing.T) {
	script := writeScript(t, fakepinentry.Script{Behavior: fakepinentry.BehaviorGarbage})
	_, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
	if err == nil || strings.Contains(err.Error(), "not an assuan reply") {
		t.Fatalf("got %v", err)
	}
	prog := filepath.Join(t.TempDir(), "noise")
	_ = os.WriteFile(prog, []byte("#!/bin/sh\nhead -c 100000 /dev/zero | tr '\\0' 'A'\nsleep 30\n"), 0o700)
	start := time.Now()
	if _, err := New(prog).GetPin(context.Background(), Request{}); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}

func TestProgramHangsUntilDeadline(t *testing.T) {
	prog, out := helperProgram(t, "hang")
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	pin, err := New(prog).GetPin(ctx, Request{})
	if pin != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("took %v", d)
	}
	pid, gc := readPids(t, out)
	waitGone(t, "pinentry", pid, false)
	waitGone(t, "grandchild", gc, true)
}

func TestContextCancel(t *testing.T) {
	prog, out := helperProgram(t, "hang")
	ctx, cancel := context.WithCancel(context.Background())
	pidsRead := make(chan struct{})
	t.Cleanup(func() { <-pidsRead })
	go func() {
		defer close(pidsRead)
		readPids(t, out)
		cancel()
	}()
	_, err := New(prog).GetPin(ctx, Request{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	pid, _ := readPids(t, out)
	waitGone(t, "pinentry", pid, false)
}

func TestProgramIgnoresBye(t *testing.T) {
	old := gracePeriod
	gracePeriod = 300 * time.Millisecond
	defer func() { gracePeriod = old }()
	prog, _ := helperProgram(t, "byehang")
	start := time.Now()
	pin, err := New(prog).GetPin(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	if time.Since(start) > 4*time.Second {
		t.Fatal("waited too long for the exit")
	}
}

func TestShowMessageDismiss(t *testing.T) {
	prog, out := helperProgram(t, "message")
	start := time.Now()
	dismiss, cancelled, err := New(prog).ShowMessage(context.Background(), Request{Prompt: "Touch your security key"})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("ShowMessage did not return at once")
	}
	pid, gc := readPids(t, out)
	if procState(pid) == 0 {
		t.Fatal("pinentry is not running")
	}
	dismiss()
	dismiss()
	waitGone(t, "pinentry", pid, false)
	waitGone(t, "grandchild", gc, true)
	select {
	case <-cancelled:
		t.Fatal("dismiss by gbw must not count as a cancel by the user")
	default:
	}
}

func TestShowMessageClosedByUser(t *testing.T) {
	prog, out := helperProgram(t, "messageclose")
	dismiss, cancelled, err := New(prog).ShowMessage(context.Background(), Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := readPids(t, out)
	waitGone(t, "pinentry", pid, false)
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("cancel by the user was not reported")
	}
	dismiss()
}

func showWithRule(t *testing.T, rule fakepinentry.Rule, req Request) (func(), <-chan struct{}, string) {
	t.Helper()
	script := writeScript(t, fakepinentry.Script{Rules: []fakepinentry.Rule{rule}})
	r := fakeReq(script, nil)
	r.Prompt, r.Desc, r.OKText, r.CancelText = req.Prompt, req.Desc, req.OKText, req.CancelText
	dismiss, cancelled, err := New(fakeBin).ShowMessage(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return dismiss, cancelled, script
}

func TestShowMessageCancelAndConfirmAndButtonTexts(t *testing.T) {
	req := Request{Prompt: "Security key", Desc: "Touch", OKText: "Keep waiting", CancelText: "Use another method"}
	dismiss, cancelled, script := showWithRule(t, fakepinentry.Rule{Confirm: "cancel"}, req)
	defer dismiss()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancel was not reported")
	}
	log, err := fakepinentry.ReadLog(script)
	if err != nil || len(log) != 2 || log[1].Action != "CONFIRM" || log[1].Reply != "cancel" {
		t.Fatalf("%+v %v", log, err)
	}
	cmds := strings.Join(log[1].Commands, " ")
	if !strings.Contains(cmds, "SETOK SETCANCEL") {
		t.Fatalf("button texts not sent: %s", cmds)
	}

	dismiss2, cancelled2, _ := showWithRule(t, fakepinentry.Rule{Confirm: "notconfirmed"}, req)
	defer dismiss2()
	select {
	case <-cancelled2:
	case <-time.After(3 * time.Second):
		t.Fatal("not-confirmed was not reported")
	}

	dismiss3, cancelled3, script3 := showWithRule(t, fakepinentry.Rule{}, req)
	defer dismiss3()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if l, _ := fakepinentry.ReadLog(script3); len(l) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no dialogue")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-cancelled3:
		t.Fatal("OK must not report a cancel")
	default:
	}
}

func TestShowMessageContextEnds(t *testing.T) {
	prog, out := helperProgram(t, "message")
	ctx, cancel := context.WithCancel(context.Background())
	dismiss, cancelled, err := New(prog).ShowMessage(ctx, Request{})
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := readPids(t, out)
	cancel()
	waitGone(t, "pinentry", pid, false)
	dismiss()
	select {
	case <-cancelled:
		t.Fatal("end of the context is not a cancel by the user")
	default:
	}
}

func TestShowMessageFails(t *testing.T) {
	if _, _, err := New("/nonexistent/pinentry").ShowMessage(context.Background(), Request{}); err == nil {
		t.Fatal("want error")
	}
	script := writeScript(t, fakepinentry.Script{Behavior: fakepinentry.BehaviorCrash})
	if _, _, err := New(fakeBin).ShowMessage(context.Background(), fakeReq(script, nil)); !errors.Is(err, ErrExited) {
		t.Fatalf("got %v", err)
	}
	script = writeScript(t, fakepinentry.Script{Rules: []fakepinentry.Rule{{}}})
	dismiss, _, err := New(fakeBin).ShowMessage(context.Background(), fakeReq(script, nil))
	if err != nil {
		t.Fatal(err)
	}
	dismiss()
}

func TestNoZombies(t *testing.T) {
	script := writeScript(t, pinRule("x", "x", "x", "x", "x"))
	for range 5 {
		pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, nil))
		if err != nil {
			t.Fatal(err)
		}
		pin.Destroy()
	}
	tasks, _ := filepath.Glob("/proc/self/task/*/children")
	for _, f := range tasks {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) != "" {
			t.Fatalf("children left: %s", b)
		}
	}
}

func TestNoisyStderrDoesNotBlock(t *testing.T) {
	// A program that writes a lot to stderr must not block the dialogue.
	prog := filepath.Join(t.TempDir(), "noisy")
	body := "#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\0' x >&2\necho 'OK'\nwhile read l; do case \"$l\" in GETPIN) echo 'D abc'; echo OK;; BYE) echo OK; exit 0;; *) echo OK;; esac; done\n"
	_ = os.WriteFile(prog, []byte(body), 0o700)
	pin, err := New(prog).GetPin(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if secretOf(t, pin) != "abc" {
		t.Fatal("wrong pin")
	}
	pin.Destroy()
}

func TestRealPinentryGreeting(t *testing.T) {
	var path string
	for _, name := range []string{"pinentry-curses", "pinentry-tty", "pinentry"} {
		if p, err := exec.LookPath(name); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skip("no pinentry program installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := (&runner{program: path}).start(ctx, Request{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.d.expectOK(); err != nil {
		_ = s.finish(false)
		t.Fatal(err)
	}
	if err := s.d.command("SETTITLE", "gbw\nBYE"); err != nil {
		_ = s.finish(false)
		t.Fatal(err)
	}
	s.d.bye()
	if err := s.finish(true); err != nil {
		t.Fatalf("exit: %v", err)
	}
}

func stderrProgram(t *testing.T, stderrCmd string) string {
	t.Helper()
	prog := filepath.Join(t.TempDir(), "chatty")
	body := "#!/bin/sh\n" + stderrCmd + "\necho 'OK'\nwhile read l; do case \"$l\" in GETPIN) echo 'D abc'; echo OK;; BYE) echo OK; exit 0;; *) echo OK;; esac; done\n"
	if err := os.WriteFile(prog, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return prog
}

func runLogged(t *testing.T, prog string) []string {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	logf := func(f string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	pin, err := NewWithLog(prog, logf).GetPin(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), lines...)
}

func TestStderrIsLoggedSanitised(t *testing.T) {
	lines := runLogged(t, stderrProgram(t, `printf 'first line\nesc \033[31mred\033[0m\nno newline at end' >&2`))
	want := []string{"pinentry: first line", "pinentry: esc [31mred[0m", "pinentry: no newline at end"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", lines, want)
	}
}

func TestStderrIsLimited(t *testing.T) {
	lines := runLogged(t, stderrProgram(t, `head -c 300000 /dev/zero | tr '\0' x | fold -w 100 >&2`))
	total := 0
	for _, l := range lines {
		total += len(strings.TrimPrefix(l, "pinentry: "))
	}
	if len(lines) == 0 || total > MaxStderrBytes {
		t.Fatalf("%d lines, %d bytes: want 1..%d bytes", len(lines), total, MaxStderrBytes)
	}
}

func TestStderrWithoutLoggerIsDropped(t *testing.T) {
	pin, err := New(stderrProgram(t, "echo secret-looking >&2")).GetPin(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
}

func TestProcessLocaleOption(t *testing.T) {
	script := writeScript(t, pinRule("x"))
	pin, err := New(fakeBin).GetPin(context.Background(), fakeReq(script, map[string]string{LocaleKey: "fr_FR.UTF-8"}))
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	log, _ := fakepinentry.ReadLog(script)
	if want := []string{"OPTION", "SETTITLE", "SETPROMPT", "SETDESC", "GETPIN"}; !slices.Equal(log[1].Commands, want) {
		t.Fatalf("commands %v", log[1].Commands)
	}
}

func TestProcessLocaleNotInEnvironment(t *testing.T) {
	for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANGUAGE", LocaleKey} {
		t.Setenv(k, "agent-"+k)
	}
	prog, out := helperProgram(t, "dump")
	req := Request{Env: map[string]string{LocaleKey: "mark_ctype.UTF-8", "LANG": "mark_lang", "LC_ALL": "mark_all", "LC_CTYPE": "mark_ctype"}}
	pin, err := New(prog).GetPin(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), "mark_") {
		t.Errorf("environment holds a request value: %s", b)
	}
}
