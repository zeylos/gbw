package agent_test

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/pinentry/pinentrytest"
	"github.com/zeylos/gbw/internal/testutil/golden"
	"github.com/zeylos/gbw/test/diff"
)

var (
	replyRE  = regexp.MustCompile(` reply=\S+$`)
	serverRE = regexp.MustCompile(`Server time: .*? UTC`)
)

// goldenDialogue returns the dialogue lines and the stderr of a recorded rbw run.
func goldenDialogue(t testing.TB, name string) (lines []string, stderr string) {
	t.Helper()
	f, err := golden.Load(filepath.Join("..", "..", "test", "golden", "rbw", name+".golden"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Extra {
		if s.Name == "dialogue" {
			for _, l := range strings.Split(strings.TrimSpace(string(s.Data)), "\n") {
				if l != "" {
					lines = append(lines, string(diff.Neutral([]byte(replyRE.ReplaceAllString(l, "")))))
				}
			}
		}
	}
	return lines, string(diff.Neutral(f.Stderr))
}

// entryBlockRE removes the entry and requester lines of the reprompt text: rbw has no such lines.
var entryBlockRE = regexp.MustCompile(`\A(?:Entr(?:y|ies): [^\n]*\n)(?:Requester: [^\n]*\n)?\n`)

func ourDialogue(reqs []pinentry.Request) []string {
	var out []string
	for _, r := range reqs {
		line := fmt.Sprintf("GETPIN title=%q prompt=%q desc=%q error=%q", "gbw", r.Prompt, entryBlockRE.ReplaceAllString(r.Desc, ""), serverRE.ReplaceAllString(r.Error, "Server time: <server-time> UTC"))
		out = append(out, string(diff.Neutral([]byte(line))))
	}
	return out
}

func TestDialogueMatchesRbwGoldens(t *testing.T) {
	twofa := envOpt{tf: mockserver.TwoFactor{TOTPSecret: testTOTP}}
	code := func() string { return mockserver.TOTPCode(testTOTP, time.Now()) }
	type tc struct {
		golden string
		opt    envOpt
		run    func(e *env) ipc.Response
		skip   int // prompts that belong to the setup
	}
	unlockFrom := func(pins ...string) func(e *env) ipc.Response {
		return func(e *env) ipc.Response {
			ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
			e.pin.Pin(pins...)
			return e.do(ipc.Action{Type: ipc.ActionUnlock})
		}
	}
	reprompt := func(pins ...string) func(e *env) ipc.Response {
		return func(e *env) ipc.Response {
			e.pin.Pin(pins...)
			return e.decrypt(*e.entry("careful").Login.Password)
		}
	}
	cancelFirst := func(f func(e *env) ipc.Response) func(e *env) ipc.Response {
		return func(e *env) ipc.Response { e.pin.Cancel(); return f(e) }
	}
	login := func(pins ...string) func(e *env) ipc.Response {
		return func(e *env) ipc.Response { e.pin.Pin(pins...); return e.do(ipc.Action{Type: ipc.ActionLogin}) }
	}
	loggedIn := func(f func(e *env) ipc.Response) func(e *env) ipc.Response {
		return func(e *env) ipc.Response { e.login(); e.pin = &pinentrytest.Fake{}; return f(e) }
	}
	cases := []tc{
		{"auth/login-wrong3", envOpt{}, login("a", "b", "c"), 0},
		{"auth/login-wrong-then-right", envOpt{}, login("a", testPassword), 0},
		{"auth/login-cancel", envOpt{}, cancelFirst(func(e *env) ipc.Response { return e.do(ipc.Action{Type: ipc.ActionLogin}) }), 0},
		{"auth/unlock-wrong3", envOpt{}, loggedIn(unlockFrom("a", "b", "c")), 0},
		{"auth/unlock-wrong-then-right", envOpt{}, loggedIn(unlockFrom("a", testPassword)), 0},
		{"auth/unlock-cancel", envOpt{}, loggedIn(func(e *env) ipc.Response {
			ok(t, e.do(ipc.Action{Type: ipc.ActionLock}))
			e.pin.Cancel()
			return e.do(ipc.Action{Type: ipc.ActionUnlock})
		}), 0},
		{"auth/register-ok", envOpt{}, func(e *env) ipc.Response {
			e.pin.Pin(e.acct.ClientID(), e.acct.ClientSecret())
			return e.do(ipc.Action{Type: ipc.ActionRegister})
		}, 0},
		{"auth/register-wrong3", envOpt{}, func(e *env) ipc.Response {
			e.pin.Pin(e.acct.ClientID(), "wrong")
			return e.do(ipc.Action{Type: ipc.ActionRegister})
		}, 0},
		{"auth/register-cancel", envOpt{}, cancelFirst(func(e *env) ipc.Response { return e.do(ipc.Action{Type: ipc.ActionRegister}) }), 0},
		{"auth/2fa-login-ok", twofa, func(e *env) ipc.Response {
			e.pin.Pin(testPassword, code())
			return e.do(ipc.Action{Type: ipc.ActionLogin})
		}, 0},
		{"auth/2fa-login-wrong-then-right", twofa, func(e *env) ipc.Response {
			e.pin.Pin(testPassword, "000000", code())
			return e.do(ipc.Action{Type: ipc.ActionLogin})
		}, 0},
		{"auth/2fa-login-wrong3", twofa, func(e *env) ipc.Response {
			e.pin.Pin(testPassword, "000000", "000001", "000002")
			return e.do(ipc.Action{Type: ipc.ActionLogin})
		}, 0},
		{"auth/2fa-login-empty-code", twofa, func(e *env) ipc.Response {
			e.pin.Pin(testPassword, "", "", "")
			return e.do(ipc.Action{Type: ipc.ActionLogin})
		}, 0},
		{"auth/2fa-login-cancel", twofa, func(e *env) ipc.Response {
			e.pin.Pin(testPassword).Cancel()
			return e.do(ipc.Action{Type: ipc.ActionLogin})
		}, 0},
		{"get/reprompt-default", envOpt{}, loggedIn(reprompt(testPassword)), 0},
		{"get/reprompt-wrong3", envOpt{}, loggedIn(reprompt("a", "b", "c")), 0},
		{"get/reprompt-wrong-then-right", envOpt{}, loggedIn(reprompt("a", testPassword)), 0},
		{"get/reprompt-cancel", envOpt{}, loggedIn(cancelFirst(func(e *env) ipc.Response {
			return e.decrypt(*e.entry("careful").Login.Password)
		})), 0},
	}
	for _, c := range cases {
		t.Run(c.golden, func(t *testing.T) {
			e := newEnv(t, c.opt)
			resp := c.run(e)
			want, stderr := goldenDialogue(t, c.golden)
			got := ourDialogue(e.pin.PinRequests())
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("dialogue differs\ngot:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if resp.Type == ipc.RespError {
				msg := string(diff.Neutral([]byte(serverRE.ReplaceAllString(resp.Error, "Server time: <server-time> UTC"))))
				if !strings.Contains(stderr, msg) {
					t.Fatalf("error text %q not in the rbw stderr %q", msg, stderr)
				}
			}
		})
	}
}
