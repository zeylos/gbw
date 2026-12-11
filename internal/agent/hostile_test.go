package agent_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

// processEnv runs the agent with the real pinentry client against the fake pinentry binary.
func processEnv(t testing.TB, o envOpt, rules []fakepinentry.Rule) (*env, string) {
	script := filepath.Join(t.TempDir(), "script.json")
	if err := fakepinentry.WriteScriptFile(script, fakepinentry.Script{Rules: rules}); err != nil {
		t.Fatal(err)
	}
	o.pinentry = func(string) pinentry.Runner { return pinentry.New(fakePinentryBin) }
	return newEnv(t, o), script
}

func (e *env) doEnv(env map[string]string, a ipc.Action) ipc.Response {
	return e.a.Handle(contextBackground(), &ipc.Conn{}, ipc.Request{Env: env, Action: a})
}

func TestHostileLoginErrorReachesPinentryAsOneArgument(t *testing.T) {
	pw := func(r ...string) fakepinentry.Rule {
		return fakepinentry.Rule{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: r}
	}
	e, script := processEnv(t, envOpt{}, []fakepinentry.Rule{pw(testPassword)})
	e.srv.Fault(mockserver.LoginErrorAssuan().Once())
	r := e.doEnv(map[string]string{"PINENTRY_USER_DATA": script}, ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespAck {
		t.Fatalf("%+v", r)
	}
	log, err := fakepinentry.ReadLog(script)
	if err != nil {
		t.Fatal(err)
	}
	var getpins []fakepinentry.LogEntry
	for _, l := range log {
		if l.Action == "GETPIN" {
			getpins = append(getpins, l)
		}
	}
	if len(getpins) != 2 {
		t.Fatalf("%d dialogues: %+v", len(getpins), log)
	}
	second := getpins[1]
	if second.Desc != "Log in to 127.0.0.1" {
		t.Fatalf("desc was changed by the server text: %q", second.Desc)
	}
	if !strings.Contains(second.Error, "SETDESC pwned") || strings.ContainsAny(second.Error, "\r\n") {
		t.Fatalf("error line: %q", second.Error)
	}
	seterrors := 0
	for _, c := range second.Commands {
		if strings.HasPrefix(c, "SETDESC") && strings.Contains(c, "pwned") || strings.HasPrefix(c, "GETPIN") && strings.Contains(c, "pwned") {
			t.Fatalf("injected command %q", c)
		}
		if strings.HasPrefix(c, "SETERROR") {
			seterrors++
		}
	}
	if seterrors != 1 {
		t.Fatalf("%d SETERROR commands", seterrors)
	}
}

type errDoer struct{ err error }

func (d errDoer) Do(*http.Request) (*http.Response, error) { return nil, d.err }

func TestHostileTransportErrorTextIsSanitised(t *testing.T) {
	e := newEnv(t)
	hostile := errors.New("x509: certificate is valid for evil.example\nSETDESC pwned\x1b[31m\r\nGETPIN, not 127.0.0.1")
	e.opts.NewAPI = func(cfg config.Config, id string) (*api.Client, error) {
		return api.New(api.Options{HTTP: errDoer{hostile}, BaseURL: cfg.BaseURL(), IdentityURL: cfg.IdentityURL(), DeviceID: id, Version: "test"})
	}
	a, err := newAgent(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	e.pin.Pin(testPassword)
	r := e.do(ipc.Action{Type: ipc.ActionLogin})
	if r.Type != ipc.RespError || !strings.Contains(r.Error, "evil.example") {
		t.Fatalf("%+v", r)
	}
	if strings.ContainsAny(r.Error, "\r\n\x1b") {
		t.Fatalf("control characters reach the CLI: %q", r.Error)
	}
	if strings.ContainsAny(e.logs.text(), "\r\x1b") {
		t.Fatalf("control characters in the log: %q", e.logs.text())
	}
	if n := e.prompts(); n != 1 {
		t.Fatalf("%d prompts", n)
	}
}

func TestKDFDowngradeRefusedBeforeTokenRequest(t *testing.T) {
	for name, f := range map[string]mockserver.Fault{
		"pbkdf2 1":       mockserver.KDFPBKDF2(1),
		"pbkdf2 4999":    mockserver.KDFPBKDF2(4999),
		"argon memory 0": mockserver.KDFArgon2(0, 2, 2),
		"unknown type":   mockserver.KDFUnknownType(9),
		"pbkdf2 absurd":  mockserver.KDFPBKDF2(uint64(1) << 40),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.srv.Fault(f)
			e.pin.Pin(testPassword)
			r := e.do(ipc.Action{Type: ipc.ActionLogin})
			if r.Type != ipc.RespError || !strings.HasPrefix(r.Error, "failed to log in to bitwarden instance: ") {
				t.Fatalf("%+v", r)
			}
			if n := len(e.srv.RequestsTo("POST", "/identity/connect/token")); n != 0 {
				t.Fatalf("%d token requests after a refused KDF", n)
			}
			if e.do(ipc.Action{Type: ipc.ActionStatus}).Status.LoggedIn {
				t.Fatal("logged in")
			}
			// the refusal is not a wrong password: the agent does not ask again
			if n := e.prompts(); n != 1 {
				t.Fatalf("%d prompts", n)
			}
		})
	}
}

func TestSyncFaultsLeaveIndexAndDBConsistent(t *testing.T) {
	faults := map[string]mockserver.Fault{
		"server error": mockserver.ServerError().On("GET", "/api/sync"),
		"close":        mockserver.CloseMidBody().On("GET", "/api/sync"),
		"bad cipher":   mockserver.SyncWrongTypes().On("GET", "/api/sync"),
	}
	for name, f := range faults {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t).loggedIn()
			before, err := os.ReadFile(e.dbPath())
			if err != nil {
				t.Fatal(err)
			}
			e.acct.AddLogin("late", "u", "p")
			e.srv.Fault(f)
			r := e.do(ipc.Action{Type: ipc.ActionSync})
			if r.Type == ipc.RespAck {
				return // a fault that the client tolerates
			}
			after, _ := os.ReadFile(e.dbPath())
			if string(before) != string(after) {
				t.Fatal("a failed sync changed the db")
			}
			// the old data is still usable
			en := e.entry("github")
			if r := e.decrypt(*en.Login.Username); r.Plaintext != "octo" {
				t.Fatalf("%+v", r)
			}
			n := e.prompts()
			e.pin.Cancel()
			isErr(t, e.decrypt(*e.entry("careful").Login.Password), "pinentry cancelled")
			if e.prompts() != n+1 {
				t.Fatal("index lost its flags")
			}
		})
	}
}

func TestAccountKeyChangedKeepsOldDataUsable(t *testing.T) {
	e := newEnv(t).loggedIn()
	fake := "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	e.srv.Fault(mockserver.SyncSet("profile.key", fake).On("GET", "/api/sync"))
	before, _ := os.ReadFile(e.dbPath())
	r := e.do(ipc.Action{Type: ipc.ActionSync})
	isErr(t, r, login.ErrAccountKeyChanged.Error())
	if !strings.Contains(r.Error, "gbw login") {
		t.Fatalf("the text must tell the user to log in again: %q", r.Error)
	}
	after, _ := os.ReadFile(e.dbPath())
	if string(before) != string(after) {
		t.Fatal("db changed")
	}
	ok(t, e.do(ipc.Action{Type: ipc.ActionCheckLock}))
	en := e.entry("github")
	if r := e.decrypt(*en.Login.Username); r.Plaintext != "octo" {
		t.Fatalf("%+v", r)
	}
	// locked: the same refusal comes from the unlock path only after a lock; the data stays
	e.lockAndUnlock()
	if r := e.decrypt(*en.Login.Username); r.Plaintext != "octo" {
		t.Fatalf("%+v", r)
	}
}

func TestSyncTokenRefreshStored(t *testing.T) {
	e := newEnv(t).loggedIn()
	d := e.loadDB()
	old := *d.AccessToken
	e.srv.ExpireAccessTokens()
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	if *e.loadDB().AccessToken == old {
		t.Fatal("refreshed token not stored")
	}
}

func TestPinentryProcessFailuresAreErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		prog string
		want string
	}{
		"missing": {"/nonexistent/pinentry", "failed to read password from pinentry:"},
	} {
		t.Run(name, func(t *testing.T) {
			o := envOpt{pinentry: func(string) pinentry.Runner { return pinentry.New(tc.prog) }}
			e := newEnv(t, o)
			isErr(t, e.do(ipc.Action{Type: ipc.ActionLogin}), tc.want)
		})
	}
	_ = time.Second
}
