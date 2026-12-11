package agent_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/sso"
)

func TestLoginWithSSOID(t *testing.T) {
	id := "my-org"
	e := newEnv(t, envOpt{noSeed: true, cfgEdit: func(c *config.Config) { c.SSOID = &id }})
	var rounds atomic.Int32
	e.opts.SSO = func(ctx context.Context, o sso.Options) (sso.Result, error) {
		if o.SSOID != id || o.Logf == nil || !strings.HasPrefix(o.UIURL, "http") {
			t.Errorf("options %+v", o)
		}
		o.Ports = []int{19385}
		o.Timeout = 20 * time.Second
		o.OpenBrowser = func(u string) error {
			rounds.Add(1)
			_, frag, _ := strings.Cut(u, "#/sso?")
			q, err := url.ParseQuery(frag)
			if err != nil {
				return err
			}
			e.srv.AddSSOCode("agent-code", e.acct, q.Get("codeChallenge"))
			go func() {
				req, _ := http.NewRequest("GET", "http://127.0.0.1:19385/?code=agent-code&state="+q.Get("state"), nil)
				req.Host = "localhost:19385"
				c := &http.Client{Timeout: 3 * time.Second}
				if resp, err := c.Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			return nil
		}
		return sso.Obtain(ctx, o)
	}
	e.restart()
	e.start()
	e.login()
	if rounds.Load() != 1 {
		t.Fatalf("browser rounds: %d", rounds.Load())
	}
	if grants := e.srv.RequestsTo("POST", "/identity/connect/token"); len(grants) != 1 || !strings.Contains(string(grants[0].Body), "authorization_code") {
		t.Fatalf("token requests: %d", len(grants))
	}
}

// ssoEnv makes an agent whose SSO step uses a scripted browser. The browser function gets the URL and the code
// challenge; it returns the error of the open attempt.
func ssoEnv(t *testing.T, browser func(u string, answer func()) error) *env {
	t.Helper()
	id := "my-org"
	e := newEnv(t, envOpt{noSeed: true, cfgEdit: func(c *config.Config) { c.SSOID = &id }})
	e.opts.SSO = func(ctx context.Context, o sso.Options) (sso.Result, error) {
		o.Ports = []int{19386}
		o.Timeout = 20 * time.Second
		o.OpenBrowser = func(u string) error {
			_, frag, _ := strings.Cut(u, "#/sso?")
			q, err := url.ParseQuery(frag)
			if err != nil {
				return err
			}
			return browser(u, func() {
				e.srv.AddSSOCode("agent-code", e.acct, q.Get("codeChallenge"))
				req, _ := http.NewRequest("GET", "http://127.0.0.1:19386/?code=agent-code&state="+q.Get("state"), nil)
				req.Host = "localhost:19386"
				if resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req); err == nil {
					resp.Body.Close()
				}
			})
		}
		return sso.Obtain(ctx, o)
	}
	e.restart()
	e.start()
	return e
}

func TestSSOURLReachesOnlyTheClientOfTheLogin(t *testing.T) {
	var opened string
	e := ssoEnv(t, func(u string, answer func()) error {
		opened = u
		go answer()
		return nil
	})
	c1, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	var got, other []string
	c1.OnSSOURL = func(u string) { got = append(got, u) }
	c2.OnSSOURL = func(u string) { other = append(other, u) }
	e.pin.Pin(testPassword)
	r, err := c1.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionLogin}))
	if err != nil || r.Type != ipc.RespAck {
		t.Fatalf("%+v %v", r, err)
	}
	if len(got) != 1 || got[0] != opened || !strings.Contains(got[0], "#/sso?") {
		t.Fatalf("urls %q, browser got %q", got, opened)
	}
	if len(other) != 0 {
		t.Fatalf("another connection got the URL: %q", other)
	}
	_, frag, _ := strings.Cut(got[0], "#/sso?")
	state := mustQuery(t, frag).Get("state")
	if state == "" || strings.Contains(e.logs.text(), state) || strings.Contains(e.logs.text(), got[0]) {
		t.Fatalf("the agent log holds the URL or the state:\n%s", e.logs.text())
	}
}

func TestSSOBrowserFailureKeepsWaitingAndShowsURL(t *testing.T) {
	answers := make(chan func(), 1)
	e := ssoEnv(t, func(u string, a func()) error {
		answers <- a
		return errors.New("no browser")
	})
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.OnSSOURL = func(string) { go func() { time.Sleep(200 * time.Millisecond); (<-answers)() }() }
	e.pin.Pin(testPassword)
	r, err := c.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionLogin}))
	if err != nil || r.Type != ipc.RespAck {
		t.Fatalf("login did not continue after a failed browser: %+v %v", r, err)
	}
}

func mustQuery(t *testing.T, s string) url.Values {
	t.Helper()
	q, err := url.ParseQuery(s)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestSSOURLTooLongFailsTheLogin(t *testing.T) {
	id := "my-org"
	e := newEnv(t, envOpt{noSeed: true, cfgEdit: func(c *config.Config) { c.SSOID = &id }})
	opened := false
	e.opts.SSO = func(ctx context.Context, o sso.Options) (sso.Result, error) {
		o.UIURL += "/" + strings.Repeat("a", ipc.MaxURLLen)
		o.Ports = []int{19387}
		o.Timeout = 5 * time.Second
		o.OpenBrowser = func(string) error { opened = true; return nil }
		return sso.Obtain(ctx, o)
	}
	e.restart()
	e.start()
	c, err := ipc.Dial(e.paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e.pin.Pin(testPassword)
	r, err := c.Do(ipc.NewRequest(ipc.Action{Type: ipc.ActionLogin}))
	if err != nil || r.Type != ipc.RespError || !strings.Contains(r.Error, "the SSO URL cannot be shown") || opened {
		t.Fatalf("%+v %v opened=%v", r, err, opened)
	}
}
