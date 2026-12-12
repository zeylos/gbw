package sso

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const marker = "MARKERCODE0123456789"

// browser returns an opener that calls the callback with the state of the URL and extra query text.
func browser(t testing.TB, port int, f func(q url.Values, port int)) func(string) error {
	return func(u string) error {
		q := ssoParams(t, u)
		spawn(t, func() { f(q, port) })
		return nil
	}
}

func callback(t testing.TB, suffix string) func(q url.Values, port int) {
	return func(q url.Values, port int) {
		get(t, port, "/?code="+marker+"&state="+url.QueryEscape(q.Get("state")+suffix), "")
	}
}

func opts(t testing.TB, port int, f func(q url.Values, port int)) (Options, *logSink) {
	l := &logSink{}
	return Options{UIURL: "https://vault.example.com", SSOID: "my-org", Ports: []int{port}, Timeout: 20 * time.Second,
		OpenBrowser: browser(t, port, f), Logf: l.Logf}, l
}

func TestHappyPath(t *testing.T) {
	for _, suffix := range []string{"", "_identifier=my-org", "_identifier="} {
		t.Run("suffix="+suffix, func(t *testing.T) {
			port := nextPort()
			o, _ := opts(t, port, callback(t, suffix))
			r := wait(t, run(context.Background(), o))
			if r.err != nil {
				t.Fatal(r.err)
			}
			if r.res.Code != marker || r.res.RedirectURI != fmt.Sprintf("http://localhost:%d", port) || len(r.res.CodeVerifier) != 64 {
				t.Fatalf("%+v", r.res)
			}
			bind(t, port)
		})
	}
}

func TestBrowserURLMatchesRbwFormat(t *testing.T) {
	port := nextPort()
	var got string
	o, _ := opts(t, port, nil)
	o.UIURL = "https://vault.example.com"
	o.SSOID = "org id/1&x"
	o.OpenBrowser = func(u string) error {
		got = u
		q := ssoParams(t, u)
		spawn(t, func() { callback(t, "")(q, port) })
		return nil
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil {
		t.Fatal(r.err)
	}
	q := ssoParams(t, got)
	want := "https://vault.example.com/#/sso?clientId=cli&redirectUri=" + "http%3A%2F%2Flocalhost%3A" + fmt.Sprint(port) +
		"&state=" + q.Get("state") + "&codeChallenge=" + challengeS256(r.res.CodeVerifier) + "&identifier=org%20id%2F1%26x"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if q.Get("clientId") != "cli" || q.Get("identifier") != "org id/1&x" {
		t.Fatal(q)
	}
}

func TestChallengeKnownAnswer(t *testing.T) {
	// RFC 7636 appendix B.
	if got := challengeS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal(got)
	}
}

func TestPortSelection(t *testing.T) {
	a, b := nextPort(), nextPort()
	busy := map[string]bool{fmt.Sprintf("127.0.0.1:%d", a): true}
	var addr net.Addr
	o, _ := opts(t, b, callback(t, ""))
	o.Ports = []int{a, b}
	o.OpenBrowser = func(u string) error {
		spawn(t, func() { callback(t, "")(ssoParams(t, u), b) })
		return nil
	}
	o.listen = func(n, ad string) (net.Listener, error) {
		if busy[ad] {
			return nil, errors.New("address in use")
		}
		return net.Listen(n, ad)
	}
	o.listenHook = func(l net.Listener) {
		if addr == nil {
			addr = l.Addr()
		}
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.RedirectURI != fmt.Sprintf("http://localhost:%d", b) {
		t.Fatalf("%+v", r)
	}
	if ta := addr.(*net.TCPAddr); !ta.IP.Equal(net.IPv4(127, 0, 0, 1)) || ta.Port != b {
		t.Fatalf("listener address %v", addr)
	}
}

func TestAllPortsBusy(t *testing.T) {
	called := false
	o := Options{Ports: []int{8065, 8066, 8067, 8068, 8069}, OpenBrowser: func(string) error { called = true; return nil },
		listen: func(string, string) (net.Listener, error) { return nil, errors.New("busy") }}
	_, err := Obtain(context.Background(), o)
	if !errors.Is(err, ErrNoFreePort) || err.Error() != "failed to find free port in (8065..8070)" || called {
		t.Fatalf("%v %v", err, called)
	}
}

func TestBadStateIgnoredThenGenuine(t *testing.T) {
	port := nextPort()
	o, l := opts(t, port, func(q url.Values, port int) {
		for _, target := range []string{
			"/?code=EVILCODE&state=wrong",
			"/?code=EVILCODE",
			"/?state=" + q.Get("state"),
			"/?code=EVILCODE&state=" + q.Get("state") + "x",
			"/?code=EVILCODE&state=" + q.Get("state") + "&state=other",
			"/?code=a&code=b&state=" + q.Get("state"),
			"/other?code=EVILCODE&state=" + q.Get("state"),
			"/?code=EVILCODE;state=" + q.Get("state"),
			"/?code=&state=" + q.Get("state"),
			"/?code=" + strings.Repeat("a", maxCodeLen+1) + "&state=" + q.Get("state"),
			"/?code=a%0Ab&state=" + q.Get("state"),
		} {
			st, _, _ := get(t, port, target, "")
			if st < 400 {
				t.Errorf("%s: status %d", target[:12], st)
			}
		}
		callback(t, "")(q, port)
	})
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != marker {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(l.text(), "EVILCODE") {
		t.Fatal("log holds request content")
	}
}

func TestMaxCodeLengthAccepted(t *testing.T) {
	port := nextPort()
	code := strings.Repeat("c", maxCodeLen)
	o, _ := opts(t, port, func(q url.Values, port int) { get(t, port, "/?code="+code+"&state="+q.Get("state"), "") })
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != code {
		t.Fatalf("%v", r.err)
	}
}

func TestTooManyBadRequestsAbort(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, func(q url.Values, port int) {
		for i := 0; i < 8; i++ {
			if st, _, _ := get(t, port, "/?code=x&state=bad", ""); st == 0 {
				return
			}
		}
	})
	o.maxBad = 5
	r := wait(t, run(context.Background(), o))
	if !errors.Is(r.err, ErrCallback) || !strings.HasPrefix(r.err.Error(), "failed to process sso callback (") {
		t.Fatalf("%v", r.err)
	}
	bind(t, port)
}

func TestOnlyShapedRequestsAreCounted(t *testing.T) {
	h := newHandler("STATE", 7, func(string, ...any) {})
	h.maxBad = 3
	do := func(method, target, host string) {
		req := httptest.NewRequest(method, target, nil)
		req.Host = host
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	for i := 0; i < 50; i++ {
		do("GET", "/?code=a&state=STATE", "evil.example:7")
		do("GET", "/other?code=a&state=bad", "localhost:7")
		do("POST", "/?code=a&state=bad", "localhost:7")
		do("OPTIONS", "/", "localhost:7")
	}
	select {
	case <-h.abort:
		t.Fatal("requests of the wrong shape ended the login")
	default:
	}
	do("GET", "/?code=a&state=bad", "localhost:7")
	do("GET", "/?code=a", "127.0.0.1:7")
	do("GET", "/", "localhost:7")
	select {
	case <-h.abort:
	default:
		t.Fatal("counted requests did not reach the limit")
	}
	if MaxBadRequests != 1000 {
		t.Fatal("the bound of counted requests changed")
	}
}

func TestIdleConnectionsDoNotBlockCallback(t *testing.T) {
	port := nextPort()
	took := make(chan time.Duration, 1)
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	o, _ := opts(t, port, func(q url.Values, port int) {
		for i := 0; i < 16; i++ {
			if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
				idle = append(idle, c)
			}
		}
		start := time.Now()
		callback(t, "")(q, port)
		took <- time.Since(start)
	})
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != marker {
		t.Fatalf("%+v", r)
	}
	if d := <-took; d > 1000*time.Millisecond {
		t.Fatalf("callback took %v with 16 idle connections", d)
	}
}

// fakeListen records the listen calls and fails the addresses of the fail map with the given error.
type fakeListen struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
	open  []net.Listener
}

func (f *fakeListen) listen(network, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, network+" "+addr)
	if err := f.fail[addr]; err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		f.open = append(f.open, ln)
	}
	return ln, err
}

func (f *fakeListen) closed() bool {
	for _, l := range f.open {
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			c.Close()
			return false
		}
	}
	return true
}

func TestListenBothLoopbackAddresses(t *testing.T) {
	f := &fakeListen{}
	lns, port, err := listenFirst([]int{8065, 8066}, f.listen)
	if err != nil || port != 8065 || len(lns) != 2 {
		t.Fatalf("%v %d %d", err, port, len(lns))
	}
	if got := strings.Join(f.calls, ","); got != "tcp4 127.0.0.1:8065,tcp6 [::1]:8065" {
		t.Fatal(got)
	}
	for _, l := range lns {
		l.Close()
	}
}

func TestNoIPv6LoopbackUsesIPv4Only(t *testing.T) {
	for _, e := range []error{syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, &net.OpError{Op: "listen", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRNOTAVAIL}}} {
		f := &fakeListen{fail: map[string]error{"[::1]:8065": e}}
		lns, port, err := listenFirst([]int{8065, 8066}, f.listen)
		if err != nil || port != 8065 || len(lns) != 1 {
			t.Fatalf("%v: %v %d %d", e, err, port, len(lns))
		}
		lns[0].Close()
	}
}

func TestBusyIPv6TriesNextPort(t *testing.T) {
	f := &fakeListen{fail: map[string]error{"[::1]:8065": syscall.EADDRINUSE}}
	lns, port, err := listenFirst([]int{8065, 8066}, f.listen)
	if err != nil || port != 8066 || len(lns) != 2 {
		t.Fatalf("%v %d %d", err, port, len(lns))
	}
	if !f.open[0].(*net.TCPListener).Addr().(*net.TCPAddr).IP.IsLoopback() {
		t.Fatal("unexpected listener")
	}
	// The IPv4 listener of the busy port must be closed again.
	f.mu.Lock()
	first := f.open[0]
	f.mu.Unlock()
	if c, err := net.Dial("tcp", first.Addr().String()); err == nil {
		c.Close()
		t.Fatal("the IPv4 listener of the busy port stays open")
	}
	for _, l := range lns {
		l.Close()
	}
}

func TestAllPortsBusyOnIPv6(t *testing.T) {
	f := &fakeListen{fail: map[string]error{"[::1]:8065": syscall.EADDRINUSE, "[::1]:8066": errors.New("other")}}
	_, _, err := listenFirst([]int{8065, 8066}, f.listen)
	if !errors.Is(err, ErrNoFreePort) {
		t.Fatal(err)
	}
}

func TestObtainServesBothListeners(t *testing.T) {
	a, b := nextPort(), nextPort()
	var lns []net.Listener
	var mu sync.Mutex
	o, _ := opts(t, a, nil)
	o.Ports = []int{a}
	o.listen = func(network, addr string) (net.Listener, error) {
		if network == "tcp6" {
			return net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", b))
		}
		return net.Listen("tcp4", addr)
	}
	o.listenHook = func(l net.Listener) { mu.Lock(); lns = append(lns, l); mu.Unlock() }
	o.OpenBrowser = func(u string) error {
		q := ssoParams(t, u)
		// The second listener stands for [::1]: the request reaches the handler of the first.
		spawn(t, func() {
			get(t, b, "/?code="+marker+"&state="+url.QueryEscape(q.Get("state")), fmt.Sprintf("localhost:%d", a))
		})
		return nil
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != marker {
		t.Fatalf("%+v", r)
	}
	if len(lns) != 2 {
		t.Fatalf("%d listeners", len(lns))
	}
	bind(t, a)
	bind(t, b)
}

func TestMethodsAndHosts(t *testing.T) {
	port := nextPort()
	ready := make(chan url.Values, 1)
	done := make(chan struct{})
	release := sync.OnceFunc(func() { close(done) })
	defer release()
	o, _ := opts(t, port, func(q url.Values, port int) {
		ready <- q
		<-done
	})
	ch := run(context.Background(), o)
	q := <-ready
	st := q.Get("state")
	for _, m := range []string{"POST", "PUT", "DELETE", "HEAD", "OPTIONS"} {
		s, _, _ := raw(t, port, fmt.Sprintf("%s /?code=x&state=%s HTTP/1.1\r\nHost: localhost:%d\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", m, st, port))
		if s != 405 {
			t.Errorf("%s: %d", m, s)
		}
	}
	for _, h := range []string{"evil.example", "evil.example:80", fmt.Sprintf("evil.example:%d", port), "localhost", "localhost:1", fmt.Sprintf("[::1]:%d", port), ""} {
		s, _, _ := raw(t, port, "GET /?code=x&state="+st+" HTTP/1.1\r\nHost: "+h+"\r\nConnection: close\r\n\r\n")
		if s != 400 {
			t.Errorf("host %q: %d", h, s)
		}
	}
	if s, _, _ := get(t, port, "/?code=x&state="+st, fmt.Sprintf("127.0.0.1:%d", port)); s != 200 {
		t.Fatalf("127.0.0.1 host: %d", s)
	}
	release()
	if r := wait(t, ch); r.err != nil || r.res.Code != "x" {
		t.Fatalf("%+v", r)
	}
}

func TestHugeHeadersAndSlowClient(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, func(q url.Values, port int) {
		s, _, _ := raw(t, port, fmt.Sprintf("GET /?code=x&state=%s HTTP/1.1\r\nHost: localhost:%d\r\nX-Big: %s\r\n\r\n", q.Get("state"), port, strings.Repeat("a", 64<<10)))
		if s != 431 && s != 400 && s != 0 {
			t.Errorf("huge header status %d", s)
		}
		slow, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			defer slow.Close()
			_, _ = slow.Write([]byte("GET /?code=slow"))
		}
		callback(t, "")(q, port)
	})
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != marker {
		t.Fatalf("%+v", r)
	}
}

func TestSecondGenuineCallback(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, func(q url.Values, port int) {
		a, _, _ := get(t, port, "/?code=first&state="+q.Get("state"), "")
		if a != 200 {
			t.Errorf("first: %d", a)
		}
		// The server can be closed already: both outcomes are fine, a code swap is not.
		get(t, port, "/?code=second&state="+q.Get("state"), "")
	})
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != "first" {
		t.Fatalf("%+v", r)
	}
}

func TestSecondGenuineGetsAnswerFromHandler(t *testing.T) {
	h := newHandler("S", 1, func(string, ...any) {})
	for i, want := range []string{"first", ""} {
		code, st := serve(h, "/?code=first&state=S")
		if i == 0 && (st != 200 || code != want) {
			t.Fatal(st)
		}
		if i == 1 && st != 400 {
			t.Fatal(st)
		}
	}
	if got := <-h.code; got != "first" {
		t.Fatal(got)
	}
	if len(h.code) != 0 {
		t.Fatal("second code queued")
	}
}

func TestTimeoutAndCancelFreePort(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, nil)
	o.OpenBrowser = func(string) error { return nil }
	o.Timeout = 300 * time.Millisecond
	r := wait(t, run(context.Background(), o))
	if !errors.Is(r.err, ErrTimeout) {
		t.Fatalf("%v", r.err)
	}
	bind(t, port)

	o.Timeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	o.OpenBrowser = func(string) error { go func() { time.Sleep(100 * time.Millisecond); cancel() }(); return nil }
	r = wait(t, run(ctx, o))
	if !errors.Is(r.err, context.Canceled) {
		t.Fatalf("%v", r.err)
	}
	bind(t, port)
}

func TestBrowserFailure(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, nil)
	o.OpenBrowser = func(string) error { return errors.New("no such program") }
	_, err := Obtain(context.Background(), o)
	if !errors.Is(err, ErrBrowser) || err.Error() != "failed to open web browser: no such program" {
		t.Fatalf("%v", err)
	}
	bind(t, port)
}

func TestOnURLGetsTheURLBeforeTheBrowser(t *testing.T) {
	port := nextPort()
	var order []string
	var urlGot, urlOpened string
	o, _ := opts(t, port, nil)
	o.OnURL = func(u string) error { order = append(order, "url"); urlGot = u; return nil }
	o.OpenBrowser = func(u string) error {
		order = append(order, "open")
		urlOpened = u
		spawn(t, func() { callback(t, "")(ssoParams(t, u), port) })
		return nil
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil {
		t.Fatal(r.err)
	}
	if strings.Join(order, ",") != "url,open" || urlGot != urlOpened || urlGot == "" {
		t.Fatalf("order %v, url %q, opened %q", order, urlGot, urlOpened)
	}
}

func TestBrowserFailureWithOnURLContinues(t *testing.T) {
	port := nextPort()
	var urlGot string
	o, l := opts(t, port, nil)
	o.OnURL = func(u string) error {
		urlGot = u
		spawn(t, func() { callback(t, "")(ssoParams(t, u), port) })
		return nil
	}
	o.OpenBrowser = func(string) error { return errors.New("no such program") }
	r := wait(t, run(context.Background(), o))
	if r.err != nil {
		t.Fatalf("a failed browser must not stop the flow: %v", r.err)
	}
	if r.res.Code != marker || urlGot == "" {
		t.Fatalf("%+v %q", r.res, urlGot)
	}
	if strings.Contains(l.text(), urlGot) || strings.Contains(l.text(), ssoParams(t, urlGot).Get("state")) {
		t.Fatalf("the log holds the URL: %s", l.text())
	}
	bind(t, port)
}

func TestOnURLErrorFailsBeforeTheBrowser(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, nil)
	opened := false
	o.OnURL = func(string) error { return errors.New("no client") }
	o.OpenBrowser = func(string) error { opened = true; return nil }
	r := wait(t, run(context.Background(), o))
	if r.err == nil || !strings.Contains(r.err.Error(), "the SSO URL cannot be shown: no client") || opened {
		t.Fatalf("%v opened=%v", r.err, opened)
	}
	bind(t, port)
}

func TestBrowserFailureWithOnURLStillTimesOut(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, nil)
	o.Timeout = 300 * time.Millisecond
	o.OnURL = func(string) error { return nil }
	o.OpenBrowser = func(string) error { return errors.New("no such program") }
	r := wait(t, run(context.Background(), o))
	if !errors.Is(r.err, ErrTimeout) {
		t.Fatalf("%v", r.err)
	}
	bind(t, port)
}

func TestBrowserFailureWithOnURLKeepsStateCheck(t *testing.T) {
	port := nextPort()
	o, _ := opts(t, port, nil)
	o.OnURL = func(u string) error {
		spawn(t, func() {
			get(t, port, "/?code="+marker+"&state=wrong", "")
			callback(t, "")(ssoParams(t, u), port)
		})
		return nil
	}
	o.OpenBrowser = func(string) error { return errors.New("no such program") }
	r := wait(t, run(context.Background(), o))
	if r.err != nil || r.res.Code != marker {
		t.Fatalf("%+v %v", r.res, r.err)
	}
}

func TestStateAndVerifier(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9]{64}$`)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		port := nextPort()
		var state string
		o, _ := opts(t, port, nil)
		o.OpenBrowser = func(u string) error {
			q := ssoParams(t, u)
			state = q.Get("state")
			spawn(t, func() { callback(t, "")(q, port) })
			return nil
		}
		r := wait(t, run(context.Background(), o))
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !re.MatchString(state) || !re.MatchString(r.res.CodeVerifier) || state == r.res.CodeVerifier {
			t.Fatalf("%q %q", state, r.res.CodeVerifier)
		}
		for _, s := range []string{state, r.res.CodeVerifier} {
			if seen[s] {
				t.Fatal("repeated random value")
			}
			seen[s] = true
		}
	}
}

func TestRandomAlnumUnbiasedAlphabet(t *testing.T) {
	s, err := randomAlnum(5000)
	if err != nil {
		t.Fatal(err)
	}
	count := map[rune]int{}
	for _, c := range s {
		count[c]++
	}
	if len(count) != 62 {
		t.Fatalf("%d distinct characters", len(count))
	}
}

func TestLogHygieneAndResponses(t *testing.T) {
	port := nextPort()
	var verifierSeen string
	var state string
	o, l := opts(t, port, nil)
	o.OpenBrowser = func(u string) error {
		q := ssoParams(t, u)
		state = q.Get("state")
		spawn(t, func() {
			get(t, port, "/?code=<script>alert(1)</script>&state=zzz", "")
			st, hd, body := get(t, port, "/?code="+marker+"&state="+state, "")
			if st != 200 {
				t.Errorf("status %d", st)
			}
			for _, h := range []string{"Cache-Control", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"} {
				if hd.Get(h) == "" {
					t.Errorf("header %s missing", h)
				}
			}
			if hd.Get("Cache-Control") != "no-store" || hd.Get("Content-Security-Policy") != "default-src 'none'" {
				t.Errorf("headers %v", hd)
			}
			if strings.Contains(body, marker) || strings.Contains(body, state) {
				t.Error("response reflects request content")
			}
		})
		return nil
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil {
		t.Fatal(r.err)
	}
	verifierSeen = r.res.CodeVerifier
	logs := l.text()
	for _, s := range []string{marker, verifierSeen, state, "<script>", challengeS256(verifierSeen)} {
		if strings.Contains(logs, s) {
			t.Fatalf("log holds a secret: %s", logs)
		}
	}
}

func TestErrorResponseNoReflection(t *testing.T) {
	h := newHandler("S", 1, func(string, ...any) {})
	for _, target := range []string{"/?code=<b>XSS</b>&state=bad", "/<i>PATH</i>"} {
		_, body, _ := serveFull(h, target)
		if strings.Contains(body, "XSS") || strings.Contains(body, "PATH") {
			t.Fatal(body)
		}
	}
}

func TestConnectionLimit(t *testing.T) {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", nextPort()))
	if err != nil {
		t.Fatal(err)
	}
	l := limitListener(ln, 2)
	c1, _ := net.Dial("tcp", ln.Addr().String())
	c2, _ := net.Dial("tcp", ln.Addr().String())
	a1, _ := l.Accept()
	a2, _ := l.Accept()
	got := make(chan struct{})
	go func() {
		x, err := l.Accept()
		if err == nil {
			x.Close()
		}
		close(got)
	}()
	c3, _ := net.Dial("tcp", ln.Addr().String())
	select {
	case <-got:
		t.Fatal("third accept did not block")
	case <-time.After(200 * time.Millisecond):
	}
	a1.Close()
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("accept stays blocked")
	}
	l.Close()
	for _, c := range []net.Conn{c1, c2, c3, a2} {
		if c != nil {
			c.Close()
		}
	}
}

func TestCloseUnblocksLimitedAccept(t *testing.T) {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", nextPort()))
	if err != nil {
		t.Fatal(err)
	}
	l := limitListener(ln, 1)
	c, _ := net.Dial("tcp", ln.Addr().String())
	a, _ := l.Accept()
	done := make(chan error, 1)
	go func() { _, err := l.Accept(); done <- err }()
	time.Sleep(50 * time.Millisecond)
	l.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked")
	}
	a.Close()
	c.Close()
}

func TestDefaultPorts(t *testing.T) {
	var port int
	o := Options{UIURL: "https://vault.example.com", SSOID: "x", Timeout: 20 * time.Second}
	o.OpenBrowser = func(u string) error {
		q := ssoParams(t, u)
		ru, _ := url.Parse(q.Get("redirectUri"))
		port, _ = strconv.Atoi(ru.Port())
		spawn(t, func() { callback(t, "")(q, port) })
		return nil
	}
	r := wait(t, run(context.Background(), o))
	if r.err != nil || port < 8065 || port > 8069 {
		t.Fatalf("%v port %d", r.err, port)
	}
}
