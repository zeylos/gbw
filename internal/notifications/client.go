// Package notifications keeps one WebSocket to the Bitwarden notifications hub (SignalR with MessagePack framing)
// and turns the messages into events. It follows rbw (notifications.rs) with these differences: it reads the
// handshake reply, handles every message of a frame, answers pings, limits the frame size, and limits the event rate.
// The server controls every byte of the frames: a frame that the parser cannot read is counted and ignored.
package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/zeylos/gbw/internal/api"
)

const (
	readLimit         = 1 << 20
	closeTimeout      = time.Second
	defaultSyncGap    = 2 * time.Second
	malformedLogGap   = time.Minute
	pingReplyGap      = 500 * time.Millisecond
	recordSeparator   = 0x1e
	handshakeRequest  = `{"protocol":"messagepack","version":1}` + "\x1e"
	maxHandshakeError = 200
)

// handshakeTimeout is a variable so that the tests can shorten it.
var handshakeTimeout = 10 * time.Second

// Options configure Dial.
type Options struct {
	// HubURL comes from api.NotificationsHubURL. It holds the access token: the package never logs it.
	HubURL string
	// HTTPClient is the client with the TLS policy. The WebSocket upgrade goes through it, so the policy, the
	// client certificate, the proxy rules, and the redirect rules apply. Nil means http.DefaultClient.
	HTTPClient *http.Client
	// Header holds the headers of the API calls.
	Header http.Header
	// Logf receives log lines. It can be nil.
	Logf func(format string, args ...any)
	// MinSyncInterval is the shortest time between two EventSync callbacks. The default is 2 seconds.
	MinSyncInterval time.Duration
	// Now is the clock for the log rate limit. The default is time.Now.
	Now func() time.Time
}

// Client is one open hub connection.
type Client struct {
	conn    *websocket.Conn
	o       Options
	pending []byte

	closeOnce sync.Once
	done      chan struct{}
}

// ErrHandshake means that the server refused the SignalR handshake or answered it in a wrong way.
var ErrHandshake = errors.New("notifications: handshake failed")

// DialError is a connection failure. Its text never holds the hub URL or the access token.
type DialError struct {
	// Status is the HTTP status of the server, or 0.
	Status int
	msg    string
	cause  error
}

func (e *DialError) Error() string { return e.msg }

// Is lets errors.Is match the cause, for example tlspolicy.ErrInsecureHTTP. The cause text stays hidden.
func (e *DialError) Is(target error) bool { return e.cause != nil && errors.Is(e.cause, target) }

var tokenInText = regexp.MustCompile(`access_token=[^&\s"']*`)

// redact removes the hub URL, the query, and the token from a text.
func redact(s, hubURL string) string {
	if hubURL != "" {
		s = strings.ReplaceAll(s, hubURL, "<redacted>")
	}
	return api.SanitizeMessage(tokenInText.ReplaceAllString(s, "access_token=<redacted>"))
}

func (o Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Dial opens the connection and does the SignalR handshake.
func Dial(ctx context.Context, o Options) (*Client, error) {
	if o.MinSyncInterval <= 0 {
		o.MinSyncInterval = defaultSyncGap
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	conn, resp, err := websocket.Dial(ctx, o.HubURL, &websocket.DialOptions{
		HTTPClient:      o.HTTPClient,
		HTTPHeader:      o.Header,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, dialFailure(err, resp, o.HubURL)
	}
	conn.SetReadLimit(readLimit)
	c := &Client{conn: conn, o: o, done: make(chan struct{})}
	if err := c.handshake(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func dialFailure(err error, resp *http.Response, hubURL string) error {
	de := &DialError{cause: err}
	var ue *url.Error
	text := err.Error()
	if errors.As(err, &ue) {
		text = ue.Err.Error()
	}
	if resp != nil {
		de.Status = resp.StatusCode
		resp.Body.Close()
		de.msg = fmt.Sprintf("failed to connect to the notifications hub: HTTP status %d", resp.StatusCode)
		return de
	}
	de.msg = "failed to connect to the notifications hub: " + redact(text, hubURL)
	return de
}

func (c *Client) handshake(ctx context.Context) error {
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := c.conn.Write(hctx, websocket.MessageText, []byte(handshakeRequest)); err != nil {
		return fmt.Errorf("%w: cannot send the request", ErrHandshake)
	}
	_, data, err := c.conn.Read(hctx)
	if err != nil {
		return fmt.Errorf("%w: no reply (%s)", ErrHandshake, shortErr(err))
	}
	end := -1
	for i, b := range data {
		if b == recordSeparator {
			end = i
			break
		}
	}
	if end < 0 {
		return fmt.Errorf("%w: the reply has no record separator", ErrHandshake)
	}
	var reply struct {
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(data[:end], &reply); err != nil {
		return fmt.Errorf("%w: the reply is not JSON", ErrHandshake)
	}
	if reply.Error != nil {
		return fmt.Errorf("%w: server error: %s", ErrHandshake, truncate(api.SanitizeMessage(*reply.Error), maxHandshakeError))
	}
	c.pending = append([]byte(nil), data[end+1:]...)
	return nil
}

// shortErr gives the class of a websocket error without any text that the server controls.
func shortErr(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case websocket.CloseStatus(err) != -1:
		return fmt.Sprintf("closed with status %d", websocket.CloseStatus(err))
	}
	return "read error"
}

// Close ends the connection. It is safe to call more than once and from any goroutine.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.done)
		fin := make(chan struct{})
		go func() {
			c.conn.Close(websocket.StatusNormalClosure, "")
			close(fin)
		}()
		select {
		case <-fin:
		case <-time.After(closeTimeout):
			c.conn.CloseNow()
		}
	})
}

type readResult struct {
	events []Event
	err    error
}

// Run reads until the connection ends and calls handle for each event, always from the goroutine of Run. At most
// one EventSync reaches handle in each MinSyncInterval: a burst gives one immediate call and one later call.
// EventLogout is never dropped. handle must not block for long. Run returns nil when the server closes the
// connection in a normal way, and ctx.Err() when ctx ends.
func (c *Client) Run(ctx context.Context, handle func(Event)) error {
	defer c.Close()
	ch := make(chan readResult)
	go c.readLoop(ctx, ch)

	var (
		last    time.Time
		pending bool
		timer   *time.Timer
		timerC  <-chan time.Time
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	deliverSync := func() {
		pending = false
		last = time.Now()
		handle(EventSync)
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timerC:
			timerC = nil
			if pending {
				deliverSync()
			}
		case r := <-ch:
			for _, ev := range r.events {
				switch ev {
				case EventLogout:
					handle(EventLogout)
				case EventSync:
					wait := c.o.MinSyncInterval - time.Since(last)
					if last.IsZero() || wait <= 0 {
						deliverSync()
						break
					}
					pending = true
					if timerC == nil {
						if timer == nil {
							timer = time.NewTimer(wait)
						} else {
							timer.Reset(wait)
						}
						timerC = timer.C
					}
				}
			}
			if r.err != nil {
				switch {
				case ctx.Err() != nil:
					return ctx.Err()
				case errors.Is(r.err, errEnded):
					return nil
				}
				return r.err
			}
		}
	}
}

func (c *Client) readLoop(ctx context.Context, ch chan<- readResult) {
	var (
		lastPing      time.Time
		lastLog       time.Time
		suppressed    int
		haveLoggedYet bool
	)
	noteMalformed := func(n int) {
		suppressed += n
		now := c.o.Now()
		if haveLoggedYet && now.Sub(lastLog) < malformedLogGap {
			return
		}
		haveLoggedYet, lastLog = true, now
		c.o.logf("notifications: ignored %d malformed item(s) from the server", suppressed)
		suppressed = 0
	}
	send := func(r readResult) bool {
		select {
		case ch <- r:
			return true
		case <-ctx.Done():
			return false
		case <-c.done:
			return false
		}
	}
	process := func(data []byte) (stop error) {
		sigs, bad := parseFrame(data)
		if bad > 0 {
			noteMalformed(bad)
		}
		var events []Event
		for _, s := range sigs {
			switch s.kind {
			case signalEvent:
				events = append(events, s.event)
			case signalPing:
				if now := time.Now(); now.Sub(lastPing) >= pingReplyGap {
					lastPing = now
					wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					c.conn.Write(wctx, websocket.MessageBinary, pingMessage)
					cancel()
				}
			case signalClose:
				if len(events) > 0 && !send(readResult{events: events}) {
					return context.Canceled
				}
				events = nil
				reason := api.SanitizeMessage(s.reason)
				if reason == "" {
					return errors.New("the notifications hub closed the connection")
				}
				return fmt.Errorf("the notifications hub closed the connection: %s", reason)
			}
		}
		if len(events) > 0 && !send(readResult{events: events}) {
			return context.Canceled
		}
		return nil
	}
	if len(c.pending) > 0 {
		if err := process(c.pending); err != nil {
			send(readResult{err: err})
			return
		}
	}
	for {
		typ, data, err := c.conn.Read(ctx)
		if err != nil {
			if s := websocket.CloseStatus(err); s == websocket.StatusNormalClosure || s == websocket.StatusGoingAway {
				err = nil
			} else if ctx.Err() == nil {
				err = fmt.Errorf("the notifications connection ended (%s)", shortErr(err))
			}
			send(readResult{err: errOrEOF(err)})
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		if err := process(data); err != nil {
			send(readResult{err: err})
			return
		}
	}
}

// errEnded stands for a normal end. Run turns it into nil.
var errEnded = errors.New("ended")

func errOrEOF(err error) error {
	if err == nil {
		return errEnded
	}
	return err
}
