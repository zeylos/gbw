package mockserver_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/msgpack"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
)

func hubDial(t *testing.T, srv *mockserver.Server, token string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u := "ws" + strings.TrimPrefix(srv.URL(), "http") + "/notifications/hub?access_token=" + token
	return websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: srv.Client()})
}

func readMsg(t *testing.T, c *websocket.Conn) (websocket.MessageType, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, data, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return typ, data
}

func TestHubHandshakeAndFrameLayout(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "hub@example.com", mockserver.TwoFactor{})
	c, _, err := hubDial(t, srv, srv.HubToken(a))
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	ctx := context.Background()
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"protocol":"messagepack","version":1}`+"\x1e")); err != nil {
		t.Fatal(err)
	}
	// Vaultwarden answers with a binary message: "{}" and the record separator.
	typ, data := readMsg(t, c)
	if typ != websocket.MessageBinary || string(data) != "{}\x1e" {
		t.Fatalf("%v %q", typ, data)
	}
	waitFor(t, func() bool { return srv.HubConnections(a) == 1 })
	srv.Notify(a, 4)
	_, frame := readMsg(t, c)
	// Length prefix, then [1, {}, nil, "ReceiveMessage", [{ContextId, Type, Payload}]] as in create_update.
	n, hdr := int(frame[0]&0x7f), 1
	if frame[0]&0x80 != 0 {
		n, hdr = n|int(frame[1]&0x7f)<<7, 2
	}
	if frame[hdr-1]&0x80 != 0 || n != len(frame)-hdr {
		t.Fatalf("length prefix %d for %d bytes", n, len(frame)-hdr)
	}
	v, _, err := msgpack.Decode(frame[hdr:], msgpack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind != msgpack.Array || len(v.Array) != 5 || v.Array[0].Int != 1 || v.Array[1].Kind != msgpack.Map || v.Array[2].Kind != msgpack.Nil || v.Array[3].Str != "ReceiveMessage" {
		t.Fatalf("%+v", v)
	}
	msg := v.Array[4].Array[0]
	if len(msg.Map) != 3 || msg.Map[0].Key.Str != "ContextId" || msg.Map[1].Key.Str != "Type" || msg.Map[1].Value.Int != 4 || msg.Map[2].Key.Str != "Payload" {
		t.Fatalf("%+v", msg)
	}
	date, _ := msg.Map[2].Value.Get("RevisionDate")
	if date.Kind != msgpack.Ext || date.ExtType != -1 || len(date.Bytes) != 8 {
		t.Fatalf("RevisionDate %+v", date)
	}
	if got, _ := msg.Map[2].Value.Get("UserId"); got.Str != a.ID() {
		t.Fatalf("UserId %+v", got)
	}
	// The ping of Vaultwarden is the message [6] with its prefix.
	srv.HubPing(a)
	if _, p := readMsg(t, c); string(p) != "\x02\x91\x06" {
		t.Fatalf("ping %x", p)
	}
	if err := c.Write(ctx, websocket.MessageBinary, []byte("\x02\x91\x06")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return srv.HubPingsReceived(a) == 1 })
	if big := mockserver.HubLengthPrefixed(make([]byte, 300)); big[0] != 0xac || big[1] != 0x02 {
		t.Fatalf("two-byte prefix %x", big[:2])
	}
	srv.HubClose(a)
	waitFor(t, func() bool { return srv.HubConnections(a) == 0 })
}

func TestHubRejectsBadToken(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	newAccount(t, srv, "hub@example.com", mockserver.TwoFactor{})
	for _, tok := range []string{"", "nope"} {
		_, resp, err := hubDial(t, srv, tok)
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: %v %v", tok, resp, err)
		}
	}
}

func TestHubTwoAccountsAreSeparate(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	b := newAccount(t, srv, "b@example.com", mockserver.TwoFactor{})
	ca, _, err := hubDial(t, srv, srv.HubToken(a))
	if err != nil {
		t.Fatal(err)
	}
	defer ca.CloseNow()
	cb, _, err := hubDial(t, srv, srv.HubToken(b))
	if err != nil {
		t.Fatal(err)
	}
	defer cb.CloseNow()
	for _, c := range []*websocket.Conn{ca, cb} {
		c.Write(context.Background(), websocket.MessageText, []byte(`{"protocol":"messagepack","version":1}`+"\x1e"))
		readMsg(t, c)
	}
	waitFor(t, func() bool { return srv.HubConnections(a) == 1 && srv.HubConnections(b) == 1 })
	srv.NotifyRaw(a, mt.Append(nil, mt.Nil()))
	_, got := readMsg(t, ca)
	if len(got) != 1 {
		t.Fatalf("%x", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, _, err := cb.Read(ctx); err == nil {
		t.Fatal("account b got the frame of account a")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRBWNotificationsAgainstMock proves the hub with the real rbw agent. rbw maps ws only after it replaces
// "https://" with "wss://", so the test uses the TLS mode and gives rbw the CA through SSL_CERT_FILE.
func TestRBWNotificationsAgainstMock(t *testing.T) {
	srv := newServer(t, mockserver.Options{TLS: true, LenientEncryptedFor: true})
	a := newAccount(t, srv, "alice@example.com", mockserver.TwoFactor{})
	a.AddLogin("github", "octo", "s3cret")
	r := newRbwRig(t, srv, a.Email(), "pw-"+a.Email())
	caFile := filepath.Join(r.dir, "ca.pem")
	if err := os.WriteFile(caFile, srv.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	r.env = append(r.env, "SSL_CERT_FILE="+caFile)
	r.must(nil, "login")
	r.must(nil, "unlock")
	r.must(nil, "sync")
	waitFor(t, func() bool { return srv.HubConnections(a) == 1 })
	if h := srv.HubHandshakes(); len(h) != 1 || h[0] != `{"protocol":"messagepack","version":1}` {
		t.Fatalf("handshake %q", h)
	}

	syncs := func() int { return len(srv.RequestsTo("GET", "/api/sync")) }
	base := syncs()
	a.AddLogin("added-on-server", "u", "p")
	srv.Notify(a, 1)
	waitFor(t, func() bool { return syncs() == base+1 })
	waitFor(t, func() bool { return strings.Contains(r.mustQuiet("list"), "added-on-server") })

	// A server ping gets no answer from rbw: gbw answers it (a deliberate difference).
	srv.HubPing(a)
	time.Sleep(200 * time.Millisecond)
	if n := srv.HubPingsReceived(a); n != 0 {
		t.Fatalf("rbw answered the ping %d times", n)
	}

	// rbw reads only the first message of a frame: a sync followed by a logout in one frame does not lock.
	base = syncs()
	srv.NotifyRaw(a, append(mockserver.HubFrame(a.ID(), 5), mockserver.HubFrame(a.ID(), 11)...))
	waitFor(t, func() bool { return syncs() == base+1 })
	time.Sleep(300 * time.Millisecond)
	if _, err := r.run(nil, "unlocked"); err != nil {
		t.Fatalf("rbw locked on the second message of a frame: %v", err)
	}

	// A logout locks.
	srv.Notify(a, 11)
	waitFor(t, func() bool { _, err := r.run(nil, "unlocked"); return err != nil })
}
