package mockserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/zeylos/gbw/internal/msgpack"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
)

// The hub follows Vaultwarden src/api/notifications.rs: a SignalR hub with MessagePack framing at /notifications/hub.
const (
	hubRecordSeparator = 0x1e
	hubInitialRequest  = `{"protocol":"messagepack","version":1}`
)

var (
	hubInitialReply = []byte{'{', '}', hubRecordSeparator}
	hubPing         = []byte{0x02, 0x91, 0x06}
)

// HubOptions change how the hub answers. The zero value is the Vaultwarden behaviour.
type HubOptions struct {
	// HandshakeReply replaces the reply to the handshake request. It is sent as a binary message, as Vaultwarden does.
	HandshakeReply []byte
	// NoHandshakeReply makes the hub stay silent after the handshake request.
	NoHandshakeReply bool
	// PingInterval makes the hub send a SignalR ping on each connection. Vaultwarden uses 15 seconds. Zero means none.
	PingInterval time.Duration
}

type hubConn struct {
	acct *Account
	ws   *websocket.Conn
}

type hubState struct {
	mu         sync.Mutex
	opt        HubOptions
	conns      map[*Account]map[*hubConn]struct{}
	handshakes []string
	pings      map[*Account]int
}

// SetHub sets the options of the hub for the connections that start after the call.
func (s *Server) SetHub(o HubOptions) {
	s.hub.mu.Lock()
	s.hub.opt = o
	s.hub.mu.Unlock()
}

// HubConnections returns the number of open hub connections of the account.
func (s *Server) HubConnections(a *Account) int {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return len(s.hub.conns[a])
}

// HubHandshakes returns the handshake requests that the hub received, without the record separator.
func (s *Server) HubHandshakes() []string {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return append([]string(nil), s.hub.handshakes...)
}

// HubPingsReceived returns the number of SignalR ping messages that the clients of the account sent.
func (s *Server) HubPingsReceived(a *Account) int {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return s.hub.pings[a]
}

// Notify sends an update of the given type to every hub connection of the account. The frame has the layout of
// Vaultwarden create_update. Type 11 is the logout.
func (s *Server) Notify(a *Account, updateType int) {
	s.NotifyRaw(a, HubFrame(a.id, updateType))
}

// NotifyRaw sends the bytes as one binary WebSocket message.
func (s *Server) NotifyRaw(a *Account, frame []byte) { s.hubSend(a, websocket.MessageBinary, frame) }

// NotifyText sends the bytes as one text WebSocket message.
func (s *Server) NotifyText(a *Account, text []byte) { s.hubSend(a, websocket.MessageText, text) }

// HubPing sends a SignalR ping to every connection of the account.
func (s *Server) HubPing(a *Account) { s.NotifyRaw(a, hubPing) }

// HubClose closes every hub connection of the account with a normal close.
func (s *Server) HubClose(a *Account) {
	for _, c := range s.hubConns(a) {
		c.ws.Close(websocket.StatusNormalClosure, "bye")
	}
}

// HubDrop ends every hub connection of the account without a close handshake.
func (s *Server) HubDrop(a *Account) {
	for _, c := range s.hubConns(a) {
		c.ws.CloseNow()
	}
}

func (s *Server) hubConns(a *Account) []*hubConn {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	out := make([]*hubConn, 0, len(s.hub.conns[a]))
	for c := range s.hub.conns[a] {
		out = append(out, c)
	}
	return out
}

func (s *Server) hubSend(a *Account, typ websocket.MessageType, data []byte) {
	for _, c := range s.hubConns(a) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c.ws.Write(ctx, typ, data)
		cancel()
	}
}

// HubFrame builds the binary message of one update: a SignalR length prefix and the MessagePack invocation of
// ReceiveMessage, with the payload that Vaultwarden sends for the type.
func HubFrame(userID string, updateType int) []byte {
	date := hubDate(time.Now())
	var payload msgpack.Value
	if updateType == 11 {
		payload = mt.Map(mt.Str("UserId"), mt.Str(userID), mt.Str("Date"), date)
	} else {
		payload = mt.Map(mt.Str("Id"), mt.Str("00000000-0000-0000-0000-000000000001"), mt.Str("UserId"), mt.Str(userID),
			mt.Str("OrganizationId"), mt.Nil(), mt.Str("CollectionIds"), mt.Nil(), mt.Str("RevisionDate"), date)
	}
	return HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str("ReceiveMessage"),
		mt.Arr(mt.Map(mt.Str("ContextId"), mt.Nil(), mt.Str("Type"), mt.Int(int64(updateType)), mt.Str("Payload"), payload)))))
}

// HubLengthPrefixed adds the SignalR length prefix: seven bits for each byte, low bits first.
func HubLengthPrefixed(msg []byte) []byte {
	out := make([]byte, 0, len(msg)+5)
	for n := len(msg); ; {
		b := byte(n & 0x7f)
		n >>= 7
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			break
		}
	}
	return append(out, msg...)
}

func hubDate(t time.Time) msgpack.Value {
	ts := int64(t.Nanosecond())<<34 | t.Unix()
	return msgpack.Value{Kind: msgpack.Ext, ExtType: -1, Bytes: binary.BigEndian.AppendUint64(nil, uint64(ts))}
}

func (s *Server) hubAccount(r *http.Request) *Account {
	tok := r.URL.Query().Get("access_token")
	if tok == "" {
		tok, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.access[tok]
	if tok == "" || at == nil || !s.Now().Before(at.expires) {
		return nil
	}
	return at.acct
}

func (s *Server) serveHub(w http.ResponseWriter, r *http.Request) {
	acct := s.hubAccount(r)
	if acct == nil {
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	ws.SetReadLimit(1 << 20)
	c := &hubConn{acct: acct, ws: ws}
	s.hub.mu.Lock()
	opt := s.hub.opt
	s.hub.mu.Unlock()
	// The caller holds hub.mu, so a push cannot overtake the handshake reply or miss the new connection.
	register := func() {
		if s.hub.conns == nil {
			s.hub.conns = map[*Account]map[*hubConn]struct{}{}
			s.hub.pings = map[*Account]int{}
		}
		if s.hub.conns[acct] == nil {
			s.hub.conns[acct] = map[*hubConn]struct{}{}
		}
		s.hub.conns[acct][c] = struct{}{}
	}
	defer func() {
		s.hub.mu.Lock()
		delete(s.hub.conns[acct], c)
		s.hub.mu.Unlock()
		ws.CloseNow()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.done:
			ws.CloseNow()
		case <-ctx.Done():
		}
	}()
	if opt.PingInterval > 0 {
		go func() {
			t := time.NewTicker(opt.PingInterval)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					ws.Write(ctx, websocket.MessageBinary, hubPing)
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		switch typ {
		case websocket.MessageText:
			msg := strings.TrimSuffix(string(data), string(rune(hubRecordSeparator)))
			s.hub.mu.Lock()
			s.hub.handshakes = append(s.hub.handshakes, msg)
			s.hub.mu.Unlock()
			if msg != hubInitialRequest {
				continue
			}
			s.hub.mu.Lock()
			if !opt.NoHandshakeReply {
				reply := hubInitialReply
				if opt.HandshakeReply != nil {
					reply = opt.HandshakeReply
				}
				wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
				ws.Write(wctx, websocket.MessageBinary, reply)
				wcancel()
			}
			register()
			s.hub.mu.Unlock()
		case websocket.MessageBinary:
			if bytes.Equal(data, hubPing) {
				s.hub.mu.Lock()
				if s.hub.pings != nil {
					s.hub.pings[acct]++
				}
				s.hub.mu.Unlock()
			}
		}
	}
}

// HubToken issues an access token of the account, for a test that connects to the hub without a login.
func (s *Server) HubToken(a *Account) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	access, _ := s.issueLocked(a, false)
	return access
}
