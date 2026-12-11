package notifications

import (
	"github.com/zeylos/gbw/internal/msgpack"
)

// Event is a notification that the agent acts on.
type Event int

const (
	// EventSync means that the vault changed on the server.
	EventSync Event = iota + 1
	// EventLogout means that the server ended the session.
	EventLogout
)

func (e Event) String() string {
	switch e {
	case EventSync:
		return "sync"
	case EventLogout:
		return "logout"
	}
	return "unknown"
}

const (
	typeInvocation = 1
	typePing       = 6
	typeClose      = 7

	updateLogout = 11

	// maxVarintBytes is the SignalR limit for the length prefix of one message.
	maxVarintBytes = 5
	// maxMessagesPerFrame bounds the work for one frame. A message needs at least two bytes.
	maxMessagesPerFrame = 256
	maxCloseReason      = 200
)

// pingMessage is the SignalR ping with its length prefix.
var pingMessage = []byte{0x02, 0x91, typePing}

type signalKind int

const (
	signalEvent signalKind = iota + 1
	signalPing
	signalClose
)

type signal struct {
	kind   signalKind
	event  Event
	reason string
}

// parseFrame reads every length-prefixed message of one binary WebSocket message. It returns the signals and the
// number of malformed items. It never fails: input that it cannot read gives a count and no signal.
func parseFrame(data []byte) (out []signal, malformed int) {
	count := 0
	for len(data) > 0 {
		if count == maxMessagesPerFrame {
			return out, malformed + 1
		}
		count++
		size, n, ok := readVarint(data)
		if !ok {
			return out, malformed + 1
		}
		data = data[n:]
		if size > uint64(len(data)) {
			return out, malformed + 1
		}
		msg := data[:size]
		data = data[size:]
		sig, ok, valid := parseMessage(msg)
		switch {
		case !valid:
			malformed++
		case ok:
			out = append(out, sig)
		}
	}
	return out, malformed
}

// readVarint reads the SignalR length: seven bits for each byte, low bits first, bit 0x80 means more.
func readVarint(b []byte) (v uint64, n int, ok bool) {
	for i := 0; i < maxVarintBytes; i++ {
		if i >= len(b) {
			return 0, 0, false
		}
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i]&0x80 == 0 {
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

// parseMessage interprets one MessagePack message. valid is false when the message is malformed. ok is false
// when the message is valid but needs no action.
func parseMessage(msg []byte) (sig signal, ok, valid bool) {
	v, _, err := msgpack.Decode(msg, msgpack.Options{MaxSize: len(msg) + 1})
	if err != nil || v.Kind != msgpack.Array || len(v.Array) == 0 {
		return signal{}, false, false
	}
	typ, isInt := v.Array[0].AsInt64()
	if !isInt {
		return signal{}, false, false
	}
	switch typ {
	case typePing:
		return signal{kind: signalPing}, true, true
	case typeClose:
		reason := ""
		if len(v.Array) > 1 && v.Array[1].Kind == msgpack.String {
			reason = v.Array[1].Str
		}
		return signal{kind: signalClose, reason: truncate(reason, maxCloseReason)}, true, true
	case typeInvocation:
		return parseInvocation(v.Array)
	}
	return signal{}, false, true
}

func parseInvocation(a []msgpack.Value) (signal, bool, bool) {
	if len(a) < 5 || a[3].Kind != msgpack.String || a[4].Kind != msgpack.Array {
		return signal{}, false, false
	}
	if a[3].Str != "ReceiveMessage" {
		return signal{}, false, true
	}
	args := a[4].Array
	if len(args) == 0 || args[0].Kind != msgpack.Map {
		return signal{}, false, false
	}
	// rbw reads the map in order: a key that is not a string, or a "Type" that is not an integer, ends the search.
	for _, p := range args[0].Map {
		if p.Key.Kind != msgpack.String {
			return signal{}, false, false
		}
		if p.Key.Str != "Type" {
			continue
		}
		t, isInt := p.Value.AsInt64()
		if !isInt {
			return signal{}, false, false
		}
		if t == updateLogout {
			return signal{kind: signalEvent, event: EventLogout}, true, true
		}
		return signal{kind: signalEvent, event: EventSync}, true, true
	}
	return signal{}, false, false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n]
}
