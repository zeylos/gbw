package notifications

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/msgpack"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
)

func invocation(target string, args msgpack.Value) []byte {
	return mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str(target), args)))
}

func receive(typ msgpack.Value) []byte {
	return invocation("ReceiveMessage", mt.Arr(mt.Map(mt.Str("ContextId"), mt.Nil(), mt.Str("Type"), typ)))
}

func wantKinds(t *testing.T, got []signal, bad int, kinds []signalKind, events []Event, wantBad int) {
	t.Helper()
	if bad != wantBad {
		t.Fatalf("malformed %d, want %d", bad, wantBad)
	}
	if len(got) != len(kinds) {
		t.Fatalf("got %d signals, want %d: %+v", len(got), len(kinds), got)
	}
	ev := 0
	for i, s := range got {
		if s.kind != kinds[i] {
			t.Fatalf("signal %d: kind %d, want %d", i, s.kind, kinds[i])
		}
		if s.kind == signalEvent {
			if s.event != events[ev] {
				t.Fatalf("signal %d: event %v, want %v", i, s.event, events[ev])
			}
			ev++
		}
	}
}

func TestParseFrameVaultwardenTypes(t *testing.T) {
	for ut := 0; ut <= 22; ut++ {
		got, bad := parseFrame(mockserver.HubFrame("user", ut))
		want := EventSync
		if ut == 11 {
			want = EventLogout
		}
		wantKinds(t, got, bad, []signalKind{signalEvent}, []Event{want}, 0)
	}
	got, bad := parseFrame(mockserver.HubFrame("user", 100))
	wantKinds(t, got, bad, []signalKind{signalEvent}, []Event{EventSync}, 0)
}

func TestParseFrameTable(t *testing.T) {
	logout := mockserver.HubFrame("u", 11)
	syncF := mockserver.HubFrame("u", 0)
	closeMsg := mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(7), mt.Str("bye\x1b[31m"))))
	tests := []struct {
		name   string
		frame  []byte
		kinds  []signalKind
		events []Event
		bad    int
	}{
		{"empty", nil, nil, nil, 0},
		{"two messages", append(append([]byte{}, syncF...), logout...), []signalKind{signalEvent, signalEvent}, []Event{EventSync, EventLogout}, 0},
		{"sync, ping, logout", bytes.Join([][]byte{syncF, {0x02, 0x91, 0x06}, logout}, nil), []signalKind{signalEvent, signalPing, signalEvent}, []Event{EventSync, EventLogout}, 0},
		{"ping", []byte{0x02, 0x91, 0x06}, []signalKind{signalPing}, nil, 0},
		{"close", closeMsg, []signalKind{signalClose}, nil, 0},
		{"close without reason", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(7)))), []signalKind{signalClose}, nil, 0},
		{"other target", invocation("Other", mt.Arr(mt.Map(mt.Str("Type"), mt.Int(11)))), nil, nil, 0},
		{"completion", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(3), mt.Map(), mt.Str("id"), mt.Int(1)))), nil, nil, 0},
		{"unknown type", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(99)))), nil, nil, 0},
		{"zero length", []byte{0x00}, nil, nil, 1},
		{"zero length then valid", append([]byte{0x00}, logout...), []signalKind{signalEvent}, []Event{EventLogout}, 1},
		{"length larger than frame", []byte{0x05, 0x91, 0x06}, nil, nil, 1},
		{"valid then truncated", append(append([]byte{}, logout...), 0x7f, 0x01), []signalKind{signalEvent}, []Event{EventLogout}, 1},
		{"varint 6 bytes", []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x91, 0x06}, nil, nil, 1},
		{"varint 5 bytes too large", []byte{0xff, 0xff, 0xff, 0xff, 0x7f}, nil, nil, 1},
		{"varint unterminated", []byte{0x80}, nil, nil, 1},
		{"varint 2 bytes, extra zero", append([]byte{0x82, 0x00}, 0x91, 0x06), []signalKind{signalPing}, nil, 0},
		{"trailing bytes in message", []byte{0x03, 0x91, 0x06, 0xc0}, nil, nil, 1},
		{"type is string", receive(mt.Str("11")), nil, nil, 1},
		{"type is nil", receive(mt.Nil()), nil, nil, 1},
		{"type is huge uint", receive(msgpack.Value{Kind: msgpack.Uint, Uint: 1 << 63}), nil, nil, 1},
		{"type is float", receive(msgpack.Value{Kind: msgpack.Float, Float: 11}), nil, nil, 1},
		{"type negative", receive(mt.Int(-1)), []signalKind{signalEvent}, []Event{EventSync}, 0},
		{"type 11 as uint64", mockserver.HubLengthPrefixed(append([]byte{0x95, 0x01, 0x80, 0xc0, 0xae}, append([]byte("ReceiveMessage"), 0x91, 0x81, 0xa4, 'T', 'y', 'p', 'e', 0xcf, 0, 0, 0, 0, 0, 0, 0, 11)...)), []signalKind{signalEvent}, []Event{EventLogout}, 0},
		{"message type is string", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Str("1")))), nil, nil, 1},
		{"message not array", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Map())), nil, nil, 1},
		{"empty array", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr())), nil, nil, 1},
		{"short invocation", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil()))), nil, nil, 1},
		{"target not string", mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Int(1), mt.Arr()))), nil, nil, 1},
		{"args not array", invocation("ReceiveMessage", mt.Map()), nil, nil, 1},
		{"args empty", invocation("ReceiveMessage", mt.Arr()), nil, nil, 1},
		{"arg not map", invocation("ReceiveMessage", mt.Arr(mt.Int(1))), nil, nil, 1},
		{"no Type key", invocation("ReceiveMessage", mt.Arr(mt.Map(mt.Str("Payload"), mt.Nil()))), nil, nil, 1},
		{"non string key first", invocation("ReceiveMessage", mt.Arr(mt.Map(mt.Int(1), mt.Nil(), mt.Str("Type"), mt.Int(11)))), nil, nil, 1},
		{"duplicate Type first wins", invocation("ReceiveMessage", mt.Arr(mt.Map(mt.Str("Type"), mt.Int(5), mt.Str("Type"), mt.Int(11)))), []signalKind{signalEvent}, []Event{EventSync}, 0},
		{"invalid utf8 target", mockserver.HubLengthPrefixed([]byte{0x95, 0x01, 0x80, 0xc0, 0xa2, 0xc3, 0x28, 0x90}), nil, nil, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, bad := parseFrame(tc.frame)
			wantKinds(t, got, bad, tc.kinds, tc.events, tc.bad)
		})
	}
}

func TestCloseReasonIsBounded(t *testing.T) {
	long := bytes.Repeat([]byte("é"), 1000)
	got, _ := parseFrame(mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(7), mt.Str(string(long))))))
	if len(got) != 1 || len(got[0].reason) > maxCloseReason {
		t.Fatalf("%+v", got)
	}
}

func TestVarintEdges(t *testing.T) {
	for _, size := range []int{1, 127, 128, 16383, 16384} {
		msg := mt.Append(nil, mt.Arr(mt.Int(99), mt.Bin(make([]byte, size))))
		framed := mockserver.HubLengthPrefixed(msg)
		_, n, ok := readVarint(framed)
		if !ok || n < 1 || n > 5 {
			t.Fatalf("size %d: n=%d ok=%v", size, n, ok)
		}
		got, bad := parseFrame(framed)
		if len(got) != 0 || bad != 0 {
			t.Fatalf("size %d: %+v bad=%d", size, got, bad)
		}
	}
	for n := 1; n <= 5; n++ {
		b := append(bytes.Repeat([]byte{0x80}, n-1), 0x00)
		if _, got, ok := readVarint(b); !ok || got != n {
			t.Fatalf("%d bytes: %d %v", n, got, ok)
		}
	}
	if _, _, ok := readVarint(append(bytes.Repeat([]byte{0x80}, 5), 0x00)); ok {
		t.Fatal("6 bytes accepted")
	}
}

func TestManyMessagesBounded(t *testing.T) {
	var frame []byte
	for i := 0; i < 5000; i++ {
		frame = append(frame, 0x02, 0x91, 0x06)
	}
	got, bad := parseFrame(frame)
	if len(got) != maxMessagesPerFrame || bad != 1 {
		t.Fatalf("%d signals, %d malformed", len(got), bad)
	}
}

func TestHostileFramesGiveNoEvent(t *testing.T) {
	valid := mockserver.HubFrame("u", 11)
	rng := rand.New(rand.NewSource(1))
	// Flip each byte of a valid frame to every value: the parser must not panic, and a changed byte must not
	// produce more than the signals that the message could carry.
	for i := range valid {
		for v := 0; v < 256; v++ {
			f := append([]byte(nil), valid...)
			f[i] = byte(v)
			parseFrame(f)
		}
	}
	for i := 0; i < 20000; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		for _, s := range func() []signal { s, _ := parseFrame(b); return s }() {
			if s.kind == signalEvent && len(b) < 8 {
				t.Fatalf("event from %x", b)
			}
		}
	}
	bombs := map[string][]byte{
		"nested arrays":  mockserver.HubLengthPrefixed(append(bytes.Repeat([]byte{0x91}, 5000), 0xc0)),
		"array 4GiB":     mockserver.HubLengthPrefixed([]byte{0xdd, 0xff, 0xff, 0xff, 0xff}),
		"map 4GiB":       mockserver.HubLengthPrefixed([]byte{0xdf, 0xff, 0xff, 0xff, 0xff}),
		"str 4GiB":       mockserver.HubLengthPrefixed([]byte{0xdb, 0xff, 0xff, 0xff, 0xff}),
		"bin 4GiB":       mockserver.HubLengthPrefixed([]byte{0xc6, 0xff, 0xff, 0xff, 0xff}),
		"ext 4GiB":       mockserver.HubLengthPrefixed([]byte{0xc9, 0xff, 0xff, 0xff, 0xff, 0x01}),
		"huge prefix":    {0xff, 0xff, 0xff, 0xff, 0x0f},
		"array in array": mockserver.HubLengthPrefixed(append([]byte{0x93, 0x01, 0x80, 0xc0, 0xae}, bytes.Repeat([]byte{0xdc, 0xff, 0xff}, 3)...)),
	}
	for name, f := range bombs {
		got, bad := parseFrame(f)
		if len(got) != 0 || bad == 0 {
			t.Fatalf("%s: %+v bad=%d", name, got, bad)
		}
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(mockserver.HubFrame("u", 11))
	f.Add(mockserver.HubFrame("u", 0))
	f.Add([]byte{0x02, 0x91, 0x06})
	f.Add(mockserver.HubLengthPrefixed(mt.Append(nil, mt.Arr(mt.Int(7), mt.Str("x")))))
	f.Add(append(mockserver.HubFrame("u", 5), mockserver.HubFrame("u", 11)...))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Fuzz(func(t *testing.T, in []byte) {
		a, b1 := parseFrame(in)
		c, b2 := parseFrame(in)
		if len(a) != len(c) || b1 != b2 {
			t.Fatal("not deterministic")
		}
		if len(a) > maxMessagesPerFrame {
			t.Fatal("too many signals")
		}
		for _, s := range a {
			if len(s.reason) > maxCloseReason {
				t.Fatal("reason too long")
			}
		}
	})
}
