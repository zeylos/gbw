package ctaphid

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ctaphid/ctaphidtest"
)

const testCID = 0x01020304

func init() {
	packetTimeout = 60 * time.Millisecond
	busyBackoff = time.Millisecond
	cancelDrain = 100 * time.Millisecond
}

func scripted(exhausted error, reports ...[]byte) (*Channel, *ctaphidtest.Script) {
	s := ctaphidtest.NewScript(exhausted, reports...)
	return &Channel{dev: s, cid: testCID, caps: capCBOR}, s
}

func frames(cid uint32, cmd byte, data []byte) [][]byte { return ctaphidtest.Frame(cid, cmd, data) }

func cat(parts ...[][]byte) [][]byte {
	var out [][]byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}

func ctx1s(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func echoAuthenticator() *ctaphidtest.Authenticator {
	a := ctaphidtest.NewAuthenticator(capCBOR)
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) { a.Reply(cid, cmd, p) }
	return a
}

func TestOpenAndEchoAllSizes(t *testing.T) {
	a := echoAuthenticator()
	ch, err := Open(ctx1s(t), a)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.SupportsCBOR() || !ch.SupportsMsg() || ch.cid != 0x01000001 || ch.ProtocolVersion() != 2 {
		t.Fatalf("channel %+v", ch)
	}
	for _, n := range []int{0, 1, 57, 58, 116, 117, 7609} {
		got, err := ch.CBOR(ctx1s(t), payload(n), nil)
		if err != nil || !bytes.Equal(got, payload(n)) {
			t.Fatalf("size %d: err %v, len %d", n, err, len(got))
		}
	}
	if _, err := ch.CBOR(ctx1s(t), payload(7610), nil); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("7610: %v", err)
	}
	for _, m := range a.Received() {
		if m.Cmd == cmdCBOR && m.CID != ch.cid {
			t.Fatal("wrong cid on the wire")
		}
	}
}

func TestRequestFramingOnWire(t *testing.T) {
	ch, s := scripted(io.EOF, frames(testCID, cmdCBOR, nil)...)
	data := payload(120)
	if _, err := ch.CBOR(ctx1s(t), data, nil); err != nil {
		t.Fatal(err)
	}
	want := frames(testCID, cmdCBOR, data)
	got := s.Written()
	if len(got) != len(want) {
		t.Fatalf("%d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("packet %d differs", i)
		}
	}
}

func TestCapabilities(t *testing.T) {
	a := ctaphidtest.NewAuthenticator(capNMsg)
	ch, err := Open(ctx1s(t), a)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SupportsCBOR() || ch.SupportsMsg() {
		t.Fatal("capabilities")
	}
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrNotSupported) {
		t.Fatal(err)
	}
	if _, err := ch.Msg(ctx1s(t), nil); !errors.Is(err, ErrNotSupported) {
		t.Fatal(err)
	}
}

func TestReadSizes(t *testing.T) {
	for _, n := range []int{0, 1, 57, 58, 116, 117, 7609} {
		ch, _ := scripted(io.EOF, frames(testCID, cmdCBOR, payload(n))...)
		got, err := ch.CBOR(ctx1s(t), []byte{1}, nil)
		if err != nil || !bytes.Equal(got, payload(n)) {
			t.Fatalf("size %d: %v", n, err)
		}
	}
}

func TestWrongCIDInterleaved(t *testing.T) {
	data := payload(200)
	f := frames(testCID, cmdCBOR, data)
	other := frames(0x0A0B0C0D, cmdCBOR, payload(100))
	reports := cat(other[:1], f[:1], other[1:], f[1:2], other[:1], f[2:])
	ch, _ := scripted(io.EOF, reports...)
	got, err := ch.CBOR(ctx1s(t), nil, nil)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
}

func TestKeepalives(t *testing.T) {
	f := frames(testCID, cmdCBOR, []byte{9, 9})
	reports := cat(frames(testCID, cmdKeepalive, []byte{1}), frames(testCID, cmdKeepalive, []byte{2}),
		frames(testCID, cmdKeepalive, []byte{2}), f)
	ch, _ := scripted(io.EOF, reports...)
	var seen []byte
	got, err := ch.CBOR(ctx1s(t), nil, func(s byte) { seen = append(seen, s) })
	if err != nil || !bytes.Equal(got, []byte{9, 9}) || !bytes.Equal(seen, []byte{1, 2, 2}) {
		t.Fatalf("%v %v %v", err, got, seen)
	}
	ch, _ = scripted(io.EOF, reports...)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestKeepaliveBadLength(t *testing.T) {
	ch, _ := scripted(io.EOF, frames(testCID, cmdKeepalive, []byte{1, 2})...)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
}

func TestErrorPackets(t *testing.T) {
	codes := []byte{CodeInvalidCmd, CodeInvalidPar, CodeInvalidLen, CodeInvalidSeq, CodeMsgTimeout, CodeLockRequired,
		CodeInvalidChannel, CodeOther, 0x55}
	for _, c := range codes {
		ch, _ := scripted(io.EOF, frames(testCID, cmdError, []byte{c})...)
		_, err := ch.CBOR(ctx1s(t), nil, nil)
		var e *Error
		if !errors.As(err, &e) || e.Code != c || e.Error() == "" {
			t.Fatalf("code %#x: %v", c, err)
		}
		if errors.Is(err, ErrChannelBusy) {
			t.Fatal("matched busy")
		}
	}
	ch, _ := scripted(io.EOF, frames(testCID, cmdError, []byte{1, 2})...)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
}

func TestBusyRetry(t *testing.T) {
	a := ctaphidtest.NewAuthenticator(capCBOR)
	n := 0
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) {
		if n++; n <= 3 {
			a.Error(cid, CodeChannelBusy)
			return
		}
		a.Reply(cid, cmd, []byte("ok"))
	}
	ch, err := Open(ctx1s(t), a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ch.CBOR(ctx1s(t), []byte{1}, nil)
	if err != nil || string(got) != "ok" || n != 4 {
		t.Fatalf("%v %q %d", err, got, n)
	}
	n = -100
	if _, err := ch.CBOR(ctx1s(t), []byte{1}, nil); !errors.Is(err, ErrChannelBusy) {
		t.Fatalf("always busy: %v", err)
	}
	if want := busyRetries + 1; n != -100+want {
		t.Fatalf("attempts %d", n+100)
	}
}

func TestWrongSequence(t *testing.T) {
	f := frames(testCID, cmdCBOR, payload(200))
	for name, mod := range map[string][][]byte{
		"skip":         {f[0], f[2], f[3]},
		"duplicate":    {f[0], f[1], f[1], f[2], f[3]},
		"start 1":      {f[0], f[2]},
		"init in cont": {f[0], f[0], f[2]},
	} {
		ch, _ := scripted(io.EOF, mod...)
		if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ch, _ := scripted(io.EOF, f[1])
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("stray continuation: %v", err)
	}
}

func TestTruncatedTransactionTimesOut(t *testing.T) {
	f := frames(testCID, cmdCBOR, payload(200))
	ch, _ := scripted(nil, f[:2]...)
	start := time.Now()
	_, err := ch.CBOR(ctx1s(t), nil, nil)
	if !errors.Is(err, ErrTimeout) || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestBCNTMismatch(t *testing.T) {
	// Declared 100 bytes, only the first packet arrives.
	first := frames(testCID, cmdCBOR, payload(100))[0]
	ch, _ := scripted(nil, first)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	// Declared 10 bytes in a packet that carries 57 bytes: the extra bytes are padding.
	p := frames(testCID, cmdCBOR, payload(57))[0]
	binary.BigEndian.PutUint16(p[5:], 10)
	ch, _ = scripted(io.EOF, p)
	got, err := ch.CBOR(ctx1s(t), nil, nil)
	if err != nil || !bytes.Equal(got, payload(57)[:10]) {
		t.Fatal(err, got)
	}
}

func TestBCNTTooLarge(t *testing.T) {
	for _, n := range []int{7610, 0xFFFF} {
		p := frames(testCID, cmdCBOR, nil)[0]
		binary.BigEndian.PutUint16(p[5:], uint16(n))
		ch, _ := scripted(io.EOF, p)
		if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%d: %v", n, err)
		}
	}
}

func TestUnexpectedCommand(t *testing.T) {
	ch, _ := scripted(io.EOF, frames(testCID, cmdMsg, nil)...)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
}

func TestBadReportLengths(t *testing.T) {
	good := frames(testCID, cmdCBOR, nil)[0]
	for _, n := range []int{0, 1, 63, 65, 128} {
		r := make([]byte, n)
		copy(r, good)
		ch, _ := scripted(io.EOF, r)
		if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
			t.Fatalf("len %d: %v", n, err)
		}
	}
}

func TestForeignFlood(t *testing.T) {
	var reports [][]byte
	other := frames(0x99, cmdKeepalive, []byte{1})[0]
	for i := 0; i < foreignPerSecond+5; i++ {
		reports = append(reports, other)
	}
	reports = append(reports, frames(testCID, cmdCBOR, nil)...)
	ch, _ := scripted(io.EOF, reports...)
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
}

// Another FIDO client on the same key makes keepalives on its own channel for as long as it waits.
func TestForeignKeepalivesBelowTheRateAreTolerated(t *testing.T) {
	var reports [][]byte
	for i := 0; i < 1001; i++ {
		reports = append(reports, frames(0x0A0B0C0D, cmdKeepalive, []byte{2})...)
	}
	reports = append(reports, frames(testCID, cmdCBOR, []byte{0})...)
	ch, _ := scripted(nil, reports...)
	got, err := ch.CBOR(ctx1s(t), []byte{4}, nil)
	if err != nil || !bytes.Equal(got, []byte{0}) {
		t.Fatalf("%v %x", err, got)
	}
}

func TestWriteError(t *testing.T) {
	ch, s := scripted(io.EOF)
	s.WriteErr = io.ErrClosedPipe
	if _, err := ch.CBOR(ctx1s(t), nil, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestOpenNonceMismatch(t *testing.T) {
	s := ctaphidtest.NewScript(nil)
	resp := func(nonce []byte, cid uint32) [][]byte {
		d := append(append([]byte(nil), nonce...), binary.BigEndian.AppendUint32(nil, cid)...)
		return frames(broadcastCID, cmdInit, append(d, 2, 1, 0, 0, capCBOR))
	}
	for i := 0; i < maxNonceMiss; i++ {
		s.Push(resp(bytes.Repeat([]byte{byte(i + 1)}, 8), 5)...)
	}
	if _, err := Open(ctx1s(t), s); !errors.Is(err, ErrNonceMismatch) {
		t.Fatal(err)
	}
}

func TestOpenIgnoresOneForeignNonce(t *testing.T) {
	// The real nonce is random: use the fake and insert a foreign INIT response before its answer.
	a := ctaphidtest.NewAuthenticator(capCBOR)
	a.Raw(frames(broadcastCID, cmdInit, append(bytes.Repeat([]byte{7}, 8), 0, 0, 0, 9, 2, 1, 0, 0, capCBOR))...)
	if _, err := Open(ctx1s(t), a); err != nil {
		t.Fatal(err)
	}
}

func TestOpenBadResponses(t *testing.T) {
	// Capture the nonce through a handler-less fake: answer in the write path.
	for name, tc := range map[string]struct {
		cid    uint32
		length int
	}{"cid zero": {0, 17}, "cid broadcast": {broadcastCID, 17}, "short": {5, 16}, "long": {5, 18}} {
		d := &initDevice{cid: tc.cid, length: tc.length}
		if _, err := Open(ctx1s(t), d); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// initDevice answers INIT with a chosen cid and length and a correct nonce.
type initDevice struct {
	ctaphidtest.Script
	cid    uint32
	length int
}

func (d *initDevice) WriteReport(p []byte) error {
	data := append(append([]byte(nil), p[7:15]...), binary.BigEndian.AppendUint32(nil, d.cid)...)
	data = append(data, 2, 1, 0, 0, capCBOR, 0)
	d.Push(frames(broadcastCID, cmdInit, data[:d.length])...)
	return nil
}

func TestCancelOnContext(t *testing.T) {
	a := ctaphidtest.NewAuthenticator(capCBOR)
	a.Handler = func(a *ctaphidtest.Authenticator, cid uint32, cmd byte, p []byte) {
		a.Keepalive(cid, KeepaliveUPNeeded)
	}
	a.OnCancel = func(a *ctaphidtest.Authenticator, cid uint32) { a.Reply(cid, cmdCBOR, []byte{0x2D}) }
	ch, err := Open(ctx1s(t), a)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start := time.Now()
	_, err = ch.CBOR(ctx, []byte{1}, nil)
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	var cancels int
	for _, m := range a.Received() {
		if m.Cmd == cmdCancel && m.CID == ch.cid {
			cancels++
		}
	}
	if cancels != 1 {
		t.Fatalf("%d cancel messages", cancels)
	}
}

func TestCancelOnContextSilentDevice(t *testing.T) {
	ch, s := scripted(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := ch.CBOR(ctx, []byte{1}, nil)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal(err, time.Since(start))
	}
	w := s.Written()
	if last := w[len(w)-1]; last[4] != cmdCancel|0x80 {
		t.Fatal("no CANCEL")
	}
	if d := time.Since(start); d >= 20*time.Millisecond+cancelDrain-20*time.Millisecond {
		t.Fatalf("a deadline must not wait for the drain: %v", d)
	}
}

func TestMsgContextNoCancel(t *testing.T) {
	ch, s := scripted(nil)
	ch.caps = 0
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := ch.Msg(ctx, []byte{0, 3, 0, 0}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	for _, w := range s.Written() {
		if w[4] == cmdCancel|0x80 {
			t.Fatal("CANCEL sent for MSG")
		}
	}
}

func TestCancelMethod(t *testing.T) {
	ch, s := scripted(nil)
	if err := ch.Cancel(); err != nil {
		t.Fatal(err)
	}
	w := s.Written()
	if len(w) != 1 || binary.BigEndian.Uint32(w[0]) != testCID || w[0][4] != 0x91 || w[0][5] != 0 || w[0][6] != 0 {
		t.Fatal("bad CANCEL packet")
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		ch, _ := scripted(nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		_, _ = ch.CBOR(ctx, nil, nil)
		cancel()
	}
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines %d -> %d", before, after)
	}
}

func TestErrorStrings(t *testing.T) {
	for _, c := range []byte{1, 2, 3, 4, 5, 6, 0x0A, 0x0B, 0x7F, 0x44} {
		if (&Error{Code: c}).Error() == "" {
			t.Fatal("empty")
		}
	}
	if fmt.Sprint(&ErrPermission{Path: "/dev/hidraw0"}) == "" {
		t.Fatal("empty")
	}
}

func FuzzChannelRead(f *testing.F) {
	for _, n := range []int{0, 5, 57, 58, 200, 7609} {
		var b []byte
		for _, r := range frames(testCID, cmdCBOR, payload(n)) {
			b = append(b, r...)
		}
		f.Add(b)
	}
	f.Add(append(frames(testCID, cmdKeepalive, []byte{2})[0], frames(testCID, cmdError, []byte{6})[0]...))
	f.Add(bytes.Repeat([]byte{0xFF}, 300))
	f.Fuzz(func(t *testing.T, stream []byte) {
		var reports [][]byte
		for len(stream) > 0 {
			n := min(ReportSize, len(stream))
			reports = append(reports, stream[:n])
			stream = stream[n:]
		}
		s := ctaphidtest.NewScript(io.EOF, reports...)
		ch := &Channel{dev: s, cid: testCID, caps: capCBOR}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		got, err := ch.CBOR(ctx, []byte{1}, func(byte) {})
		if err == nil && len(got) > MaxMessageSize {
			t.Fatalf("message of %d bytes", len(got))
		}
		if err != nil && got != nil {
			t.Fatal("data with error")
		}
	})
}
