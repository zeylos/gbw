package pinentry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/assuan"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

const marker = "MARKERSECRET-91c2"

type sizeReader struct {
	r     io.Reader
	mu    sync.Mutex
	sizes []int
}

func (s *sizeReader) Read(p []byte) (int, error) {
	s.mu.Lock()
	s.sizes = append(s.sizes, len(p))
	s.mu.Unlock()
	return s.r.Read(p)
}

// scriptedPeer is an in-process pinentry. It sends replies[0] as the greeting and replies[i] after command i.
type scriptedPeer struct {
	d     *dialogue
	reads *sizeReader
	wire  bytes.Buffer
	done  chan struct{}
}

func startPeer(t *testing.T, replies ...string) *scriptedPeer {
	t.Helper()
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	repR, repW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &scriptedPeer{done: make(chan struct{})}
	p.reads = &sizeReader{r: repR}
	p.d = &dialogue{w: cmdW, rd: assuan.NewReader(p.reads)}
	go func() {
		defer close(p.done)
		defer repW.Close()
		defer cmdR.Close()
		in := bufio.NewReader(cmdR)
		for i, rep := range replies {
			if i > 0 {
				line, err := in.ReadString('\n')
				p.wire.WriteString(line)
				if err != nil {
					return
				}
			}
			if _, err := repW.WriteString(rep); err != nil {
				return
			}
		}
		// The client sees EOF after the last scripted reply. The peer still records what the client sends.
		repW.Close()
		for {
			line, err := in.ReadString('\n')
			p.wire.WriteString(line)
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { cmdW.Close(); repR.Close() })
	return p
}

// finish closes the command pipe and returns the lines that the client sent.
func (p *scriptedPeer) finish() []string {
	_ = p.d.w.(io.Closer).Close()
	<-p.done
	lines := strings.SplitAfter(p.wire.String(), "\n")
	return lines[:len(lines)-1]
}

func pinString(t *testing.T, b *locked.Buffer) string {
	t.Helper()
	var s string
	if err := b.With(func(p []byte) error { s = string(p); return nil }); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDialogueHappyPath(t *testing.T) {
	p := startPeer(t, "OK Pleased to meet you\n", "OK\n", "OK\n", "OK\n", "S PROGRESS x\nD hunter2\nOK\n", "OK closing\n")
	pin, err := p.d.getPin(Request{Prompt: "Master Password", Desc: "Unlock <profile>"})
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Destroy()
	if got := pinString(t, pin); got != "hunter2" {
		t.Fatalf("pin %q", got)
	}
	p.d.bye()
	want := "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock <profile>\nGETPIN\nBYE\n"
	if got := strings.Join(p.finish(), ""); got != want {
		t.Fatalf("wire %q", got)
	}
	for _, n := range p.reads.sizes {
		if n != 1 {
			t.Fatalf("read request of %d bytes", n)
		}
	}
}

func TestDialogueSetError(t *testing.T) {
	p := startPeer(t, "OK\n", "OK\n", "OK\n", "OK\n", "OK\n", "D x\nOK\n")
	pin, err := p.d.getPin(Request{Title: "T", Prompt: "P", Desc: "D", Error: "bad password"})
	if err != nil {
		t.Fatal(err)
	}
	pin.Destroy()
	want := "SETTITLE T\nSETPROMPT P\nSETDESC D\nSETERROR bad password\nGETPIN\n"
	if got := strings.Join(p.finish(), ""); got != want {
		t.Fatalf("wire %q", got)
	}
}

func TestGetPinReplies(t *testing.T) {
	ok := []string{"OK\n", "OK\n", "OK\n"}
	greet := func(last string) []string { return append(append([]string{}, ok...), last) }
	tests := []struct {
		label   string
		replies []string
		pin     string
		err     error
		errType any
	}{
		{"secret", greet("D abc\nOK\n"), "abc", nil, nil},
		{"multi-line", greet("D abc\nD def\nOK\n"), "abcdef", nil, nil},
		{"escapes", greet("D a%25b%0Ac\nOK\n"), "a%b\nc", nil, nil},
		{"status and comment first", greet("# x\nS y z\nD abc\nOK\n"), "abc", nil, nil},
		{"crlf", greet("D abc\r\nOK\r\n"), "abc", nil, nil},
		{"empty OK", greet("OK\n"), "", ErrEmpty, nil},
		{"empty D", greet("D \nOK\n"), "", ErrEmpty, nil},
		{"extra OK before D", greet("OK\nD " + marker + "\nOK\n"), "", ErrEmpty, nil},
		{"cancel", greet("ERR 83886179 Operation cancelled <Pinentry>\n"), "", ErrCancelled, nil},
		{"other error", greet("ERR 83886360 General error <Pinentry>\n"), "", nil, &Error{}},
		{"error after data", greet("D " + marker + "\nERR 83886360 x\n"), "", nil, &Error{}},
		{"cancel after data", greet("D " + marker + "\nERR 83886179 x\n"), "", ErrCancelled, nil},
		{"inquire", greet("INQUIRE NEEDPIN\n"), "", ErrInquire, nil},
		{"unknown line", greet("HELLO " + marker + "\n"), "", assuan.ErrMalformed, nil},
		{"too long", greet("D " + strings.Repeat("a", 1100) + marker + "\n"), "", assuan.ErrLineTooLong, nil},
		{"EOF after data", greet("D " + marker + "\n"), "", ErrExited, nil},
		{"EOF after data without LF", greet("D " + marker), "", ErrExited, nil},
		{"EOF without reply", ok, "", ErrExited, nil},
		{"too long secret", greet(strings.Repeat("D "+strings.Repeat("a", 900)+"\n", 5) + "OK\n"), "", assuan.ErrSecretTooLong, nil},
	}
	for _, tc := range tests {
		p := startPeer(t, append([]string{"OK\n"}, tc.replies...)...)
		pin, err := p.d.getPin(Request{Prompt: "P", Desc: "D"})
		p.finish()
		switch {
		case tc.err == nil && tc.errType == nil:
			if err != nil {
				t.Errorf("%s: %v", tc.label, err)
				continue
			}
			if got := pinString(t, pin); got != tc.pin {
				t.Errorf("%s: pin %q", tc.label, got)
			}
			pin.Destroy()
		case tc.err != nil:
			if !errors.Is(err, tc.err) || pin != nil {
				t.Errorf("%s: err %v pin %v", tc.label, err, pin)
			}
		default:
			var e *Error
			if !errors.As(err, &e) || e.Code != 83886360 {
				t.Errorf("%s: err %v", tc.label, err)
			}
		}
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error holds payload: %v", tc.label, err)
		}
	}
}

func TestGetPinInquireSendsCancel(t *testing.T) {
	p := startPeer(t, "OK\n", "OK\n", "OK\n", "OK\n", "INQUIRE NEEDPIN\n")
	if _, err := p.d.getPin(Request{}); !errors.Is(err, ErrInquire) {
		t.Fatal(err)
	}
	lines := p.finish()
	if lines[len(lines)-1] != "CAN\n" {
		t.Fatalf("lines %q", lines)
	}
}

func TestSecretLimitAtDialogue(t *testing.T) {
	for _, tc := range []struct {
		n  int
		ok bool
	}{{4096, true}, {4097, false}} {
		var sb strings.Builder
		for left := tc.n; left > 0; left -= 900 {
			sb.WriteString("D " + strings.Repeat("a", min(left, 900)) + "\n")
		}
		sb.WriteString("OK\n")
		p := startPeer(t, "OK\n", "OK\n", "OK\n", "OK\n", sb.String())
		pin, err := p.d.getPin(Request{})
		p.finish()
		if tc.ok && (err != nil || pin.Len() != tc.n) {
			t.Errorf("%d: %v", tc.n, err)
		}
		if !tc.ok && !errors.Is(err, assuan.ErrSecretTooLong) {
			t.Errorf("%d: %v", tc.n, err)
		}
		pin.Destroy()
	}
}

func TestSpoofedRepliesNeverGivePin(t *testing.T) {
	// replies[i] answers command i. Each case sends a D line (the "PIN") at a step that is not GETPIN.
	spoof := "D " + marker + "\nOK\n"
	tests := []struct {
		label   string
		replies []string
	}{
		{"at greeting", []string{"OK\n" + spoof}},
		{"after SETTITLE", []string{"OK\n", spoof}},
		{"after SETPROMPT", []string{"OK\n", "OK\n", spoof}},
		{"after SETDESC", []string{"OK\n", "OK\n", "OK\n", spoof}},
		{"D as greeting", []string{spoof}},
		{"two OK at greeting", []string{"OK\nOK\nOK\n" + spoof}},
	}
	for _, tc := range tests {
		p := startPeer(t, tc.replies...)
		pin, err := p.d.getPin(Request{})
		wire := p.finish()
		if pin != nil || err == nil {
			t.Errorf("%s: pin %v err %v", tc.label, pin, err)
			continue
		}
		if !errors.Is(err, ErrUnexpected) && !errors.Is(err, ErrExited) {
			t.Errorf("%s: %v", tc.label, err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error holds payload", tc.label)
		}
		for _, l := range wire {
			if strings.HasPrefix(l, "GETPIN") {
				t.Errorf("%s: GETPIN sent too early", tc.label)
			}
		}
		p.reads.mu.Lock()
		n := len(p.reads.sizes)
		p.reads.mu.Unlock()
		if n > 40 {
			t.Errorf("%s: %d reads: the client read past the unexpected line", tc.label, n)
		}
	}
}

func TestSetCommandErrors(t *testing.T) {
	for i, name := range []string{"SETTITLE", "SETPROMPT", "SETDESC", "SETERROR"} {
		replies := []string{"OK\n", "OK\n", "OK\n", "OK\n", "OK\n"}[:i+1]
		replies = append(replies, "ERR 83886360 refused\n")
		p := startPeer(t, replies...)
		_, err := p.d.getPin(Request{Error: "e"})
		wire := strings.Join(p.finish(), "")
		var e *Error
		if !errors.As(err, &e) || e.Text != "refused" {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(wire, "GETPIN") {
			t.Errorf("%s: GETPIN after an error", name)
		}
	}
}

func TestEOFAtEachStep(t *testing.T) {
	full := []string{"OK\n", "OK\n", "OK\n", "OK\n", "OK\n", "D x\nOK\n"}
	for n := 0; n < len(full)-1; n++ {
		p := startPeer(t, full[:n]...)
		pin, err := p.d.getPin(Request{Error: "e"})
		p.finish()
		if pin != nil || !errors.Is(err, ErrExited) {
			t.Errorf("after %d replies: %v", n, err)
		}
	}
	for n := range 3 {
		p := startPeer(t, full[:n]...)
		_, err := p.d.confirm(Request{})
		p.finish()
		if !errors.Is(err, ErrExited) {
			t.Errorf("confirm after %d replies: %v", n, err)
		}
	}
}

func TestConfirm(t *testing.T) {
	pre := []string{"OK\n", "OK\n", "OK\n", "OK\n"}
	tests := []struct {
		label string
		last  string
		want  bool
		err   bool
	}{
		{"yes", "OK\n", true, false},
		{"cancelled", "ERR 83886179 Operation cancelled <Pinentry>\n", false, false},
		{"not confirmed", "ERR 83886194 Not confirmed <Pinentry>\n", false, false},
		{"other error", "ERR 83886360 General error\n", false, true},
		{"data", "D " + marker + "\nOK\n", false, true},
		{"inquire", "INQUIRE X\n", false, true},
	}
	for _, tc := range tests {
		p := startPeer(t, append(append([]string{}, pre...), tc.last)...)
		got, err := p.d.confirm(Request{Prompt: "p", Desc: "d"})
		wire := strings.Join(p.finish(), "")
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("%s: %v %v", tc.label, got, err)
		}
		if !strings.Contains(wire, "CONFIRM\n") {
			t.Errorf("%s: no CONFIRM in %q", tc.label, wire)
		}
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error holds payload", tc.label)
		}
	}
}

func TestStatusFlood(t *testing.T) {
	p := startPeer(t, "OK\n", "OK\n", "OK\n", "OK\n", strings.Repeat("S x\n", maxSkipped+5))
	if _, err := p.d.getPin(Request{}); !errors.Is(err, ErrUnexpected) {
		t.Fatalf("got %v", err)
	}
	p.finish()
}

func TestErrorText(t *testing.T) {
	p := startPeer(t, "OK\n", "ERR 83886360 bad \xff\x1b[31m text\n")
	_, err := p.d.getPin(Request{})
	p.finish()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatal(err)
	}
	if !utf8.ValidString(err.Error()) || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("unsafe %q", err.Error())
	}
	if (&Error{Code: 7}).Error() == "" {
		t.Fatal("empty message")
	}
}

type injection struct{ label, text string }

var injections = []injection{
	{"plain", "Master Password"},
	{"lf", "a\nb"},
	{"cr", "a\rb"},
	{"crlf", "a\r\nb"},
	{"percent", "100% sure"},
	{"escaped lf", "%0A"},
	{"getpin", "\nGETPIN\n"},
	{"setdesc", "\nSETDESC pwned"},
	{"nul", "a\x00b"},
	{"escape sequence", "\x1b[2J\x1b]0;title\x07"},
	{"invalid utf8", "a\xff\xfe\xc0\xaf"},
	{"bye", "x\nBYE\n"},
	{"1 MiB", strings.Repeat("A\n%", 350*1024)},
	{"1 MiB plain", strings.Repeat("a", 1<<20)},
	{"leading and trailing space", "  x  "},
}

func checkInjection(t *testing.T, label, in, got string) {
	t.Helper()
	// The fake logs in JSON, which turns each invalid UTF-8 byte into U+FFFD.
	b, _ := json.Marshal(in)
	_ = json.Unmarshal(b, &in)
	if got == in {
		return
	}
	prefix, ok := strings.CutSuffix(got, "...")
	if !ok || !strings.HasPrefix(in, prefix) {
		t.Errorf("%s: got %.60q, want %.60q", label, got, in)
	}
	if len(assuan.Escape(in)) <= 900 {
		t.Errorf("%s: short text was cut", label)
	}
}

func TestInjectionWithFakePinentry(t *testing.T) {
	for _, field := range []string{"Title", "Prompt", "Desc", "Error"} {
		for _, inj := range injections {
			dir := t.TempDir()
			script := filepath.Join(dir, "script.json")
			err := fakepinentry.WriteScriptFile(script, fakepinentry.Script{
				Strict: true,
				Rules:  []fakepinentry.Rule{{Responses: []string{"ok-pin"}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			req := Request{Title: "t", Prompt: "p", Desc: "d", Error: "e"}
			switch field {
			case "Title":
				req.Title = inj.text
			case "Prompt":
				req.Prompt = inj.text
			case "Desc":
				req.Desc = inj.text
			case "Error":
				req.Error = inj.text
			}
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			served := make(chan error, 1)
			go func() {
				e := fakepinentry.Serve(inR, outW, script)
				outW.Close()
				inR.Close()
				served <- e
			}()
			var wire bytes.Buffer
			d := &dialogue{w: io.MultiWriter(inW, &wire), rd: assuan.NewReader(outR)}
			pin, err := d.getPin(req)
			if err != nil {
				t.Fatalf("%s/%s: %v", field, inj.label, err)
			}
			if pinString(t, pin) != "ok-pin" {
				t.Errorf("%s/%s: wrong pin", field, inj.label)
			}
			pin.Destroy()
			d.bye()
			inW.Close()
			if err := <-served; err != nil {
				t.Fatal(err)
			}
			lines := strings.SplitAfter(wire.String(), "\n")
			lines = lines[:len(lines)-1]
			if len(lines) != 6 {
				t.Errorf("%s/%s: %d lines on the wire", field, inj.label, len(lines))
			}
			for _, l := range lines {
				if len(l) > assuan.MaxLine || strings.Count(l, "\n") != 1 || strings.Contains(l, "\r") {
					t.Errorf("%s/%s: bad line %.40q", field, inj.label, l)
				}
			}
			log, err := fakepinentry.ReadLog(script)
			if err != nil || len(log) != 1 {
				t.Fatalf("%s/%s: log %v %v", field, inj.label, log, err)
			}
			e := log[0]
			want := []string{"SETTITLE", "SETPROMPT", "SETDESC", "SETERROR", "GETPIN"}
			if strings.Join(e.Commands, " ") != strings.Join(want, " ") {
				t.Errorf("%s/%s: commands %v", field, inj.label, e.Commands)
			}
			for name, pair := range map[string][2]string{
				"Title": {req.Title, e.Title}, "Prompt": {req.Prompt, e.Prompt}, "Desc": {req.Desc, e.Desc}, "Error": {req.Error, e.Error},
			} {
				checkInjection(t, field+"/"+inj.label+"/"+name, pair[0], pair[1])
			}
		}
	}
}

func TestOversizedTextStaysOneLine(t *testing.T) {
	p := startPeer(t, "OK\n", "OK\n", "OK\n", "OK\n", "OK\n")
	_, _ = p.d.getPin(Request{Prompt: strings.Repeat("\n", 1<<20), Desc: strings.Repeat("%", 1<<20)})
	for _, l := range p.finish() {
		if len(l) > assuan.MaxLine {
			t.Fatalf("line of %d bytes", len(l))
		}
	}
}

func TestValidLocale(t *testing.T) {
	for _, v := range []string{"C", "C.UTF-8", "fr_FR.UTF-8", "sr_RS@latin", "en-US", strings.Repeat("a", 64)} {
		if !validLocale(v) {
			t.Errorf("refused %q", v)
		}
	}
	for _, v := range []string{"", "a b", "a\nb", "a\rb", "a\x00b", "100%", "a/b", "../x", "é", "a=b", strings.Repeat("a", 65)} {
		if validLocale(v) {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestUTF8Locale(t *testing.T) {
	for v, want := range map[string]bool{
		"fr_FR.UTF-8": true, "C.UTF-8": true, "en_US.utf8": true, "de_DE.UTF-8@euro": true, "C.Utf8": true,
		"C": false, "POSIX": false, "fr_FR": false, "fr_FR.ISO-8859-1": false, "en_US.ISO-8859-15@euro": false, "": false,
		"fr_FR@UTF-8": false, "fr_FR.UTF-80": false,
	} {
		if got := utf8Locale(v); got != want {
			t.Errorf("%q: got %v", v, got)
		}
	}
}

func TestLocaleOptionPosition(t *testing.T) {
	tests := []struct {
		label  string
		locale string
		want   string
	}{
		{"set", "fr_FR.UTF-8", "OPTION lc-ctype=fr_FR.UTF-8\nSETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"empty", "", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"utf8 lower", "en_US.utf8", "OPTION lc-ctype=en_US.utf8\nSETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"utf8 modifier", "de_DE.UTF-8@euro", "OPTION lc-ctype=de_DE.UTF-8@euro\nSETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"c utf8", "C.UTF-8", "OPTION lc-ctype=C.UTF-8\nSETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"C", "C", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"POSIX", "POSIX", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"no codeset", "fr_FR", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"latin1", "fr_FR.ISO-8859-1", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"latin9 modifier", "en_US.ISO-8859-15@euro", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
		{"invalid", "a b", "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nGETPIN\nBYE\n"},
	}
	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			replies := []string{"OK hello\n"}
			if strings.HasPrefix(tc.want, "OPTION") {
				replies = append(replies, "OK\n")
			}
			replies = append(replies, "OK\n", "OK\n", "OK\n", "D 1234\nOK\n", "OK closing\n")
			p := startPeer(t, replies...)
			pin, err := p.d.getPin(Request{Prompt: "Master Password", Desc: "Unlock", Env: map[string]string{LocaleKey: tc.locale}})
			if err != nil {
				t.Fatal(err)
			}
			pin.Destroy()
			p.d.bye()
			if got := strings.Join(p.finish(), ""); got != tc.want {
				t.Fatalf("wire %q", got)
			}
		})
	}
}

func TestLocaleOptionRefused(t *testing.T) {
	p := startPeer(t, "OK hello\n", "ERR 83886360 unknown locale\n", "OK\n", "OK\n", "OK\n", "D 1234\nOK\n", "OK closing\n")
	pin, err := p.d.getPin(Request{Prompt: "PIN", Desc: "Key", Env: map[string]string{LocaleKey: "xx_XX.UTF-8"}})
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Destroy()
	if got := pinString(t, pin); got != "1234" {
		t.Fatalf("pin %q", got)
	}
}

func TestLocaleOptionConfirm(t *testing.T) {
	p := startPeer(t, "OK hello\n", "OK\n", "OK\n", "OK\n", "OK\n", "OK\n", "OK closing\n")
	ok, err := p.d.confirm(Request{Prompt: "Sure?", Desc: "d", Env: map[string]string{LocaleKey: "C.UTF-8"}})
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	p.d.bye()
	if got := strings.Join(p.finish(), ""); !strings.HasPrefix(got, "OPTION lc-ctype=C.UTF-8\nSETTITLE") {
		t.Fatalf("wire %q", got)
	}
}
