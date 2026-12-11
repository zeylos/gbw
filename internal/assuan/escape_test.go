package assuan

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEscape(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"plain text", "plain text"},
		{"100%", "100%25"},
		{"a\nb", "a%0Ab"},
		{"a\rb", "a%0Db"},
		{"a\r\nb", "a%0D%0Ab"},
		{"%0A", "%250A"},
		{"\nGETPIN\n", "%0AGETPIN%0A"},
		{"\nSETDESC pwned", "%0ASETDESC pwned"},
		{"\x00", "%00"},
		{"\x1b[2J", "%1B[2J"},
		{"\x7f", "%7F"},
		{"\xff\xfe", "\xff\xfe"},
		{"héllo 世", "héllo 世"},
	}
	for _, tc := range tests {
		got := Escape(tc.in)
		if got != tc.want {
			t.Errorf("Escape(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if Unescape(got) != tc.in {
			t.Errorf("Unescape(Escape(%q)) = %q", tc.in, Unescape(got))
		}
	}
}

func TestUnescape(t *testing.T) {
	tests := []struct{ in, want string }{
		{"foo%25bar", "foo%bar"},
		{"foo%0abar", "foo\nbar"},
		{"foo%0Abar", "foo\nbar"},
		{"foo%0Gbar", "foo%0Gbar"},
		{"foo%0", "foo%0"},
		{"foo%", "foo%"},
		{"%25", "%"},
		{"%2525", "%25"},
		{"%%25", "%%"},
		{"%", "%"},
	}
	for _, tc := range tests {
		if got := Unescape(tc.in); got != tc.want {
			t.Errorf("Unescape(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func FuzzEscape(f *testing.F) {
	for _, s := range []string{"", "a", "%", "%0A", "\r\n", "\x00\x1b", "\xff", "hé", strings.Repeat("\n", 400)} {
		f.Add(s, "SETDESC")
	}
	f.Fuzz(func(t *testing.T, arg, name string) {
		e := Escape(arg)
		if strings.ContainsAny(e, "\r\n\x00") {
			t.Fatalf("Escape(%q) holds a line break or NUL", arg)
		}
		if Unescape(e) != arg {
			t.Fatalf("round trip failed for %q", arg)
		}
		var buf bytes.Buffer
		err := WriteCommand(&buf, name, arg)
		if err != nil {
			if buf.Len() != 0 {
				t.Fatalf("error with output: %v", err)
			}
			return
		}
		line := buf.String()
		if len(line) > MaxLine || strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") || strings.Contains(line, "\r") {
			t.Fatalf("bad line %q", line)
		}
		gotName, gotArg, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if gotName != name {
			t.Fatalf("name %q, want %q", gotName, name)
		}
		got := Unescape(gotArg)
		if got == arg {
			return
		}
		prefix, ok := strings.CutSuffix(got, "...")
		if !ok || !strings.HasPrefix(arg, prefix) {
			t.Fatalf("%q is not a truncation of %q", got, arg)
		}
		if utf8.ValidString(arg) && !utf8.ValidString(prefix) {
			t.Fatalf("cut inside a rune: %q", prefix)
		}
	})
}

func TestWriteCommand(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCommand(&b, "SETDESC", "a\nb%"); err != nil {
		t.Fatal(err)
	}
	if b.String() != "SETDESC a%0Ab%25\n" {
		t.Fatalf("got %q", b.String())
	}
	b.Reset()
	if err := WriteCommand(&b, "GETPIN", ""); err != nil || b.String() != "GETPIN\n" {
		t.Fatalf("got %q, %v", b.String(), err)
	}
	for _, name := range []string{"", "get", "GET PIN", "GET\n", "GETPIN1", "GÉT", "SETDESC\nGETPIN"} {
		b.Reset()
		if err := WriteCommand(&b, name, "x"); !errors.Is(err, ErrBadCommand) || b.Len() != 0 {
			t.Errorf("name %q: err %v, output %q", name, err, b.String())
		}
	}
	if err := WriteCommand(&b, "SET_X", "x"); err != nil {
		t.Fatal(err)
	}
}

func TestWriteCommandTruncation(t *testing.T) {
	const name = "SETDESC"
	budget := MaxLine - len(name) - 2
	tests := []struct {
		label string
		arg   string
		cut   bool
	}{
		{"exact fit", strings.Repeat("a", budget), false},
		{"one over", strings.Repeat("a", budget+1), true},
		{"escapes at the edge", strings.Repeat("a", budget-2) + "\n", true},
		{"escapes fill", strings.Repeat("\n", 1000), true},
		{"percent", strings.Repeat("%", 400), true},
		{"multibyte", strings.Repeat("é", 1000), true},
		{"three byte runes", strings.Repeat("世", 1000), true},
		{"invalid utf8", strings.Repeat("\xff", 2000), true},
		{"1 MiB", strings.Repeat("x\n", 512*1024), true},
		{"1 MiB text", strings.Repeat("a", 1<<20), true},
	}
	for _, tc := range tests {
		var b bytes.Buffer
		if err := WriteCommand(&b, name, tc.arg); err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		line := b.String()
		if len(line) > MaxLine {
			t.Errorf("%s: line has %d bytes", tc.label, len(line))
		}
		if strings.Count(line, "\n") != 1 {
			t.Errorf("%s: wrong line count", tc.label)
		}
		got := Unescape(strings.TrimSuffix(strings.TrimPrefix(line, name+" "), "\n"))
		if !tc.cut {
			if got != tc.arg {
				t.Errorf("%s: changed", tc.label)
			}
			continue
		}
		prefix, ok := strings.CutSuffix(got, "...")
		if !ok || !strings.HasPrefix(tc.arg, prefix) {
			t.Errorf("%s: not a truncation", tc.label)
		}
		if utf8.ValidString(tc.arg) && !utf8.ValidString(prefix) {
			t.Errorf("%s: cut inside a rune", tc.label)
		}
		// The cut is maximal: one more unit does not fit.
		if len(line) < MaxLine-12 {
			t.Errorf("%s: line has only %d bytes", tc.label, len(line))
		}
	}
}

func TestWriteCommandNoRoomForText(t *testing.T) {
	var b bytes.Buffer
	name := strings.Repeat("A", MaxLine-3)
	if err := WriteCommand(&b, name, "text"); !errors.Is(err, ErrLineTooLong) || b.Len() != 0 {
		t.Fatalf("err %v, output %d bytes", err, b.Len())
	}
	if err := WriteCommand(&b, strings.Repeat("A", MaxLine), ""); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("err %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestWriteCommandWriteError(t *testing.T) {
	if err := WriteCommand(failWriter{}, "BYE", ""); err == nil {
		t.Fatal("want error")
	}
}
