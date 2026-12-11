package golden

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	cases := map[string][]byte{
		"empty":        nil,
		"newline":      []byte("\n"),
		"text":         []byte("a\nb\n"),
		"no eol":       []byte("a\nb"),
		"blank lines":  []byte("\n\na\n\n"),
		"header like":  []byte("x\n-- stdout --\ny\n"),
		"header last":  []byte("-- exit --"),
		"binary":       {0, 1, 2, 0xff, '\n', 'a'},
		"crlf":         []byte("a\r\nb\r\n"),
		"invalid utf8": []byte{0xc3, 0x28, '\n'},
		"tabs":         []byte("a\tb\n"),
		"unicode":      []byte("Café 日本語\n"),
		"only quote":   []byte("\"quoted\"\n"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			in := &File{
				Name: "g/" + name, Args: []string{"get", "", " lead", "tab\there", "\"q\"", "-- x --", "plain", "multi\nline", "é"},
				Stdin: data, Env: []string{"A=b", "C=d e"}, Exit: 3, Stdout: data, Stderr: data,
				Extra: []Section{{Name: "pinentry", Data: data}},
			}
			out, err := Unmarshal(Marshal(in))
			if err != nil {
				t.Fatal(err)
			}
			if d := Compare(in, out); d != "" {
				t.Fatalf("round trip differs:\n%s", d)
			}
			if !bytes.Equal(out.Stdout, data) || !bytes.Equal(out.Stdin, data) || !bytes.Equal(out.Stderr, data) {
				t.Fatalf("bytes differ")
			}
			if strings.Join(out.Args, "|") != strings.Join(in.Args, "|") || len(out.Args) != len(in.Args) {
				t.Fatalf("args differ: %q", out.Args)
			}
		})
	}
}

func TestReadable(t *testing.T) {
	f := &File{Name: "list/default", Args: []string{"list", "--fields", "name,id"}, Exit: 0, Stdout: []byte("a\tb\n")}
	want := "-- name --\nlist/default\n-- args --\nlist\n--fields\nname,id\n-- exit --\n0\n-- stdout --\na\tb\n-- stderr --\n"
	if got := string(Marshal(f)); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestEmptyArgsDifferFromOneEmptyArg(t *testing.T) {
	for _, args := range [][]string{nil, {""}} {
		out, err := Unmarshal(Marshal(&File{Name: "x", Args: args}))
		if err != nil || len(out.Args) != len(args) {
			t.Fatalf("args %q came back as %q (%v)", args, out.Args, err)
		}
	}
}

func TestCompareDiff(t *testing.T) {
	a := &File{Name: "x", Stdout: []byte("one\ntwo\nthree\n")}
	b := &File{Name: "x", Stdout: []byte("one\n2\nthree")}
	d := Compare(a, b)
	for _, s := range []string{"section stdout differs", "  - two", "  + 2", "    one", "  + three [no newline at end]"} {
		if !strings.Contains(d, s) {
			t.Errorf("diff misses %q:\n%s", s, d)
		}
	}
	if Compare(a, a) != "" {
		t.Error("equal files differ")
	}
}

func TestSaveLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "x.golden")
	in := &File{Name: "n", Args: []string{"a"}, Exit: 1, Stderr: []byte("boom")}
	if err := Save(p, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if d := Compare(in, out); d != "" {
		t.Fatal(d)
	}
}

func TestUnmarshalErrors(t *testing.T) {
	for _, s := range []string{"text\n-- name --\n", "-- name --\n-- name --\n", "-- exit --\nx\n", "-- stdout [escaped] --\nnot quoted\n"} {
		if _, err := Unmarshal([]byte(s)); err == nil {
			t.Errorf("no error for %q", s)
		}
	}
}
