package diff

import (
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

func TestStripGBWConfigKeys(t *testing.T) {
	good := "{\n  \"email\": \"a\",\n  \"pinentry\": null,\n  \"clipboard_timeout\": 5,\n  \"two_factor_order\": [\n    \"x\"\n  ],\n  \"allow_tls12\": false,\n  \"ssh_confirm\": false,\n  \"allow_weak_ssh_rsa\": false,\n  \"logout_timeout\": 0,\n  \"unlock_method\": \"password\"\n}"
	want := "{\n  \"email\": \"a\",\n  \"pinentry\": null\n}"
	if got := string(stripGBWConfigKeys([]byte(good))); got != want {
		t.Fatalf("got %q", got)
	}
	bad := "{\n  \"email\": \"a\",\n  \"clipboard_timeout\": 5,\n}"
	if got := stripGBWConfigKeys([]byte(bad)); !strings.HasPrefix(string(got), "<gbw config show") && string(got) != bad {
		t.Fatalf("invalid JSON accepted: %q", got)
	}
	if string(stripGBWConfigKeys([]byte(bad))) != bad {
		t.Fatal("invalid input must stay unchanged")
	}
}

func TestInsertSorted(t *testing.T) {
	got := string(insertSorted([]byte("a\norg-login\nssh\n"), "org-reprompt-entry"))
	if got != "a\norg-login\norg-reprompt-entry\nssh\n" {
		t.Fatalf("got %q", got)
	}
	if string(insertSorted([]byte("a\nb\n"), "b")) != "a\nb\n" {
		t.Fatal("present line must stay")
	}
}

func TestDropNotesWarn(t *testing.T) {
	f := &golden.File{Stderr: []byte("WARN: failed to decrypt notes: X\nWARN: failed to decrypt password: X\nentry\n")}
	dropNotesWarn(f)
	if string(f.Stderr) != "WARN: failed to decrypt password: X\nentry\n" {
		t.Fatalf("got %q", f.Stderr)
	}
	f = &golden.File{Stderr: []byte("WARN: failed to decrypt notes: X\nWARN: failed to decrypt password: Y\n")}
	dropNotesWarn(f)
	if !strings.Contains(string(f.Stderr), "notes") {
		t.Fatal("a notes WARN with another cause must stay")
	}
}

func TestUsageAndHelpNames(t *testing.T) {
	n := usageNames([]byte("error: invalid value 'abc' for '<LEN>': invalid digit\n\nUsage\n"))
	if len(n) != 2 || n[0] != "abc" || n[1] != "<LEN>" {
		t.Fatalf("got %v", n)
	}
	h := helpNames([]byte("Usage: rbw\n\nCommands:\n  list  List\n  get   Get\n\nOptions:\n      --raw  x\n  -h, --help\n"))
	for _, w := range []string{"--raw", "--help", "list", "get"} {
		found := false
		for _, x := range h {
			found = found || x == w
		}
		if !found {
			t.Errorf("missing %q in %v", w, h)
		}
	}
}

func TestDropRepromptBlock(t *testing.T) {
	line := func(desc string) string {
		return `GETPIN title="<tool>" prompt="Master Password" desc="` + desc + `" error="" reply=pin` + "\n"
	}
	cases := []struct{ name, in, want string }{
		{"entry and requester", `Entry:     reprompt-entry\nRequester: <agent> get reprompt-entry (pid 12)\n\nAccessing this entry requires the master password`, `Accessing this entry requires the master password`},
		{"many entries", `Entries:   a, b, c and 2 more\nRequester: pid 7\n\nAccessing this entry requires the master password for 'gbw-x' (h)`, `Accessing this entry requires the master password for 'gbw-x' (h)`},
		{"no requester", `Entry:     x\n\nAccessing`, `Accessing`},
		{"name with an escaped quote", `Entry:     a\"b\nRequester: pid 1\n\nAccessing`, `Accessing`},
		{"rbw text stays", `Accessing this entry requires the master password`, `Accessing this entry requires the master password`},
		{"an Entry line later in the text stays", `Accessing\nEntry:     x\n\nmore`, `Accessing\nEntry:     x\n\nmore`},
		{"other text with Requester stays", `Requester: pid 1\n\nAccessing`, `Requester: pid 1\n\nAccessing`},
	}
	for _, c := range cases {
		f := &golden.File{Extra: []golden.Section{{Name: "dialogue", Data: []byte(line(c.in))}, {Name: "other", Data: []byte(line(c.in))}}}
		dropRepromptBlock(f)
		if got := string(f.Extra[0].Data); got != line(c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, line(c.want))
		}
		if string(f.Extra[1].Data) != line(c.in) {
			t.Errorf("%s: another section changed", c.name)
		}
	}
}

func TestClipboardConflictAcceptsOnlyTheExactResult(t *testing.T) {
	good := func() *golden.File {
		return &golden.File{Exit: 2, Stderr: []byte("error: the argument '--clipboard' cannot be used with '--full'\n\nUsage: ...\n")}
	}
	if msg := clipboardConflict("--full")(good()); msg != "" {
		t.Errorf("exact result refused: %s", msg)
	}
	for name, mut := range map[string]func(*golden.File){
		"exit 0":       func(f *golden.File) { f.Exit = 0 },
		"exit 1":       func(f *golden.File) { f.Exit = 1 },
		"stdout":       func(f *golden.File) { f.Stdout = []byte("secret\n") },
		"empty stderr": func(f *golden.File) { f.Stderr = nil },
		"other flag": func(f *golden.File) {
			f.Stderr = []byte("error: the argument '--clipboard' cannot be used with '--raw'\n")
		},
		"other message": func(f *golden.File) { f.Stderr = []byte("something else\n") },
	} {
		f := good()
		mut(f)
		if clipboardConflict("--full")(f) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExpectFailsTheComparisonEvenWithFields(t *testing.T) {
	sc := &Scenario{Group: "get", Name: "clipboard-full", Args: []string{"get", "x", "--full", "-c"}}
	want := &golden.File{Exit: 0}
	exact := &golden.File{Exit: 2, Stderr: []byte("error: the argument '--clipboard' cannot be used with '--full'\n")}
	if out := CompareTools(sc, want, exact); len(out) != 0 {
		t.Errorf("exact result: %v", out)
	}
	bad := &golden.File{Exit: 0, Stdout: []byte("secret\n")}
	if out := CompareTools(sc, want, bad); len(out) == 0 {
		t.Error("a leaked value passed")
	}
}
