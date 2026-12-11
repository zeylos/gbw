package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func forceTerminal(t *testing.T, on bool) {
	t.Helper()
	old := isTerminal
	isTerminal = func(io.Writer) bool { return on }
	t.Cleanup(func() { isTerminal = old })
}

const hostile = "a\x1b[2Jb\rc\x07d\u202eevil\u2069"
const hostileRow = `a\x1b[2Jb\x0dc\x07d\u{202e}evil\u{2069}`

func shortOut(t *testing.T, tty bool, c *decCipher, field string) (string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	p := &printer{out: &out, errw: &errw, tty: tty}
	if field == "" {
		c.displayShort(p, "desc")
	} else {
		c.displayField(p, "desc", field, nil)
	}
	return out.String(), errw.String()
}

func TestSingleValueIsRawOnPipeAndEscapedOnTerminal(t *testing.T) {
	c := &decCipher{Data: decData{Kind: "login", Password: sp(hostile), Username: sp(hostile)},
		Notes: sp("l1\n\tl2\x1b"), Fields: []decField{{Name: sp("tok"), Value: sp("v1\nv2\x1b\t")}}}
	for _, field := range []string{"", "username", "notes", "tok"} {
		pipe, _ := shortOut(t, false, c, field)
		term, _ := shortOut(t, true, c, field)
		if strings.Contains(term, "\x1b") || strings.Contains(term, "\u202e") || strings.Contains(term, "\r") {
			t.Errorf("%q on a terminal: %q", field, term)
		}
		if !strings.Contains(pipe, "\x1b") {
			t.Errorf("%q on a pipe must stay raw: %q", field, pipe)
		}
	}
	term, _ := shortOut(t, true, c, "")
	if term != hostileRow+"\n" {
		t.Errorf("password on a terminal: %q", term)
	}
	term, _ = shortOut(t, true, c, "notes")
	if term != "l1\n\tl2\\x1b\n" {
		t.Errorf("notes keep line feed and tab: %q", term)
	}
	term, _ = shortOut(t, true, c, "tok")
	if term != "v1\nv2\\x1b\\t\n" {
		t.Errorf("custom field value: %q", term)
	}
}

func TestClipboardGetsRawValue(t *testing.T) {
	var got string
	p := &printer{out: &bytes.Buffer{}, errw: &bytes.Buffer{}, clipboard: true, tty: true,
		store: func(s string) error { got = s; return nil }}
	(&decCipher{Data: decData{Kind: "login", Password: sp(hostile)}}).displayShort(p, "d")
	if got != hostile {
		t.Errorf("clipboard value %q", got)
	}
}

func TestFullLayoutEscapesInBothModes(t *testing.T) {
	c := &decCipher{
		Data: decData{Kind: "login", Password: sp("pw\x1b"), Username: sp("u\nPassword: forged"),
			URIs: &[]decURI{{URI: "https://x\r.example"}}},
		Fields: []decField{{Name: sp("n\nERROR"), Value: sp("v1\nv2\x1b")}},
		Notes:  sp("n1\n\tn2\u009b"),
	}
	for _, tty := range []bool{false, true} {
		var out bytes.Buffer
		c.displayLong(&printer{out: &out, errw: &bytes.Buffer{}, tty: tty}, "d")
		want := "pw\\x1b\n" +
			"Username: u\\nPassword: forged\n" +
			"URI: https://x\\x0d.example\n" +
			"n\\nERROR: v1\\nv2\\x1b\n" +
			"\nn1\n\tn2\\u{009b}\n"
		if out.String() != want {
			t.Errorf("tty=%v:\n%q\nwant\n%q", tty, out.String(), want)
		}
	}
}

func TestFullLayoutFieldValueCannotForgeLines(t *testing.T) {
	c := &decCipher{
		Data:   decData{Kind: "login", Password: sp("real")},
		Fields: []decField{{Name: sp("tok"), Value: sp("v\nPassword: forged\nURI: https://evil")}},
	}
	for _, tty := range []bool{false, true} {
		var out bytes.Buffer
		c.displayLong(&printer{out: &out, errw: &bytes.Buffer{}, tty: tty}, "d")
		want := "real\ntok: v\\nPassword: forged\\nURI: https://evil\n"
		if out.String() != want {
			t.Errorf("tty=%v: %q want %q", tty, out.String(), want)
		}
		if n := strings.Count(out.String(), "\n"); n != 2 {
			t.Errorf("tty=%v: %d lines", tty, n)
		}
	}
}

func TestMissingValueWarningEscapesDescription(t *testing.T) {
	var errw bytes.Buffer
	(&decCipher{Data: decData{Kind: "login"}}).displayShort(&printer{out: &bytes.Buffer{}, errw: &errw}, "x\x1b[1m\ny")
	if got := errw.String(); got != "entry for 'x\\x1b[1m\\ny' had no password\n" {
		t.Errorf("%q", got)
	}
}

func TestFieldListEscapesNames(t *testing.T) {
	var out bytes.Buffer
	c := &decCipher{Data: decData{Kind: "secure_note"}, Fields: []decField{{Name: sp("a\nusername")}}}
	c.displayFieldsList(&printer{out: &out, errw: &bytes.Buffer{}})
	if out.String() != "a\\nusername\n" {
		t.Errorf("%q", out.String())
	}
}

func TestListRowCannotForgeSecondRow(t *testing.T) {
	items := []listItem{
		{ID: "1", Name: sp("evil\n2\tfake\x1b[0m\u202e"), User: sp("u\ttab"), Folder: sp("f\r")},
		{ID: "2", Name: sp("zed")},
	}
	var out bytes.Buffer
	if err := printList(&out, items, []string{"id", "name", "user", "folder"}, false, false); err != nil {
		t.Fatal(err)
	}
	want := "1\tevil\\n2\\tfake\\x1b[0m\\u{202e}\tu\\ttab\tf\\x0d\n2\tzed\t\t\n"
	if out.String() != want {
		t.Errorf("%q\nwant %q", out.String(), want)
	}
	if n := strings.Count(out.String(), "\n"); n != 2 {
		t.Errorf("%d rows for 2 entries", n)
	}
}

func TestListRawJSONIsUnchanged(t *testing.T) {
	var out bytes.Buffer
	items := []listItem{{ID: "1", Name: sp("a\x1bb")}}
	if err := printList(&out, items, nil, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"name": "a\u001bb"`) {
		t.Errorf("%s", out.String())
	}
}

func TestLoggerEscapesEntryData(t *testing.T) {
	var b bytes.Buffer
	l := newLogger(&b)
	l.Warn("failed to decrypt %s: %v", "name\nERROR: forged\x1b", errString("bad\rtext"))
	if got := b.String(); got != "WARN: failed to decrypt name\\nERROR: forged\\x1b: bad\\x0dtext\n" {
		t.Errorf("%q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestGetClipboardConflicts(t *testing.T) {
	for _, flag := range []string{"--full", "--raw"} {
		var out, errw bytes.Buffer
		code := Execute([]string{"get", "x", "--clipboard", flag}, &out, &errw)
		if code != 2 || out.Len() != 0 || !strings.Contains(errw.String(), "'--clipboard'") || !strings.Contains(errw.String(), "'"+flag+"'") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", flag, code, out.String(), errw.String())
		}
	}
	var out, errw bytes.Buffer
	if code := Execute([]string{"get", "x", "-c", "--full"}, &out, &errw); code != 2 {
		t.Errorf("short flag: exit %d", code)
	}
}

func TestProfilesListTerminalAndPipe(t *testing.T) {
	env := isolatedEnv(t)
	for _, kv := range env[1:] {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	for _, args := range [][]string{{"profiles", "add", "work"}, {"config", "set", "email", "a\x1bb@example.com"}} {
		if code, _, errs := runSub(t, env, args...); code != 0 {
			t.Fatal(args, code, errs)
		}
	}
	run := func(tty bool) string {
		forceTerminal(t, tty)
		var out, errw bytes.Buffer
		if code := Execute([]string{"profiles", "list"}, &out, &errw); code != 0 {
			t.Fatalf("exit %d: %s", code, errw.String())
		}
		return out.String()
	}
	pipe := run(false)
	if strings.Contains(pipe, "NAME") || !strings.HasPrefix(pipe, "default\t*\thttps://api.bitwarden.com\ta\\x1bb@example.com\tstopped\n") ||
		!strings.Contains(pipe, "work\t\t\t\tstopped\n") {
		t.Errorf("pipe output %q", pipe)
	}
	tty := run(true)
	lines := strings.Split(strings.TrimRight(tty, "\n"), "\n")
	if len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "NAME DEFAULT SERVER EMAIL STATE" {
		t.Fatalf("terminal output %q", tty)
	}
	if strings.Contains(tty, "\t") || strings.Contains(tty, "\x1b") ||
		strings.Index(lines[1], "a\\x1bb") != strings.Index(lines[0], "EMAIL") {
		t.Errorf("table is not aligned or not escaped: %q", tty)
	}
}

func TestHistoryPasswordsRawOnPipeAndEscapedOnTerminal(t *testing.T) {
	h := []decHistory{{LastUsedDate: "2020-01-01\x1b[0m", Password: hostile}}
	var pipe, term bytes.Buffer
	printHistory(&pipe, false, h)
	printHistory(&term, true, h)
	if want := "2020-01-01\\x1b[0m: " + hostile + "\n"; pipe.String() != want {
		t.Errorf("pipe %q, want %q", pipe.String(), want)
	}
	if want := "2020-01-01\\x1b[0m: " + hostileRow + "\n"; term.String() != want {
		t.Errorf("terminal %q, want %q", term.String(), want)
	}
}

func TestUsageErrorsEscapeArgumentData(t *testing.T) {
	for _, args := range [][]string{
		{"bogus\x1b[2J"}, {"list", "extra\x1b[2J"}, {"generate", "x\x1b[2J"}, {"gen-completions", "x\x1b[2J"},
		{"config", "bogus\x1b[2J"}, {"help", "x\x1b[2J"}, {"--bogus\x1b[2J"}, {"get", "a", "b", "c\x1b[2J"},
	} {
		code, _, errs := run(t, args...)
		if code != 2 || strings.ContainsAny(errs, "\x1b") || !strings.Contains(errs, `\x1b[2J`) {
			t.Errorf("%q: exit %d, stderr %q", args, code, errs)
		}
	}
}
