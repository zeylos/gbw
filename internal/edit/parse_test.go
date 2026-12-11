package edit

import (
	"strings"
	"testing"
)

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return "S:" + *s
}

func TestParseEditor(t *testing.T) {
	cases := []struct {
		name, in, pw, notes string
	}{
		{"empty", "", "<nil>", "<nil>"},
		{"one empty line", "\n", "S:", "<nil>"},
		{"only password", "pw", "S:pw", "<nil>"},
		{"password newline", "pw\n", "S:pw", "<nil>"},
		{"password and notes", "pw\nnotes\n", "S:pw", "S:notes"},
		{"no trailing newline", "pw\nnotes", "S:pw", "S:notes"},
		{"blank lines skipped", "pw\n\n\nnotes\n", "S:pw", "S:notes"},
		{"inner blank lines kept", "pw\na\n\nb\n", "S:pw", "S:a\n\nb"},
		{"trailing blank lines", "pw\nnotes\n\n\n\n", "S:pw", "S:notes"},
		{"comment lines dropped", "pw\n# c\nnotes\n#d\nmore\n", "S:pw", "S:notes\nmore"},
		{"only comments", "pw\n# a\n# b\n", "S:pw", "<nil>"},
		{"comment after blank", "pw\n\n# a\nnotes\n", "S:pw", "S:notes"},
		{"blank then comment then blank", "pw\n\n# a\n\nnotes\n", "S:pw", "S:\nnotes"},
		{"password starts with hash", "#pw\nnotes\n", "S:#pw", "S:notes"},
		{"empty password", "\nnotes\n", "S:", "S:notes"},
		{"empty password blank lines", "\n\n\nnotes\n", "S:", "S:notes"},
		{"hash with space not in line start", "pw\n x # y\n", "S:pw", "S: x # y"},
		{"crlf", "pw\r\nnotes\r\nmore\r\n", "S:pw", "S:notes\nmore"},
		{"crlf blank", "pw\r\n\r\nnotes\r\n", "S:pw", "S:notes"},
		{"lone cr kept", "pw\rx\nnotes\r\n", "S:pw\rx", "S:notes"},
		{"cr at end without newline", "pw\nnotes\r", "S:pw", "S:notes\r"},
		{"double cr", "pw\r\r\nnotes", "S:pw\r", "S:notes"},
		{"unicode", "pässwörd\nnötes ✓\n\u00e9\n", "S:pässwörd", "S:nötes ✓\n\u00e9"},
		{"whitespace password kept", "  pw  \n  n  \n", "S:  pw  ", "S:  n  "},
		{"whitespace only line is not blank", "pw\n \nnotes\n", "S:pw", "S: \nnotes"},
		{"help text only", "\n" + HelpPW, "S:", "<nil>"},
	}
	for _, c := range cases {
		pw, notes := ParseEditor(c.in)
		if deref(pw) != c.pw || deref(notes) != c.notes {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, deref(pw), deref(notes), c.pw, c.notes)
		}
	}
}

// End to end: stdin of the golden scenario, then the "get --raw" or
// "get --full" output of rbw.
func TestParseEditorGoldens(t *testing.T) {
	cases := []struct {
		golden, stdin, pw, notes string
	}{
		// mutate/add-crlf, mutate/add-crlf-get-raw
		{"add-crlf", "pw-crlf\r\nnotes-crlf\r\n", "pw-crlf", "notes-crlf"},
		// mutate/add-blank-lines, mutate/add-blank-lines-get-raw
		{"add-blank-lines", "pw-blank-lines\n\n\nnotes after blanks\n# dropped\nlast\n\n\n", "pw-blank-lines", "notes after blanks\nlast"},
		// mutate/add-hash-password, mutate/add-hash-get-full
		{"add-hash", "#notacomment\n# comment line\nnotes\n", "#notacomment", "notes"},
	}
	for _, c := range cases {
		pw, notes := ParseEditor(c.stdin)
		if deref(pw) != "S:"+c.pw || deref(notes) != "S:"+c.notes {
			t.Errorf("%s: got (%q, %q)", c.golden, deref(pw), deref(notes))
		}
	}
	// mutate/add-empty-get-raw: empty stdin gives no password and no notes.
	if pw, notes := ParseEditor(""); pw != nil || notes != nil {
		t.Error("empty input must give nil, nil")
	}
	// mutate/add-password-only-get-full: password "onlypw", no notes.
	if pw, notes := ParseEditor("onlypw"); deref(pw) != "S:onlypw" || notes != nil {
		t.Error("password only")
	}
}

func TestParseNotes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "<nil>"},
		{"\n", "<nil>"},
		{"line one\nline two\n", "S:line one\nline two"},
		{"first line is not a password\n", "S:first line is not a password"},
		{"\n\nafter blanks\n", "S:after blanks"},
		{"# comment\nnote\n", "S:note"},
		{"#note\n", "<nil>"},
		{"a\r\nb\r\n", "S:a\nb"},
	}
	for _, c := range cases {
		if got := deref(ParseNotes(c.in)); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHelpTexts(t *testing.T) {
	if !strings.HasPrefix(HelpPW, "\n# The first line of this file will be the password, and the remainder of the\n# file (after") || !strings.HasSuffix(HelpPW, "ignored.\n") {
		t.Error("HelpPW")
	}
	want := "\n# The content of this file will be stored as a note.\n# Lines with leading # will be ignored.\n"
	if HelpNotes != want {
		t.Error("HelpNotes")
	}
	if strings.Contains(strings.ToLower(HelpPW+HelpNotes), "rbw") {
		t.Error("help text names the tool")
	}
}
