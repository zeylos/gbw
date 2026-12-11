package edit

import "strings"

// HelpPW is the help text that rbw appends for a password and notes.
const HelpPW = `
# The first line of this file will be the password, and the remainder of the
# file (after any blank lines after the password) will be stored as a note.
# Lines with leading # will be ignored.
`

// HelpNotes is the help text that rbw appends for notes only.
const HelpNotes = `
# The content of this file will be stored as a note.
# Lines with leading # will be ignored.
`

// lines splits like str::lines of Rust: a line ends at "\n", and a "\r"
// directly before it is removed. A lone "\r" stays in the line.
func lines(s string) []string {
	var out []string
	for s != "" {
		line, rest, found := strings.Cut(s, "\n")
		if found {
			line = strings.TrimSuffix(line, "\r")
		}
		out = append(out, line)
		s = rest
	}
	return out
}

// ParseEditor splits the edited text into a password and notes like rbw
// parse_editor. The password is the first line, even when it is empty or
// starts with "#". The password is nil only for empty input. The notes are
// nil when they are empty.
func ParseEditor(contents string) (password *string, notes *string) {
	ls := lines(contents)
	if len(ls) == 0 {
		return nil, nil
	}
	pw := ls[0]
	password = &pw

	rest := ls[1:]
	for len(rest) > 0 && rest[0] == "" {
		rest = rest[1:]
	}
	var b strings.Builder
	for _, l := range rest {
		if strings.HasPrefix(l, "#") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	n := strings.TrimRight(b.String(), "\n")
	if n != "" {
		notes = &n
	}
	return password, notes
}

// ParseNotes parses the text of a notes-only entry like rbw does: the text
// gets a leading blank line, so that no line becomes the password.
func ParseNotes(contents string) *string {
	_, notes := ParseEditor("\n" + contents + "\n")
	return notes
}
