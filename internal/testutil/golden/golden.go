// Package golden stores the result of one CLI run in a readable text file.
//
// The file is a list of sections. A header line `-- name --` starts a section. The body is
// the lines up to the next header. A raw body holds the bytes as they are. The header suffix
// `[no-eol]` means that the data has no final newline. The suffix `[escaped]` means that
// each body line is a Go quoted string, because the data is binary or looks like a header.
package golden

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

var update = flag.Bool("update", false, "write the golden files instead of comparing them")

// Update reports whether the test run has the -update flag.
func Update() bool { return *update }

// Section is an extra named block of data.
type Section struct {
	Name string
	Data []byte
}

// File is one golden record: the call and the observed result.
type File struct {
	Name   string
	Args   []string
	Stdin  []byte
	Env    []string
	Exit   int
	Stdout []byte
	Stderr []byte
	// Extra sections are written after env and before exit, in this order.
	Extra []Section
}

var headerRE = regexp.MustCompile(`^-- ([a-z0-9_.-]+)(?: \[(no-eol|escaped)\])? --$`)

// Marshal returns the text form of the file.
func Marshal(f *File) []byte {
	var b bytes.Buffer
	put := func(name string, data []byte) { writeSection(&b, name, data) }
	put("name", []byte(f.Name+"\n"))
	writeLines(&b, "args", f.Args)
	if len(f.Stdin) > 0 {
		put("stdin", f.Stdin)
	}
	if len(f.Env) > 0 {
		writeLines(&b, "env", f.Env)
	}
	for _, s := range f.Extra {
		put(s.Name, s.Data)
	}
	put("exit", []byte(strconv.Itoa(f.Exit)+"\n"))
	put("stdout", f.Stdout)
	put("stderr", f.Stderr)
	return b.Bytes()
}

func writeLines(b *bytes.Buffer, name string, lines []string) {
	fmt.Fprintf(b, "-- %s --\n", name)
	for _, l := range lines {
		b.WriteString(encodeLine(l))
		b.WriteByte('\n')
	}
}

// encodeLine quotes a line when the plain form would be ambiguous.
func encodeLine(s string) string {
	plain := s != "" && !strings.HasPrefix(s, `"`) && !strings.HasPrefix(s, "-- ") && utf8.ValidString(s)
	if plain {
		for _, r := range s {
			if r < 0x20 || r == 0x7f || r == ' ' && (s[0] == ' ' || s[len(s)-1] == ' ') {
				plain = false
				break
			}
		}
	}
	if plain {
		return s
	}
	return strconv.Quote(s)
}

func decodeLine(s string) (string, error) {
	if strings.HasPrefix(s, `"`) {
		return strconv.Unquote(s)
	}
	return s, nil
}

func needsEscape(data []byte) bool {
	if !utf8.Valid(data) {
		return true
	}
	for _, c := range data {
		if c < 0x20 && c != '\n' && c != '\t' || c == 0x7f {
			return true
		}
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "-- ") && headerRE.MatchString(l) {
			return true
		}
	}
	return false
}

func writeSection(b *bytes.Buffer, name string, data []byte) {
	switch {
	case len(data) == 0:
		fmt.Fprintf(b, "-- %s --\n", name)
	case needsEscape(data):
		fmt.Fprintf(b, "-- %s [escaped] --\n", name)
		for len(data) > 0 {
			n := bytes.IndexByte(data, '\n') + 1
			if n == 0 {
				n = len(data)
			}
			b.WriteString(strconv.Quote(string(data[:n])))
			b.WriteByte('\n')
			data = data[n:]
		}
	case data[len(data)-1] != '\n':
		fmt.Fprintf(b, "-- %s [no-eol] --\n", name)
		b.Write(data)
		b.WriteByte('\n')
	default:
		fmt.Fprintf(b, "-- %s --\n", name)
		b.Write(data)
	}
}

type rawSection struct {
	name, mode string
	body       []string
}

func (s rawSection) data() ([]byte, error) {
	var b bytes.Buffer
	switch s.mode {
	case "escaped":
		for _, l := range s.body {
			u, err := strconv.Unquote(strings.TrimSuffix(l, "\n"))
			if err != nil {
				return nil, fmt.Errorf("section %s: %w", s.name, err)
			}
			b.WriteString(u)
		}
	default:
		for _, l := range s.body {
			b.WriteString(l)
		}
		if s.mode == "no-eol" {
			if b.Len() == 0 || b.Bytes()[b.Len()-1] != '\n' {
				return nil, fmt.Errorf("section %s: no-eol body is empty", s.name)
			}
			b.Truncate(b.Len() - 1)
		}
	}
	return b.Bytes(), nil
}

// Unmarshal parses the text form.
func Unmarshal(data []byte) (*File, error) {
	var secs []rawSection
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if line == "" {
			continue
		}
		if !strings.HasSuffix(line, "\n") {
			line += "\n"
		}
		if m := headerRE.FindStringSubmatch(strings.TrimSuffix(line, "\n")); m != nil {
			secs = append(secs, rawSection{name: m[1], mode: m[2]})
			continue
		}
		if len(secs) == 0 {
			return nil, errors.New("text before the first section header")
		}
		s := &secs[len(secs)-1]
		s.body = append(s.body, line)
	}
	f := &File{}
	seen := map[string]bool{}
	for _, s := range secs {
		if seen[s.name] {
			return nil, fmt.Errorf("duplicate section %s", s.name)
		}
		seen[s.name] = true
		d, err := s.data()
		if err != nil {
			return nil, err
		}
		switch s.name {
		case "name":
			f.Name = strings.TrimSuffix(string(d), "\n")
		case "args", "env":
			var out []string
			for _, l := range s.body {
				v, err := decodeLine(strings.TrimSuffix(l, "\n"))
				if err != nil {
					return nil, fmt.Errorf("section %s: %w", s.name, err)
				}
				out = append(out, v)
			}
			if s.name == "args" {
				f.Args = out
			} else {
				f.Env = out
			}
		case "stdin":
			f.Stdin = d
		case "exit":
			n, err := strconv.Atoi(strings.TrimSpace(string(d)))
			if err != nil {
				return nil, fmt.Errorf("section exit: %w", err)
			}
			f.Exit = n
		case "stdout":
			f.Stdout = d
		case "stderr":
			f.Stderr = d
		default:
			f.Extra = append(f.Extra, Section{Name: s.name, Data: d})
		}
	}
	return f, nil
}

// Load reads a golden file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f, err := Unmarshal(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Save writes a golden file and creates the parent directories.
func Save(path string, f *File) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, Marshal(f), 0o644)
}

// Compare returns an empty string when the files are equal, and a readable diff otherwise.
func Compare(want, got *File) string {
	var out strings.Builder
	cmp := func(name string, w, g []byte) {
		if bytes.Equal(w, g) {
			return
		}
		fmt.Fprintf(&out, "section %s differs (- want, + got):\n%s", name, lineDiff(w, g))
	}
	cmp("name", []byte(want.Name), []byte(got.Name))
	cmp("args", []byte(strings.Join(want.Args, "\n")), []byte(strings.Join(got.Args, "\n")))
	cmp("stdin", want.Stdin, got.Stdin)
	cmp("env", []byte(strings.Join(want.Env, "\n")), []byte(strings.Join(got.Env, "\n")))
	cmp("exit", []byte(strconv.Itoa(want.Exit)), []byte(strconv.Itoa(got.Exit)))
	cmp("stdout", want.Stdout, got.Stdout)
	cmp("stderr", want.Stderr, got.Stderr)
	names := map[string]bool{}
	var order []string
	index := func(ss []Section) map[string][]byte {
		m := map[string][]byte{}
		for _, s := range ss {
			m[s.Name] = s.Data
			if !names[s.Name] {
				names[s.Name] = true
				order = append(order, s.Name)
			}
		}
		return m
	}
	wm, gm := index(want.Extra), index(got.Extra)
	for _, n := range order {
		cmp(n, wm[n], gm[n])
	}
	return out.String()
}

// Check saves the file when the run has -update, and otherwise compares it with the stored file.
func Check(t testing.TB, path string, got *File) {
	t.Helper()
	if Update() {
		if err := Save(path, got); err != nil {
			t.Fatalf("save %s: %v", path, err)
		}
		return
	}
	want, err := Load(path)
	if err != nil {
		t.Fatalf("load golden (run with -update to create it): %v", err)
	}
	if d := Compare(want, got); d != "" {
		t.Errorf("golden %s differs:\n%s", path, d)
	}
}

// display splits data in lines. A final line without newline gets a marker.
func display(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	lines := strings.Split(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	} else {
		lines[len(lines)-1] += " [no newline at end]"
	}
	for i, l := range lines {
		if q := strconv.Quote(l); !utf8.ValidString(l) || len(q) != len(l)+2 {
			lines[i] = q
		}
	}
	return lines
}

const maxDiffLines = 3000

func lineDiff(want, got []byte) string {
	a, b := display(want), display(got)
	if len(a) > maxDiffLines || len(b) > maxDiffLines {
		return fmt.Sprintf("  (too long to diff: %d lines against %d lines)\n", len(a), len(b))
	}
	// Longest common subsequence table.
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			fmt.Fprintf(&out, "    %s\n", a[i])
			i++
			j++
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			fmt.Fprintf(&out, "  - %s\n", a[i])
			i++
		default:
			fmt.Fprintf(&out, "  + %s\n", b[j])
			j++
		}
	}
	return out.String()
}
