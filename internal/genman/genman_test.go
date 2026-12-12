package genman

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/cli"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/profile"
)

const configPath = "../../docs/CONFIGURATION.md"

func generate(t *testing.T) string {
	t.Helper()
	markdown, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Generate(cli.NewRootCmd(), markdown, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRootPage(t *testing.T) {
	page, err := os.ReadFile(filepath.Join(generate(t), "gbw.1"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	for _, section := range []string{"CONFIGURATION KEYS", "ENVIRONMENT", "FILES", "SEE ALSO"} {
		if !strings.Contains(text, ".SH "+section+"\n") {
			t.Errorf("section %s is missing", section)
		}
	}
	if n := strings.Count(text, ".TH "); n != 1 {
		t.Errorf("the page has %d .TH lines, want 1", n)
	}
	if n := strings.Count(text, ".nh\n"); n != 1 {
		t.Errorf("the page has %d .nh lines, want 1", n)
	}
	if bad := regexp.MustCompile(`\[la\](?:[^h]|h[^t])`).FindString(text); bad != "" {
		t.Errorf("relative link in the page: %q", bad)
	}
	if strings.Contains(text, "](") || strings.Contains(text, "| ---") {
		t.Error("the page holds raw Markdown")
	}
}

func TestPages(t *testing.T) {
	dir := generate(t)
	for _, name := range []string{"gbw-get.1", "gbw-config-set.1"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("page %s: %v", name, err)
		}
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*agent*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches {
		if filepath.Base(m) != "gbw-stop-agent.1" {
			t.Errorf("unexpected page %s", m)
		}
	}
}

func codeKeys() []string {
	return append(config.Keys(), profile.GlobalKeys()...)
}

func documentedKeys(t *testing.T) map[string]bool {
	t.Helper()
	markdown, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cell := regexp.MustCompile("^\\| `([a-z_0-9]+)` \\|")
	keys := map[string]bool{}
	section := ""
	for _, line := range strings.Split(string(markdown), "\n") {
		if strings.HasPrefix(line, "## ") {
			section = line
		}
		if section != "## Configuration keys" {
			continue
		}
		if m := cell.FindStringSubmatch(line); m != nil {
			keys[m[1]] = true
		}
	}
	return keys
}

func TestConfigurationMatchesCode(t *testing.T) {
	documented := documentedKeys(t)
	inCode := map[string]bool{}
	for _, key := range codeKeys() {
		inCode[key] = true
		if !documented[key] {
			t.Errorf("key %s is not in a table of CONFIGURATION.md", key)
		}
	}
	for key := range documented {
		if !inCode[key] {
			t.Errorf("key %s is in CONFIGURATION.md but not in the code", key)
		}
	}
}

func TestKeysAreListed(t *testing.T) {
	page, err := os.ReadFile(filepath.Join(generate(t), "gbw.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range codeKeys() {
		if !strings.Contains(string(page), ".TP\n\\fB"+key+"\\fR\n") {
			t.Errorf("key %s is not a term of the page", key)
		}
	}
}

func readPage(t *testing.T, dir, name string) string {
	t.Helper()
	page, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}

func TestPlaceholdersAndAliases(t *testing.T) {
	dir := generate(t)
	for name, wants := range map[string][]string{
		"gbw-get.1":        {"<NEEDLE>"},
		"gbw-config-set.1": {"<KEY>", "<VALUE>"},
		"gbw.1":            {"gbw <COMMAND>", ".SH COMMANDS\n", "\\fBgbw get\\fR <NEEDLE> [USER]\n", "Alias: ls."},
		"gbw-config.1":     {"gbw config <COMMAND>"},
		"gbw-profiles.1":   {"gbw profiles <COMMAND>"},
		"gbw-list.1":       {"Alias: ls."},
	} {
		page := readPage(t, dir, name)
		for _, want := range wants {
			if !strings.Contains(page, want) {
				t.Errorf("%s does not contain %q", name, want)
			}
		}
	}
	if strings.Index(readPage(t, dir, "gbw.1"), ".SH COMMANDS") > strings.Index(readPage(t, dir, "gbw.1"), ".SH CONFIGURATION KEYS") {
		t.Error("COMMANDS is after CONFIGURATION KEYS")
	}
}

func TestHyphensAreEscaped(t *testing.T) {
	dir := generate(t)
	pages, err := filepath.Glob(filepath.Join(dir, "*.1"))
	if err != nil {
		t.Fatal(err)
	}
	plain := regexp.MustCompile(`(^|[^\\])-`)
	for _, p := range pages {
		for _, line := range strings.Split(readPage(t, dir, filepath.Base(p)), "\n") {
			if strings.HasPrefix(line, ".") || strings.HasPrefix(line, "'") {
				continue
			}
			if plain.MatchString(line) {
				t.Errorf("%s: plain hyphen in %q", filepath.Base(p), line)
			}
		}
	}
	if !strings.Contains(readPage(t, dir, "gbw.1"), `\-\-profile`) {
		t.Error(`gbw.1 has no \-\-profile`)
	}
}

func TestTableToListErrors(t *testing.T) {
	for name, table := range map[string][]string{
		"one cell":     {"| Key | Default | Meaning |", "|---|---|---|", "| `a` |"},
		"four cells":   {"| Key | Default | Meaning |", "|---|---|---|", "| `a` | b | c | d |"},
		"bad header":   {"| Name | Default | Meaning |", "|---|---|---|", "| `a` | b | c |"},
		"wide header":  {"| A | B | C | D |", "|---|---|---|---|", "| a | b | c | d |"},
		"no separator": {"| A | B |"},
	} {
		if _, err := tableToList(table); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	list, err := tableToList([]string{"| Variable | Use |", "|---|---|", "| `A` | Use of A. |"})
	if err != nil || len(list) != 3 || list[1] != ":   Use of A." {
		t.Errorf("2-column table: %q, %v", list, err)
	}
}

func TestReferenceErrors(t *testing.T) {
	if _, err := referenceRoff([]byte("# T\n\n## Configuration keys\n\n## Environment variables\n\n## Files\n\n| A | B | C |\n|---|---|---|\n| 1 | 2 | 3 |\n")); err == nil {
		t.Error("no error for a 3-column table with a bad header")
	}
	_, err := referenceRoff([]byte("# T\n\n## Environment variables\n\n## Files\n"))
	if err == nil || !strings.Contains(err.Error(), "## Configuration keys") {
		t.Errorf("error %v does not name the Markdown heading", err)
	}
}

func TestFencedBlockIsKept(t *testing.T) {
	in := "## Configuration keys\n\n## Environment variables\n\n## Files\n\n```\n# comment\n| a | b |\n```\n"
	out, err := referenceRoff([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "comment") || !strings.Contains(string(out), "| a | b |") {
		t.Errorf("the code block lost lines: %q", out)
	}
}
