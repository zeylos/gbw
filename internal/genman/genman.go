// Package genman writes the man pages of gbw. Only the generator program imports it, so the gbw binary does not link the cobra doc code.
package genman

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cpuguy83/go-md2man/v2/md2man"
	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
)

const repoURL = "https://github.com/zeylos/gbw"

var relativeLink = regexp.MustCompile(`\]\(([A-Za-z0-9_-]+\.md(?:#[^)]*)?)\)`)

var sectionNames = map[string]string{
	"## Configuration keys":    "# CONFIGURATION KEYS",
	"## Environment variables": "# ENVIRONMENT",
	"## Files":                 "# FILES",
}

const rootDescription = "gbw is a command-line client for Bitwarden and Vaultwarden. A background agent holds the keys, and the gbw commands talk to it through a Unix socket. The agent starts when a command needs it."

var placeholderEscaper = strings.NewReplacer("<", `\<`, ">", `\>`)

// Generate writes one man page for each visible command of root into dir. The configuration reference
// in configMarkdown goes into the page of the root command. Generate changes root: use a new tree for each call.
func Generate(root *cobra.Command, configMarkdown []byte, dir string) error {
	commands := commandsRoff(root)
	prepare(root)
	header := &doc.GenManHeader{Section: "1", Source: "gbw", Manual: "gbw manual"}
	if err := doc.GenManTree(root, header, dir); err != nil {
		return err
	}
	name := filepath.Join(dir, "gbw.1")
	page, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	page, err = addReference(page, commands, configMarkdown)
	if err != nil {
		return err
	}
	if err := os.WriteFile(name, page, 0o644); err != nil {
		return err
	}
	pages, err := filepath.Glob(filepath.Join(dir, "*.1"))
	if err != nil {
		return err
	}
	for _, p := range pages {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, escapeHyphens(data), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// prepare changes the command tree for the generator only. The renderer drops raw "<...>" as HTML, so the
// placeholders get a backslash.
func prepare(c *cobra.Command) {
	c.DisableAutoGenTag = true
	c.Use = placeholderEscaper.Replace(c.Use)
	if c.HasAvailableSubCommands() {
		c.Use += ` \<COMMAND\>`
	}
	if c.Parent() == nil {
		c.Long = rootDescription
	} else if len(c.Aliases) > 0 {
		text := c.Long
		if text == "" {
			text = c.Short
		}
		c.Long = text + "\n\n" + aliasSentence(c.Aliases)
	}
	for _, child := range c.Commands() {
		prepare(child)
	}
}

func sentence(s string) string {
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

func aliasSentence(aliases []string) string {
	label := "Alias"
	if len(aliases) > 1 {
		label = "Aliases"
	}
	return label + ": " + strings.Join(aliases, ", ") + "."
}

func roffText(s string) string {
	s = strings.ReplaceAll(s, `\`, `\e`)
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "'") {
		s = `\&` + s
	}
	return s
}

func commandsRoff(root *cobra.Command) []byte {
	var out bytes.Buffer
	out.WriteString(".SH COMMANDS\n")
	for _, c := range root.Commands() {
		if !c.IsAvailableCommand() || c.IsAdditionalHelpTopicCommand() {
			continue
		}
		term := `\fB` + roffText(c.CommandPath()) + `\fR`
		if _, args, ok := strings.Cut(c.Use, " "); ok {
			term += " " + roffText(args)
		}
		description := roffText(sentence(c.Short))
		if len(c.Aliases) > 0 {
			description += " " + roffText(aliasSentence(c.Aliases))
		}
		fmt.Fprintf(&out, ".TP\n%s\n%s\n", term, description)
	}
	return out.Bytes()
}

// escapeHyphens makes each plain hyphen a roff minus sign, because groff 1.23 renders a plain hyphen as U+2010.
// It is correct only for the escapes that md2man and roffText write.
func escapeHyphens(page []byte) []byte {
	var out bytes.Buffer
	for _, line := range bytes.SplitAfter(page, []byte("\n")) {
		if len(line) == 0 || line[0] == '.' || line[0] == '\'' {
			out.Write(line)
			continue
		}
		for i, b := range line {
			if b == '-' && (i == 0 || line[i-1] != '\\') {
				out.WriteString(`\-`)
				continue
			}
			out.WriteByte(b)
		}
	}
	return out.Bytes()
}

func addReference(page, commands, configMarkdown []byte) ([]byte, error) {
	reference, err := referenceRoff(configMarkdown)
	if err != nil {
		return nil, err
	}
	marker := []byte(".SH SEE ALSO\n")
	i := bytes.Index(page, marker)
	if i < 0 {
		return nil, fmt.Errorf("the page of the root command has no SEE ALSO section")
	}
	var out bytes.Buffer
	out.Write(page[:i])
	out.Write(commands)
	out.Write(reference)
	out.Write(page[i:])
	if !bytes.HasSuffix(page, []byte("\n")) {
		out.WriteString("\n")
	}
	fmt.Fprintf(&out, ".PP\nFor the features, the security model, and the differences from rbw, see\n\\fB%s\\fP\n", repoURL)
	return out.Bytes(), nil
}

func referenceRoff(configMarkdown []byte) ([]byte, error) {
	var lines []string
	var table []string
	fenced := false
	add := func(line string) {
		lines = append(lines, relativeLink.ReplaceAllString(line, "]("+repoURL+"/blob/main/docs/$1)"))
	}
	flush := func() error {
		list, err := tableToList(table)
		if err != nil {
			return err
		}
		for _, line := range list {
			add(line)
		}
		table = nil
		return nil
	}
	for _, line := range strings.Split(string(configMarkdown), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			lines = append(lines, line)
			continue
		}
		if fenced {
			lines = append(lines, line)
			continue
		}
		if strings.HasPrefix(line, "|") {
			table = append(table, line)
			continue
		}
		if table != nil {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		if strings.HasPrefix(line, "# ") {
			continue
		}
		if name, ok := sectionNames[line]; ok {
			line = name
		}
		add(line)
	}
	if table != nil {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	text := strings.Join(lines, "\n")
	for heading, name := range sectionNames {
		if !strings.Contains(text, name+"\n") {
			return nil, fmt.Errorf("the configuration file has no section %q", heading)
		}
	}
	// md2man turns the first heading into the page header, so a title line takes that place and its output is cut off.
	rendered := md2man.Render([]byte("% \"X\" \"1\"\n" + text))
	i := bytes.Index(rendered, []byte(".TH "))
	if i < 0 {
		return nil, fmt.Errorf("the renderer wrote no page header")
	}
	rendered = rendered[i:]
	return rendered[bytes.IndexByte(rendered, '\n')+1:], nil
}

func splitRow(row string) []string {
	return strings.Split(strings.Trim(row, "| "), " | ")
}

// tableToList turns a Markdown table into a definition list, because a wide table does not fit in a terminal.
func tableToList(table []string) ([]string, error) {
	if len(table) < 2 {
		return nil, fmt.Errorf("table %q has no separator row", table)
	}
	header := splitRow(table[0])
	withDefault := false
	switch {
	case len(header) == 2:
	case len(header) == 3 && header[0] == "Key" && header[1] == "Default" && header[2] == "Meaning":
		withDefault = true
	default:
		return nil, fmt.Errorf("table header %q is not a 2-column header or Key, Default, Meaning", table[0])
	}
	var out []string
	for _, row := range table[2:] {
		cells := splitRow(row)
		if len(cells) != len(header) {
			return nil, fmt.Errorf("table row %q has %d cells, want %d", row, len(cells), len(header))
		}
		definition := cells[len(cells)-1]
		if withDefault {
			definition = "Default: " + cells[1] + ". " + definition
		}
		out = append(out, cells[0], ":   "+definition, "")
	}
	return out, nil
}
