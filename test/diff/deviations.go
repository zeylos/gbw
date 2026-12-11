package diff

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

// Deviation is an accepted difference between rbw and gbw. It applies to the scenarios whose key
// (group/name) matches Pattern (see path.Match: "*" does not cross "/").
type Deviation struct {
	Pattern string
	// Reason says why the difference is accepted. It must name the entry of DEVIATIONS.md.
	Reason string
	// Fields lists the compared parts that may differ: exit, stdout, stderr, dialogue, process.
	Fields []string
	// Normalise rewrites a copy of the record of the tool under test before the comparison. It maps a documented
	// difference of form (not of content) to the rbw form, so that the rest of the output is still compared exactly.
	Normalise func(got *golden.File)
	// Expect checks the record of the tool under test before the rewrite. It returns a text for a record that is not
	// the exact accepted result. Use it with Fields, so that the accepted fields still have an exact expectation.
	Expect func(got *golden.File) string
}

// Deviations lists the accepted differences. Add an entry only with an entry in DEVIATIONS.md.
var Deviations = []Deviation{
	{
		Pattern: "*/*",
		Reason:  "DEVIATIONS.md: Profiles. Config and data live under <root>/gbw/profiles/<name>; the form of the path differs, the text around it is compared.",
		Normalise: func(got *golden.File) {
			got.Stderr = profilePathRE.ReplaceAllFunc(got.Stderr, func(m []byte) []byte {
				sub := profilePathRE.FindSubmatch(m)
				if string(sub[2]) == "default" {
					return append(append([]byte{}, sub[1]...), "/rbw/config.json"...)
				}
				return append(append([]byte{}, sub[1]...), ("/rbw-" + string(sub[2]) + "/config.json")...)
			})
		},
	},
	{
		Pattern: "config/unset-sync-interval",
		Reason:  "DEVIATIONS.md: Config unset sync_interval. rbw refuses the key; gbw resets it to 3600.",
		Fields:  []string{"exit", "stderr"},
	},
	{
		Pattern: "auth/*",
		Reason: "DEVIATIONS.md: Pinentry failure texts; Network error text. The texts of the Go pinentry runner and the Go HTTP client " +
			"are mapped to the rbw texts of the same failure; the text around them is compared.",
		Normalise: func(got *golden.File) {
			for _, r := range failureTexts {
				got.Stderr = r.re.ReplaceAll(got.Stderr, []byte(r.to))
			}
		},
	},
	{
		Pattern: "auth/unlock-pinentry-env-tty-empty",
		Reason:  "DEVIATIONS.md: Terminal name. An empty GBW_TTY gives no --ttyname argument; rbw passes --ttyname with an empty value.",
		Fields:  []string{"process"},
	},
	{
		Pattern: "misc/version*",
		Reason:  "DEVIATIONS.md: Version text. gbw has its own version number; the form `gbw <version>` is compared.",
		Normalise: func(got *golden.File) {
			got.Stdout = versionRE.ReplaceAll(got.Stdout, []byte("rbw 1.15.0\n"))
		},
	},
	completionDeviation("bash", func(out string) bool {
		return !strings.Contains(out, "compgen -W") && strings.Contains(out, "[[ $line == \"$cur\"* ]]")
	}),
	completionDeviation("zsh", func(out string) bool { return strings.Contains(out, "compadd -- ") && !strings.Contains(out, "eval ") }),
	completionDeviation("fish", func(out string) bool {
		return !strings.Contains(out, "string match -er") && strings.Contains(out, "string split \\t -- ")
	}),
	{
		Pattern: "misc/completions-powershell", Fields: []string{"stdout"},
		Reason: "DEVIATIONS.md: Completions. The generator is cobra, not clap.",
	},
	{
		Pattern: "misc/completions-elvish", Fields: []string{"exit", "stdout", "stderr"},
		Reason: "DEVIATIONS.md: Completions. Cobra has no elvish generator; gbw gen-completions elvish fails with exit code 1.",
	},
	{
		Pattern: "misc/completions-nushell", Fields: []string{"exit", "stdout", "stderr"},
		Reason: "DEVIATIONS.md: Completions. Cobra has no nushell generator; gbw gen-completions nushell fails with exit code 1.",
	},
	{
		Pattern: "misc/completions-fig", Fields: []string{"exit", "stdout", "stderr"},
		Reason: "DEVIATIONS.md: Completions. Cobra has no fig generator; gbw gen-completions fig fails with exit code 1.",
	},
	{
		Pattern: "config/show-*",
		Reason:  "DEVIATIONS.md: Config keys. config show prints the gbw keys after the rbw keys; the rbw part is compared.",
		Normalise: func(got *golden.File) {
			got.Stdout = stripGBWConfigKeys(got.Stdout)
		},
	},
	{
		Pattern: "get/reprompt-crash",
		Reason:  "DEVIATIONS.md: Pinentry failure texts. The Go pinentry runner text is mapped to the rbw text of the same failure.",
		Normalise: func(got *golden.File) {
			for _, r := range failureTexts {
				got.Stderr = r.re.ReplaceAll(got.Stderr, []byte(r.to))
			}
		},
	},
	{
		Pattern: "get/reprompt-garbage",
		Reason:  "DEVIATIONS.md: Pinentry failure texts. The Go pinentry runner text is mapped to the rbw text of the same failure.",
		Normalise: func(got *golden.File) {
			for _, r := range failureTexts {
				got.Stderr = r.re.ReplaceAll(got.Stderr, []byte(r.to))
			}
		},
	},
	{
		Pattern:   "get/reprompt-org-*cancel",
		Reason:    "DEVIATIONS.md: Reprompt scope. The notes of a flagged entry need the master password in gbw: a failed reprompt adds one WARN line for the notes.",
		Normalise: dropNotesWarn,
	},
	{
		Pattern:   "get/reprompt-org-wrong3",
		Reason:    "DEVIATIONS.md: Reprompt scope. The notes of a flagged entry need the master password in gbw: a failed reprompt adds one WARN line for the notes.",
		Normalise: dropNotesWarn,
	},
	{
		Pattern:   "get/reprompt-org-no-rule",
		Reason:    "DEVIATIONS.md: Reprompt scope. The notes of a flagged entry need the master password in gbw: a failed reprompt adds one WARN line for the notes.",
		Normalise: dropNotesWarn,
	},
	{
		Pattern:   "get/*reprompt*",
		Reason:    "DEVIATIONS.md: Reprompt dialogue text. The gbw dialogue has Entry and Requester lines before the rbw text; they are removed before the comparison.",
		Normalise: dropRepromptBlock,
	},
	{
		Pattern:   "history/*reprompt*",
		Reason:    "DEVIATIONS.md: Reprompt dialogue text. The gbw dialogue has Entry and Requester lines before the rbw text; they are removed before the comparison.",
		Normalise: dropRepromptBlock,
	},
	{
		Pattern:   "mutate/*reprompt*",
		Reason:    "DEVIATIONS.md: Reprompt dialogue text. The gbw dialogue has Entry and Requester lines before the rbw text; they are removed before the comparison.",
		Normalise: dropRepromptBlock,
	},
	{
		Pattern:   "auth/get-reprompt-pinentry-env",
		Reason:    "DEVIATIONS.md: Reprompt dialogue text. The gbw dialogue has Entry and Requester lines before the rbw text; they are removed before the comparison.",
		Normalise: dropRepromptBlock,
	},
	{
		Pattern: "get/clipboard-full",
		Reason:  "DEVIATIONS.md: Clipboard with `--full` or `--raw`. gbw refuses the flag pair with a usage error.",
		Fields:  []string{"exit", "stdout", "stderr"},
		Expect:  clipboardConflict("--full"),
	},
	{
		Pattern: "get/clipboard-raw",
		Reason:  "DEVIATIONS.md: Clipboard with `--full` or `--raw`. gbw refuses the flag pair with a usage error.",
		Fields:  []string{"exit", "stdout", "stderr"},
		Expect:  clipboardConflict("--raw"),
	},
	{
		Pattern: "search/single-space",
		Reason:  "DEVIATIONS.md: Reprompt scope. search never asks for the master password: the notes of a flagged entry are not searched.",
		Normalise: func(got *golden.File) {
			got.Stdout = insertSorted(got.Stdout, "org-reprompt-entry")
		},
	},
	{
		Pattern: "search/org-reprompt-notes",
		Reason:  "DEVIATIONS.md: Reprompt scope. search never asks for the master password: the notes of a flagged entry are not searched.",
		Normalise: func(got *golden.File) {
			if len(got.Stdout) == 0 {
				got.Stdout = []byte("org-reprompt-entry\torgcareful\tLogin\n")
			}
		},
	},
}

// repromptBlockRE matches the entry lines and the requester line of the gbw reprompt text, and the empty line after
// them, inside a dialogue line that holds the text in Go quoted form. rbw has no such lines.
var repromptBlockRE = regexp.MustCompile(`desc="Entr(?:y: {5}|ies: {3})(?:[^"\\]|\\.)*?\\n(?:Requester: (?:[^"\\]|\\.)*?\\n)?\\n`)

// clipboardConflict accepts only the exact gbw result of get --clipboard with flag: exit code 2, empty stdout, and a
// first stderr line that names both flags. rbw ignores the clipboard flag with --full and --raw, so the fields differ
// by design (DEVIATIONS.md, Clipboard with `--full` or `--raw`).
func clipboardConflict(flag string) func(*golden.File) string {
	return func(got *golden.File) string {
		first, _, _ := strings.Cut(string(got.Stderr), "\n")
		switch {
		case got.Exit != 2:
			return fmt.Sprintf("exit code %d, want 2", got.Exit)
		case len(got.Stdout) != 0:
			return fmt.Sprintf("stdout %q, want empty", got.Stdout)
		case !strings.Contains(first, "'--clipboard'") || !strings.Contains(first, "'"+flag+"'"):
			return fmt.Sprintf("stderr %q does not name '--clipboard' and '%s'", first, flag)
		}
		return ""
	}
}

// dropRepromptBlock removes exactly the new Entry, Entries and Requester lines (and the empty line after them) from
// the description of each dialogue line. The rest of the dialogue is compared as it is.
func dropRepromptBlock(got *golden.File) {
	for i := range got.Extra {
		if got.Extra[i].Name == "dialogue" {
			got.Extra[i].Data = repromptBlockRE.ReplaceAll(got.Extra[i].Data, []byte(`desc="`))
		}
	}
}

const notesWarn = "WARN: failed to decrypt notes: "
const passwordWarn = "WARN: failed to decrypt password: "

// dropNotesWarn removes the notes WARN line that gbw prints before the password WARN line with the same cause.
func dropNotesWarn(got *golden.File) {
	ls := strings.Split(string(got.Stderr), "\n")
	var out []string
	for i, l := range ls {
		if cause, ok := strings.CutPrefix(l, notesWarn); ok && i+1 < len(ls) && ls[i+1] == passwordWarn+cause {
			continue
		}
		out = append(out, l)
	}
	got.Stderr = []byte(strings.Join(out, "\n"))
}

// insertSorted adds one line to a sorted list of lines at its byte order position, unless it is there.
func insertSorted(b []byte, line string) []byte {
	ls := lines(b)
	if has(ls, line) {
		return b
	}
	i := 0
	for i < len(ls) && ls[i] < line {
		i++
	}
	ls = append(ls[:i], append([]string{line}, ls[i:]...)...)
	return []byte(strings.Join(ls, "\n") + "\n")
}

var failureTexts = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`pinentry: program "[^"]*" not found: [^\n]*`), "error spawning pinentry: No such file or directory (os error 2)"},
	{regexp.MustCompile(`pinentry exited before the end of the dialogue`), "error reading pinentry output: unexpected EOF"},
	{regexp.MustCompile(`pinentry: assuan: malformed response line`), `failed to parse pinentry output ("this is not an assuan reply\n")`},
	{regexp.MustCompile(`Post "([^"]*)": dial tcp [^\n]*: connect: connection refused`),
		"error making api request: error sending request for url ($1): client error (Connect): tcp connect error: Connection refused (os error 111)"},
}

var versionRE = regexp.MustCompile(`\Agbw \S+\n\z`)

var profilePathRE = regexp.MustCompile(`(<tmp>/config)/gbw/profiles/([A-Za-z0-9_-]+)/config\.json`)

// gbwConfigKeys are the keys of `config show` that rbw does not have.
var gbwConfigKeys = []string{"clipboard_timeout", "two_factor_order", "webauthn_origin", "allow_insecure_http",
	"allow_weak_kdf", "allow_legacy_tls_curves", "allow_tls12", "ssh_confirm", "allow_weak_ssh_rsa", "logout_timeout", "unlock_method"}

// stripGBWConfigKeys removes the gbw-only keys from the one-level JSON object of `config show`. The text of gbw must be
// valid JSON. Only the comma of the last remaining key line is removed, and only when a gbw key line followed it at the
// end. The result must be valid JSON too; if not, the output is returned unchanged with a marker so that the comparison fails.
func stripGBWConfigKeys(b []byte) []byte {
	if !json.Valid(b) {
		return b
	}
	lines := strings.Split(string(b), "\n")
	var keep []string
	droppedLast := false // the last key line before "}" was a gbw key
	skipping := false
	for _, l := range lines {
		if skipping {
			if strings.HasPrefix(l, "  ]") || strings.HasPrefix(l, "  }") {
				skipping = false
			}
			continue
		}
		drop := false
		for _, k := range gbwConfigKeys {
			if strings.HasPrefix(l, `  "`+k+`":`) {
				drop = true
				t := strings.TrimSuffix(l, ",")
				skipping = strings.HasSuffix(t, "[") || strings.HasSuffix(t, "{")
			}
		}
		if drop {
			droppedLast = true
			continue
		}
		if strings.HasPrefix(l, `  "`) {
			droppedLast = false
		}
		keep = append(keep, l)
	}
	if droppedLast {
		for i := len(keep) - 1; i > 0; i-- {
			if strings.HasPrefix(keep[i], "  \"") {
				keep[i] = strings.TrimSuffix(keep[i], ",")
				break
			}
		}
	}
	out := []byte(strings.Join(keep, "\n"))
	if !json.Valid(out) {
		return append([]byte("<gbw config show: invalid JSON after removing the gbw keys>\n"), b...)
	}
	return out
}

// UsageClass is the one built-in class of accepted differences. The usage and help text of the two
// tools comes from clap (rbw) and cobra (gbw), so the text differs. It is compared by class:
//   - stderr of a scenario where rbw exits with code 2 (a clap usage error): both sides must be non-empty.
//   - stdout of a --help, -h or help call: both sides must be non-empty.
//
// The exit code is always compared exactly. Shell completion scripts and --version are not in the class.
const UsageClass = "usage"

func (d Deviation) matches(key string) bool {
	ok, err := path.Match(d.Pattern, key)
	return err == nil && ok
}

func allowed(devs []Deviation, key, field string) bool {
	for _, d := range devs {
		if !d.matches(key) {
			continue
		}
		for _, f := range d.Fields {
			if f == field {
				return true
			}
		}
	}
	return false
}

// isHelpCall reports whether the arguments ask for help text.
func isHelpCall(args []string) bool {
	for i, a := range args {
		if a == "--" {
			return false
		}
		if a == "--help" || a == "-h" {
			return true
		}
		if i == 0 && a == "help" {
			return true
		}
	}
	return false
}

// completionDeviation accepts a different script (cobra, not clap). The behaviour test
// TestCompletion* in internal/cli runs the script on hostile entry names. Here the runner only
// rejects a script that lost the safe form: an unsafe script gets a wrong exit code, which fails.
func completionDeviation(shell string, safe func(out string) bool) Deviation {
	return Deviation{
		Pattern: "misc/completions-" + shell, Fields: []string{"stdout"},
		Reason: "DEVIATIONS.md: Completions. The generator is cobra, not clap; gbw adds safe copies of the rbw dynamic snippets " +
			"(entry names are never evaluated); TestCompletion* in internal/cli is the guard.",
		Normalise: func(got *golden.File) {
			out := string(got.Stdout)
			if i := strings.Index(out, "# Adapted from rbw"); i >= 0 {
				out = out[i:]
			}
			if !safe(out) {
				got.Exit = -1
			}
		},
	}
}
