package diff

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

var toolWord = regexp.MustCompile(`\b(rbw|gbw)\b`)

// Neutral replaces the tool name (rbw or gbw) by <tool>. The offline test of gbw must apply it to the
// stdout, the stderr and the dialogue of both sides. The golden files keep the text 127.0.0.1 (the
// server host in the pinentry description) and the directory names of the tool (config/rbw/), so the
// mock server of the offline test must listen on 127.0.0.1 and Neutral must cover the names.
func Neutral(b []byte) []byte { return toolWord.ReplaceAll(b, []byte("<tool>")) }

// CompareTools compares the record of the oracle with the record of the tool under test.
// It returns one line for each difference that Deviations and UsageClass do not accept.
func CompareTools(sc *Scenario, want, got *golden.File) []string {
	return compareWith(sc, want, got, Deviations)
}

// Via says how a record passed the comparison.
type Via string

const (
	ViaExact     Via = "exact"
	ViaFields    Via = "fields"
	ViaNormalise Via = "normalise"
	ViaFail      Via = "fail"
)

// CompareVia is CompareTools with the way of the pass: exact (no deviation used), through a Normalise rewrite only,
// or through a Fields deviation (alone or with a rewrite).
func CompareVia(sc *Scenario, want, got *golden.File) ([]string, Via) {
	if len(compareWith(sc, want, got, nil)) == 0 {
		return nil, ViaExact
	}
	out := compareWith(sc, want, got, Deviations)
	if len(out) != 0 {
		return out, ViaFail
	}
	var normOnly []Deviation
	for _, d := range Deviations {
		d.Fields = nil
		normOnly = append(normOnly, d)
	}
	if len(compareWith(sc, want, got, normOnly)) == 0 {
		return nil, ViaNormalise
	}
	return nil, ViaFields
}

var (
	optionRE     = regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	quotedRE     = regexp.MustCompile(`'([^']+)'`)
	subcommandRE = regexp.MustCompile(`(?m)^  ([a-z][a-z0-9-]*)(?:\s|$)`)
)

// usageNames returns the flags, arguments and subcommands that the clap message names in its first line.
func usageNames(stderr []byte) []string {
	first, _, _ := strings.Cut(string(stderr), "\n")
	var out []string
	for _, m := range quotedRE.FindAllStringSubmatch(first, -1) {
		out = append(out, strings.Fields(m[1])[0])
	}
	return out
}

// helpNames returns the options and the subcommands that a help text of rbw names.
func helpNames(help []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, o := range optionRE.FindAll(help, -1) {
		add(string(o))
	}
	if _, cmds, ok := strings.Cut(string(help), "Commands:\n"); ok {
		section, _, _ := strings.Cut(cmds, "\n\n")
		for _, m := range subcommandRE.FindAllStringSubmatch(section, -1) {
			add(m[1])
		}
	}
	return out
}

func compareWith(sc *Scenario, want, got *golden.File, devs []Deviation) []string {
	var out []string
	for _, d := range devs {
		if d.Expect != nil && d.matches(sc.Key()) {
			if msg := d.Expect(got); msg != "" {
				out = append(out, "expect: "+msg)
			}
		}
		if d.Normalise != nil && d.matches(sc.Key()) {
			c := *got
			d.Normalise(&c)
			got = &c
		}
	}
	add := func(field, format string, args ...any) {
		if !allowed(devs, sc.Key(), field) {
			out = append(out, field+": "+fmt.Sprintf(format, args...))
		}
	}
	if want.Exit != got.Exit {
		add("exit", "exit code %d, want %d", got.Exit, want.Exit)
	}
	if isHelpCall(sc.Args) && want.Exit == 0 {
		if len(want.Stdout) == 0 || len(got.Stdout) == 0 {
			add("stdout", "help text is empty on one side (class %s): want %q, got %q", UsageClass, want.Stdout, got.Stdout)
		} else {
			for _, n := range helpNames(want.Stdout) {
				if !bytes.Contains(got.Stdout, []byte(n)) {
					add("stdout", "help text of gbw does not name %q (class %s)", n, UsageClass)
				}
			}
		}
	} else if !bytes.Equal(Neutral(want.Stdout), Neutral(got.Stdout)) {
		add("stdout", "differs:\n%s", golden.Compare(&golden.File{Stdout: Neutral(want.Stdout)}, &golden.File{Stdout: Neutral(got.Stdout)}))
	}
	if want.Exit == 2 {
		if len(want.Stderr) == 0 || len(got.Stderr) == 0 {
			add("stderr", "usage error text is empty on one side (class %s): want %q, got %q", UsageClass, want.Stderr, got.Stderr)
		} else {
			for _, n := range usageNames(want.Stderr) {
				if !bytes.Contains(got.Stderr, []byte(n)) {
					add("stderr", "usage error of gbw does not name %q (class %s): %q", n, UsageClass, got.Stderr)
				}
			}
		}
	} else if !bytes.Equal(Neutral(want.Stderr), Neutral(got.Stderr)) {
		add("stderr", "differs:\n%s", golden.Compare(&golden.File{Stdout: Neutral(want.Stderr)}, &golden.File{Stdout: Neutral(got.Stderr)}))
	}
	wx, gx := extras(want), extras(got)
	for _, name := range []string{"account", "setup", "pinentry", "prep"} {
		if !bytes.Equal(wx[name], gx[name]) {
			add(name, "section differs")
		}
	}
	for name, field := range map[string]string{"dialogue": "dialogue", "pinentry-process": "process"} {
		if !bytes.Equal(Neutral(wx[name]), Neutral(gx[name])) {
			add(field, "%s differs:\n%s", name,
				golden.Compare(&golden.File{Stdout: Neutral(wx[name])}, &golden.File{Stdout: Neutral(gx[name])}))
		}
	}
	return out
}

func extras(f *golden.File) map[string][]byte {
	m := map[string][]byte{}
	for _, s := range f.Extra {
		m[s.Name] = s.Data
	}
	return m
}
