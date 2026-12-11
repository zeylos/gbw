package cli

import (
	"bytes"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Execute(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersion(t *testing.T) {
	for _, flag := range []string{"--version", "-V"} {
		code, out, errs := run(t, flag)
		if code != 0 || !strings.HasPrefix(out, "gbw ") || errs != "" {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", flag, code, out, errs)
		}
	}
}

func TestUsageErrorsExit2(t *testing.T) {
	for _, args := range [][]string{
		{}, {"bogus"}, {"--bogus"}, {"config"}, {"config", "bogus"}, {"config", "set", "email"}, {"config", "show", "extra"},
		{"get"}, {"get", "a", "b", "c"}, {"get", "--folder"}, {"search"}, {"generate"}, {"generate", "x"}, {"generate", "-5"},
		{"generate", "5", "--diceware", "--no-symbols"}, {"gen-completions", "tcsh"}, {"gen-completions", "BASH"},
		{"gen-completions"}, {"help", "bogus"}, {"login", "extra"}, {"add"}, {"add", "a", "--uri"}, {"list", "x"},
	} {
		code, out, errs := run(t, args...)
		if code != 2 || out != "" || errs == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

func TestHelpExit0(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"help", "get"}, {"get", "--help"}, {"config", "set", "-h"}, {"help", "help"}} {
		code, out, errs := run(t, args...)
		if code != 0 || out == "" || errs != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}

func TestAliases(t *testing.T) {
	root := NewRootCmd()
	for alias, name := range map[string]string{"ls": "list", "totp": "code", "gen": "generate", "rm": "remove"} {
		c, _, err := root.Find([]string{alias})
		if err != nil || c.Name() != name {
			t.Errorf("alias %s: %v %v", alias, c, err)
		}
	}
}

func TestEntryCommandsRuntimeError(t *testing.T) {
	code, _, errs := run(t, "history", "x")
	if code != 1 || !strings.Contains(errs, "gbw history: ") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestAllProfilesOnlyOnAllowedCommands(t *testing.T) {
	root := NewRootCmd()
	allowed := map[string]bool{"list": true, "search": true, "get": true, "code": true, "lock": true, "stop-agent": true}
	for _, c := range root.Commands() {
		has := c.Flags().Lookup("all-profiles") != nil
		if has != allowed[c.Name()] {
			t.Errorf("%s: all-profiles flag is %v", c.Name(), has)
		}
	}
}
