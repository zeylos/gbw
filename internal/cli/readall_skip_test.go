package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bobConfigPath(t *testing.T, p *twoProfiles) string {
	t.Helper()
	var found []string
	_ = filepath.WalkDir(p.alice.Dir+"/config", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(path, "bob") && filepath.Base(path) == "config.json" {
			found = append(found, path)
		}
		return nil
	})
	if len(found) != 1 {
		t.Fatalf("bob config files: %v", found)
	}
	return found[0]
}

func TestAllProfilesSkipWarnings(t *testing.T) {
	p := newTwoProfiles(t)
	cmds := [][]string{{"get", "github", "--all-profiles"}, {"code", "totp-bare", "--all-profiles"},
		{"list", "--all-profiles"}, {"search", "github", "--all-profiles"}}
	const warn = "WARN: profile bob was not searched: "
	check := func(t *testing.T, reason string) {
		t.Helper()
		for _, c := range cmds {
			res := p.run(t, p.alice, nil, "none", c...)
			if n := strings.Count(res.err, warn+reason+"\n"); n != 1 {
				t.Errorf("%v: want one warning %q, stderr %q", c, reason, res.err)
			}
		}
	}
	t.Run("all running: no warning", func(t *testing.T) {
		for _, c := range cmds {
			if res := p.run(t, p.alice, nil, "none", c...); strings.Contains(res.err, "was not searched") {
				t.Errorf("%v: %q", c, res.err)
			}
		}
	})
	t.Run("match from other profile", func(t *testing.T) {
		res := p.run(t, p.alice, nil, "none", "get", "github", "bobuser", "--all-profiles")
		if res.code != 0 || !strings.Contains(res.err, "INFO: the entry comes from profile bob, not from profile default\n") {
			t.Fatalf("exit %d, stderr %q", res.code, res.err)
		}
		res = p.run(t, p.alice, nil, "none", "get", "totp-bare", "--all-profiles")
		if strings.Contains(res.err, "comes from") {
			t.Fatalf("default profile match is announced: %q", res.err)
		}
	})
	t.Run("locked", func(t *testing.T) {
		p.must(t, p.bob, "@PROFILE=bob", "none", "lock")
		check(t, "it is locked")
		p.must(t, p.bob, "@PROFILE=bob", "ok", "unlock")
	})
	t.Run("unreadable", func(t *testing.T) {
		cfg := bobConfigPath(t, p)
		orig, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(cfg, orig, 0o600)
		check(t, "its config is unreadable")
	})
	t.Run("stopped", func(t *testing.T) {
		p.must(t, p.bob, "@PROFILE=bob", "none", "stop-agent")
		check(t, "its agent is stopped")
	})
	t.Run("not logged in", func(t *testing.T) {
		p.must(t, p.bob, "@PROFILE=bob", "none", "config", "set", "email", "nobody@example.com")
		p.run(t, p.bob, []string{"@PROFILE=bob"}, "ok", "unlock")
		check(t, "it is not logged in")
	})
}
