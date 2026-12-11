//go:build oracle

package diff

import (
	"strings"
	"testing"
)

// TestItemKeyInterop edits an entry with an item key with gbw, then reads the vault with the real rbw. In rbw
// the same edit corrupts the entry; the gbw edit must leave a vault that rbw reads.
func TestItemKeyInterop(t *testing.T) {
	gbw, ok := GBWFromEnv()
	if !ok {
		t.Skip("GBW_BIN is not set")
	}
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	env := prepareEnv(t, root)
	acct, err := env.Account("alice")
	if err != nil {
		t.Fatal(err)
	}
	start := func(tool Tool) *Runner {
		r, err := NewRunner(RunnerOptions{Tool: tool, Email: acct.Email, Password: acct.MasterPassword,
			BaseURL: env.BaseURL, Pinentry: env.Pinentry, Configure: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		for _, c := range [][]string{{"unlock"}, {"sync"}} {
			if res, err := r.Exec(c, nil, nil, "ok"); err != nil || res.Exit != 0 {
				t.Fatalf("%s %v: %v %+v", tool.Name, c, err, res)
			}
		}
		return r
	}
	run := func(r *Runner, stdin string, args ...string) *Raw {
		t.Helper()
		res, err := r.Exec(args, []byte(stdin), nil, "ok")
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	g := start(gbw)
	if res := run(g, "pw-interop\nnotes interop\n", "edit", "itemkey-entry"); res.Exit != 0 {
		t.Fatalf("gbw edit: %+v %s", res, res.Stderr)
	}
	if res := run(g, "", "sync"); res.Exit != 0 {
		t.Fatalf("gbw sync: %s", res.Stderr)
	}
	if res := run(g, "", "get", "itemkey-entry", "--full"); res.Exit != 0 || !strings.HasPrefix(string(res.Stdout), "pw-interop\n") ||
		!strings.Contains(string(res.Stdout), "notes interop") {
		t.Fatalf("gbw get: %+v %s", res, res.Stderr)
	}

	r := start(RBW(root))
	res := run(r, "", "get", "itemkey-entry", "--full")
	if res.Exit != 0 || !strings.HasPrefix(string(res.Stdout), "pw-interop\n") || !strings.Contains(string(res.Stdout), "notes interop") {
		t.Fatalf("rbw get after the gbw edit: exit %d, stdout %q, stderr %q", res.Exit, res.Stdout, res.Stderr)
	}
	res = run(r, "", "list")
	if res.Exit != 0 || !strings.Contains(string(res.Stdout), "itemkey-entry\n") || !strings.Contains(string(res.Stdout), "gitlab\n") {
		t.Fatalf("rbw list after the gbw edit: exit %d, stderr %q", res.Exit, res.Stderr)
	}
	res = run(r, "", "history", "itemkey-entry")
	if res.Exit != 0 || !strings.Contains(string(res.Stdout), "pw-itemkey") {
		t.Fatalf("rbw history after the gbw edit: exit %d, stdout %q, stderr %q", res.Exit, res.Stdout, res.Stderr)
	}
	res = run(r, "", "get", "itemkey-entry", "--raw")
	if res.Exit != 0 || !strings.Contains(string(res.Stdout), `"password": "pw-interop"`) {
		t.Fatalf("rbw get --raw: %q %q", res.Stdout, res.Stderr)
	}
}
