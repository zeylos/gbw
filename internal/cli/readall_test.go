package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/test/diff"
)

// twoProfiles has the profile "default" (alice) and the profile "bob" (bob) in one directory tree.
type twoProfiles struct {
	alice, bob *diff.Runner
	shared     []string
	srv        *mockserver.Server
}

func newTwoProfiles(t *testing.T) *twoProfiles {
	t.Helper()
	if testing.Short() {
		t.Skip("starts agents")
	}
	root, err := diff.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	bin, pin, err := buildTools(root)
	if err != nil {
		t.Fatal(err)
	}
	mockserver.SetPortRange(19800, 19899)
	srv := mockserver.New(t, mockserver.Options{Flavor: mockserver.Vaultwarden})
	fixture := filepath.Join(root, "test", "fixture")
	srv.LoadFixture(fixture)
	var res seed.Result
	raw, err := os.ReadFile(filepath.Join(fixture, "seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonUnmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	mk := func(name string) *diff.Runner {
		for _, a := range res.Accounts {
			if a.Name != name {
				continue
			}
			r, err := diff.NewRunner(diff.RunnerOptions{Tool: diff.GBW(bin), Email: a.Email, Password: a.MasterPassword,
				BaseURL: srv.URL(), Pinentry: pin, Configure: true})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		t.Fatalf("no account %s", name)
		return nil
	}
	p := &twoProfiles{alice: mk("alice"), bob: mk("bob"), srv: srv}
	d := p.alice.Dir
	p.shared = []string{"XDG_CONFIG_HOME=" + d + "/config", "XDG_CACHE_HOME=" + d + "/cache",
		"XDG_DATA_HOME=" + d + "/data", "XDG_RUNTIME_DIR=" + d + "/run", "HOME=" + d + "/home"}
	t.Cleanup(func() {
		p.run(t, p.alice, nil, "none", "stop-agent", "--all-profiles")
		_ = p.alice.Close()
		_ = p.bob.Close()
		if out, _ := exec.Command("pgrep", "-fa", binPath+" .*agent").Output(); len(out) > 0 {
			t.Errorf("agent processes left:\n%s", out)
		}
	})
	// Bob's runner has bob's master password in its pinentry but works in the tree of alice.
	cfg := p.run(t, p.alice, nil, "ok", "config", "show")
	for _, k := range []string{"base_url", "pinentry"} {
		p.must(t, p.bob, "@PROFILE=bob", "ok", "config", "set", k, jsonString(t, cfg.out, k))
	}
	p.must(t, p.bob, "@PROFILE=bob", "ok", "config", "set", "email", "bob@example.com")
	p.must(t, p.alice, "", "ok", "unlock")
	p.must(t, p.bob, "@PROFILE=bob", "ok", "unlock")
	return p
}

type result struct {
	code     int
	out, err string
}

func (p *twoProfiles) run(t *testing.T, r *diff.Runner, env []string, preset string, args ...string) result {
	t.Helper()
	env = append(append([]string{}, p.shared...), env...)
	res, err := r.Exec(args, nil, env, preset)
	if err != nil {
		t.Fatal(err)
	}
	return result{res.Exit, string(res.Stdout), string(res.Stderr)}
}

func (p *twoProfiles) must(t *testing.T, r *diff.Runner, profile, preset string, args ...string) string {
	t.Helper()
	var env []string
	if profile != "" {
		env = []string{profile}
	}
	res := p.run(t, r, env, preset, args...)
	if res.code != 0 {
		t.Fatalf("%v: exit %d, stderr %q", args, res.code, res.err)
	}
	return res.out
}

func lines(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

func TestAllProfilesList(t *testing.T) {
	p := newTwoProfiles(t)
	one := lines(p.must(t, p.alice, "", "none", "list", "--fields", "name,user"))
	if strings.HasPrefix(one[0], "default\t") {
		t.Fatalf("single profile output has a profile column: %q", one[0])
	}
	all := lines(p.must(t, p.alice, "", "none", "list", "--all-profiles", "--fields", "name,user"))
	var github []string
	prev := ""
	for _, l := range all {
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			t.Fatalf("line %q", l)
		}
		if f[1] < prev {
			t.Fatalf("not sorted by name: %q after %q", f[1], prev)
		}
		prev = f[1]
		if f[1] == "github" {
			github = append(github, f[0]+":"+f[2])
		}
	}
	if len(all) <= len(one) || len(github) < 2 {
		t.Fatalf("alice %d lines, all %d lines, github %v", len(one), len(all), github)
	}
	seenDefault, seenBob := false, false
	for _, g := range github {
		if strings.HasPrefix(g, "bob:") {
			seenBob = true
			if seenDefault {
				t.Fatalf("ties must sort by profile name: %v", github)
			}
		} else {
			seenDefault = true
		}
	}
	if !seenBob {
		t.Fatalf("no bob entry in %v", github)
	}

	raw := p.must(t, p.alice, "", "none", "search", "github", "--all-profiles", "--raw")
	if !strings.HasPrefix(raw, "[\n  {\n    \"profile\": \"") || !strings.Contains(raw, `"profile": "bob"`) {
		t.Fatalf("raw output: %.200s", raw)
	}
	if n := p.must(t, p.alice, "", "none", "search", "github", "--all-profiles", "--fields", "name"); !strings.HasPrefix(n, "bob\tgithub\n") && !strings.Contains(n, "\nbob\tgithub\n") {
		t.Fatalf("search output: %s", n)
	}
}

func TestAllProfilesSkipsLockedAndStopped(t *testing.T) {
	p := newTwoProfiles(t)
	p.must(t, p.bob, "@PROFILE=bob", "ok", "lock")
	for _, l := range lines(p.must(t, p.alice, "", "none", "list", "--all-profiles")) {
		if strings.HasPrefix(l, "bob\t") {
			t.Fatalf("locked profile listed: %q", l)
		}
	}
	p.must(t, p.bob, "@PROFILE=bob", "ok", "stop-agent")
	res := p.run(t, p.alice, nil, "none", "list", "--all-profiles", "--fields", "id")
	if res.code != 0 || res.err != "WARN: profile bob was not searched: its agent is stopped\n" {
		t.Fatalf("exit %d, stderr %q", res.code, res.err)
	}
	if out := p.must(t, p.alice, "", "none", "profiles", "list"); !strings.Contains(out, "bob\t\t") || !strings.Contains(out, "stopped") {
		t.Fatalf("all-profiles list started an agent: %s", out)
	}
}

func TestAllProfilesGetAndCode(t *testing.T) {
	p := newTwoProfiles(t)
	if out := p.must(t, p.alice, "", "none", "get", "totp-bare", "--all-profiles"); out == "" {
		t.Fatal("alice entry not found")
	}
	if out := strings.TrimSpace(p.must(t, p.alice, "", "none", "get", "github", "bobuser", "--all-profiles")); out != "pw-bob-github" {
		t.Fatalf("bob entry: %q", out)
	}
	res := p.run(t, p.alice, nil, "none", "get", "github", "--all-profiles")
	if res.code != 1 || !strings.Contains(res.err, "multiple entries found: ") || !strings.Contains(res.err, "bob:bobuser@github") ||
		!strings.Contains(res.err, "default:") {
		t.Fatalf("multiple: exit %d, stderr %q", res.code, res.err)
	}
	res = p.run(t, p.alice, nil, "none", "get", "no-such-entry", "--all-profiles")
	if res.code != 1 || res.err != "gbw get: couldn't find entry for 'no-such-entry': no entry found\n" {
		t.Fatalf("none: exit %d, stderr %q", res.code, res.err)
	}
	if out := strings.TrimSpace(p.must(t, p.alice, "", "none", "code", "totp-bare", "--all-profiles")); len(out) != 6 {
		t.Fatalf("code: %q", out)
	}
	if res := p.run(t, p.alice, nil, "none", "get", "totp-bare", "--all-profiles", "--profile", "bob"); res.code != 2 {
		t.Fatalf("--profile with --all-profiles: exit %d", res.code)
	}
}

func repromptDialogues(t *testing.T, r *diff.Runner) int {
	t.Helper()
	log, err := r.PinentryLog()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range log {
		if strings.Contains(e.Desc, "Accessing this entry") {
			n++
		}
	}
	return n
}

// offlineAlice stops the agent of alice and the server, so that the next agent starts in offline mode: the db has
// a valid MAC and no sync succeeds.
func offlineAlice(t *testing.T, p *twoProfiles) (want []string) {
	t.Helper()
	want = lines(p.must(t, p.alice, "", "none", "list"))
	p.must(t, p.alice, "", "none", "stop-agent")
	p.srv.Close()
	p.must(t, p.alice, "", "ok", "unlock")
	return want
}

func TestOfflineModeListAndSearchAskNothing(t *testing.T) {
	p := newTwoProfiles(t)
	want := offlineAlice(t, p)
	got := lines(p.must(t, p.alice, "", "ok", "list"))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("list in offline mode differs: %d lines, want %d", len(got), len(want))
	}
	if out := p.must(t, p.alice, "", "ok", "search", "github", "--fields", "name,user"); !strings.Contains(out, "github\t") {
		t.Fatalf("search in offline mode: %q", out)
	}
	if n := repromptDialogues(t, p.alice); n != 0 {
		t.Fatalf("list and search asked %d times for the master password, want 0", n)
	}
	if out := p.must(t, p.alice, "", "ok", "get", "reprompt-entry"); strings.TrimSpace(out) != "pw-reprompt" {
		t.Fatalf("get of a flagged entry in offline mode: %q", out)
	}
	if n := repromptDialogues(t, p.alice); n != 1 {
		t.Fatalf("the flagged entry asked %d times for the master password, want 1", n)
	}
	if out := p.must(t, p.alice, "", "ok", "profiles", "list"); !strings.Contains(out, "unlocked (offline mode)") {
		t.Fatalf("profiles list does not show offline mode: %q", out)
	}
}

func TestOfflineModeRefusesWrites(t *testing.T) {
	p := newTwoProfiles(t)
	offlineAlice(t, p)
	res := p.run(t, p.alice, nil, "ok", "remove", "github")
	if res.code == 0 || !strings.Contains(res.err, "offline mode") || !strings.Contains(res.err, "gbw sync") {
		t.Fatalf("exit %d, stderr %q", res.code, res.err)
	}
}

func TestUnverifiedCacheRefusesReadsWithTheNewText(t *testing.T) {
	p := newTwoProfiles(t)
	p.must(t, p.alice, "", "none", "stop-agent")
	var file string
	_ = filepath.WalkDir(p.alice.Dir, func(path string, de os.DirEntry, err error) error {
		if err == nil && de.Type().IsRegular() {
			if b, _ := os.ReadFile(path); strings.Contains(string(b), `"mac"`) && strings.Contains(string(b), `"entries"`) {
				file = path
			}
		}
		return nil
	})
	if file == "" {
		t.Fatal("db file not found")
	}
	d, err := db.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	d.MAC = ""
	if err := d.Save(file); err != nil {
		t.Fatal(err)
	}
	p.srv.Close()
	p.must(t, p.alice, "", "ok", "unlock")
	res := p.run(t, p.alice, nil, "ok", "list")
	if res.code == 0 || !strings.Contains(res.err, "the local cache is not verified and the server is not reachable") ||
		!strings.Contains(res.err, "gbw sync") {
		t.Fatalf("exit %d, stderr %q", res.code, res.err)
	}
	if res.out != "" {
		t.Fatalf("stdout %q", res.out)
	}
	if out := p.must(t, p.alice, "", "ok", "profiles", "list"); !strings.Contains(out, "unlocked (cache not verified)") {
		t.Fatalf("profiles list does not show the unverified cache: %q", out)
	}
}
