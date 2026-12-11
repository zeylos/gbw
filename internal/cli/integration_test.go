package cli

import (
	"errors"
	"time"

	"github.com/zeylos/gbw/internal/session"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/test/diff"
)

type itEnv struct {
	r    *diff.Runner
	root string
	srv  *mockserver.Server
}

func newITEnv(t *testing.T) *itEnv { return newITEnvWith(t, "") }

// newITEnvWith runs the tool from the file at binCopy when it is not empty: the test can then replace the file.
func newITEnvWith(t *testing.T, binCopy string) *itEnv {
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
	if binCopy != "" {
		bin = binCopy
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
	var alice *seed.Account
	for i := range res.Accounts {
		if res.Accounts[i].Name == "alice" {
			alice = &res.Accounts[i]
		}
	}
	r, err := diff.NewRunner(diff.RunnerOptions{Tool: diff.GBW(bin), Email: alice.Email, Password: alice.MasterPassword,
		BaseURL: srv.URL(), Pinentry: pin, Configure: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &itEnv{r: r, root: root, srv: srv}
	t.Cleanup(func() {
		e.run(t, nil, "stop-agent", "--all-profiles")
		_ = r.Close()
		out, _ := exec.Command("pgrep", "-fa", bin+" .*agent").Output()
		if len(out) > 0 {
			t.Errorf("agent processes left:\n%s", out)
		}
	})
	return e
}

func (e *itEnv) run(t *testing.T, env []string, args ...string) (int, string, string) {
	t.Helper()
	res, err := e.r.Exec(args, nil, env, "ok")
	if err != nil {
		t.Fatal(err)
	}
	return res.Exit, string(res.Stdout), string(res.Stderr)
}

func (e *itEnv) must(t *testing.T, env []string, args ...string) string {
	t.Helper()
	code, out, errs := e.run(t, env, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d, stderr %q", args, code, errs)
	}
	return out
}

func TestProfilesAndAllProfilesCommands(t *testing.T) {
	e := newITEnv(t)
	second := []string{"@PROFILE=second"}
	for _, kv := range [][]string{{"email", "alice@example.com"}, {"base_url", strings.TrimSpace(e.must(t, nil, "config", "show"))}} {
		_ = kv
	}
	// The second profile takes the config of the first one.
	cfg := e.must(t, nil, "config", "show")
	for _, k := range []string{"email", "base_url", "pinentry"} {
		v := jsonString(t, cfg, k)
		e.must(t, second, "config", "set", k, v)
	}

	lines := func() []string {
		return strings.Split(strings.TrimRight(e.must(t, nil, "profiles", "list"), "\n"), "\n")
	}
	got := lines()
	if len(got) != 2 {
		t.Fatalf("profiles list: %q", got)
	}
	for i, name := range []string{"default", "second"} {
		f := strings.Split(got[i], "\t")
		if len(f) != 5 || f[0] != name || f[4] != "stopped" || f[3] != "alice@example.com" {
			t.Fatalf("line %d: %q", i, got[i])
		}
	}
	if !strings.HasPrefix(got[0], "default\t*\t") || strings.Split(got[1], "\t")[1] != "" {
		t.Fatalf("default marker: %q", got)
	}

	e.must(t, nil, "unlock")
	e.must(t, second, "unlock")
	state := func() string {
		var s []string
		for _, l := range lines() {
			s = append(s, strings.Split(l, "\t")[4])
		}
		return strings.Join(s, ",")
	}
	if s := state(); s != "unlocked,unlocked" {
		t.Fatalf("state %s", s)
	}
	e.must(t, nil, "lock", "--all-profiles")
	if s := state(); s != "locked,locked" {
		t.Fatalf("state after lock --all-profiles %s", s)
	}
	if code, _, _ := e.run(t, nil, "unlocked"); code != 1 {
		t.Fatalf("unlocked exit %d", code)
	}
	if code, _, errs := e.run(t, second, "lock", "--all-profiles", "--profile", "second"); code != 2 {
		t.Fatalf("--profile with --all-profiles: exit %d, stderr %q", code, errs)
	}
	e.must(t, second, "stop-agent")
	if s := state(); s != "locked,stopped" {
		t.Fatalf("state after stop-agent %s", s)
	}
	e.must(t, nil, "stop-agent", "--all-profiles")
	if s := state(); s != "stopped,stopped" {
		t.Fatalf("state after stop-agent --all-profiles %s", s)
	}
	// Nothing runs: both commands are silent and succeed, and they start no agent.
	for _, c := range []string{"lock", "stop-agent"} {
		if out := e.must(t, nil, c, "--all-profiles"); out != "" {
			t.Fatalf("%s --all-profiles prints %q", c, out)
		}
	}
	if s := state(); s != "stopped,stopped" {
		t.Fatalf("an all-profiles command started an agent: %s", s)
	}

	e.must(t, nil, "profiles", "default", "second")
	if got := strings.TrimSpace(e.must(t, nil, "profiles", "default")); got != "second" {
		t.Fatalf("default profile %q", got)
	}
	if !strings.HasPrefix(lines()[1], "second\t*\t") {
		t.Fatalf("marker: %q", lines())
	}
	e.must(t, nil, "profiles", "add", "third")
	e.must(t, nil, "profiles", "remove", "third")
	if code, _, errs := e.run(t, nil, "profiles", "remove", "third"); code != 1 || !strings.HasPrefix(errs, "gbw profiles remove: ") {
		t.Fatalf("remove twice: exit %d, stderr %q", code, errs)
	}
	if code, _, errs := e.run(t, []string{"@PROFILE=bad name"}, "config", "show"); code != 1 || !strings.Contains(errs, "invalid profile name") {
		t.Fatalf("invalid profile: exit %d, stderr %q", code, errs)
	}
}

func TestPurgeRemovesDB(t *testing.T) {
	e := newITEnv(t)
	e.must(t, nil, "unlock")
	e.must(t, nil, "lock")
	var dbs []string
	filepath.Walk(e.r.Dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".json") && strings.Contains(p, "cache") || err == nil && strings.HasSuffix(p, ".json") && strings.Contains(p, "/data/") {
			dbs = append(dbs, p)
		}
		return nil
	})
	if len(dbs) != 1 {
		t.Fatalf("db files: %v", dbs)
	}
	n := time.Now().Unix()
	if err := session.Save(filepath.Dir(dbs[0]), session.State{LastUseUnix: n, DeadlineUnix: n + 600, WrittenUnix: n}); err != nil {
		t.Fatal(err)
	}
	e.must(t, nil, "purge")
	if _, err := os.Stat(dbs[0]); !os.IsNotExist(err) {
		t.Fatalf("db file still there: %v", err)
	}
	if _, err := session.Load(filepath.Dir(dbs[0])); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("session file still there: %v", err)
	}
	e.must(t, nil, "purge")
}

func TestImportRBW(t *testing.T) {
	e := newITEnv(t)
	cfgRoot := filepath.Join(e.r.Dir, "config")
	dataRoot := filepath.Join(e.r.Dir, "data")
	write := func(dir, name, content string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	id := "11111111-2222-4333-8444-555555555555"
	write(filepath.Join(cfgRoot, "rbw"), "config.json", `{"email":"u@example.com","base_url":"https://vault.example.com","lock_timeout":600}`)
	write(filepath.Join(dataRoot, "rbw"), "device_id", id)
	write(filepath.Join(cfgRoot, "rbw-work"), "config.json", `{"email":"w@example.com"}`)

	out := e.must(t, nil, "import-rbw", "--as", "imported")
	if !strings.Contains(out, `into gbw profile "imported"`) {
		t.Fatalf("output %q", out)
	}
	shown := e.must(t, []string{"@PROFILE=imported"}, "config", "show")
	if jsonString(t, shown, "email") != "u@example.com" || !strings.Contains(shown, `"lock_timeout": 600`) {
		t.Fatalf("imported config: %s", shown)
	}
	if code, _, errs := e.run(t, nil, "import-rbw", "--as", "imported"); code != 1 || !strings.Contains(errs, "use force") {
		t.Fatalf("second import: exit %d, stderr %q", code, errs)
	}
	e.must(t, nil, "import-rbw", "--as", "imported", "--force")
	e.must(t, nil, "import-rbw", "--profile", "work")
	if !strings.Contains(e.must(t, []string{"@PROFILE=work"}, "config", "show"), "w@example.com") {
		t.Fatal("profile work not imported")
	}
	if code, _, _ := e.run(t, nil, "import-rbw", "--profile", "nope"); code != 1 {
		t.Fatalf("unknown rbw profile: exit %d", code)
	}
	if code, _, _ := e.run(t, nil, "import-rbw", "--all", "--as", "x"); code != 2 {
		t.Fatalf("--all with --as: exit %d", code)
	}
	b, err := os.ReadFile(filepath.Join(cfgRoot, "rbw", "config.json"))
	if err != nil || !strings.Contains(string(b), "vault.example.com") {
		t.Fatalf("rbw file changed: %v", err)
	}
}

// rbw 1.15.0 prints this for a 429 answer to the token request (recorded in
// internal/mockserver/rbw_429_test.go); the Runner replaces the tool name by gbw.
func TestLoginTooManyRequestsMatchesRBW(t *testing.T) {
	e := newITEnv(t)
	h := e.srv.Fault(mockserver.TooManyRequests(1).On("POST", "/identity/connect/token"))
	code, _, errs := e.run(t, nil, "login")
	want := "gbw login: failed to log in to bitwarden instance: api request returned error: 429\n"
	if code != 1 || errs != want {
		t.Fatalf("exit %d stderr %q, want %q", code, errs, want)
	}
	if h.Fired() != 1 {
		t.Fatalf("gbw sent %d token requests for one login, rbw sends 1", h.Fired())
	}
}

func TestRemoveMovesToTrashAndPermanentDeletes(t *testing.T) {
	e := newITEnv(t)
	acct := e.srv.Account("alice@example.com")
	if acct == nil {
		t.Skip("fixture account differs")
	}
	e.must(t, nil, "unlock")
	idOf := func(name string) string {
		for _, l := range strings.Split(e.must(t, nil, "list", "--fields", "id,name"), "\n") {
			if f := strings.Split(l, "\t"); len(f) == 2 && f[1] == name {
				return f[0]
			}
		}
		t.Fatalf("entry %q not listed", name)
		return ""
	}
	trashID, permID := idOf("empty-card"), idOf("empty-note")

	if out := e.must(t, nil, "remove", "empty-card"); out != "" {
		t.Fatalf("remove prints %q", out)
	}
	if c := acct.Cipher(trashID); c == nil || c["deletedDate"] == nil {
		t.Fatalf("remove must move the entry to the trash: %v", c)
	}
	if code, _, _ := e.run(t, nil, "get", "empty-card"); code == 0 {
		t.Fatal("a trashed entry must not be found")
	}
	for _, l := range strings.Split(e.must(t, nil, "list"), "\n") {
		if l == "empty-card" {
			t.Fatal("a trashed entry must not be listed")
		}
	}

	if out := e.must(t, nil, "remove", "--permanent", "empty-note"); out != "" {
		t.Fatalf("remove --permanent prints %q", out)
	}
	if acct.Cipher(permID) != nil {
		t.Fatal("remove --permanent must delete the entry for good")
	}
}

const oldVersion = "0.0.1-old"

// upgradedEnv starts an agent of an old version and then replaces the program file with the current build.
func upgradedEnv(t *testing.T) *itEnv {
	t.Helper()
	root, err := diff.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := buildTools(root); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gbw")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-ldflags", "-X github.com/zeylos/gbw/internal/version.version="+oldVersion, "-o", oldBin, "./cmd/gbw")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build old gbw: %v: %s", err, out)
	}
	e := newITEnvWith(t, oldBin)
	e.must(t, nil, "unlock")
	cur, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	// A rename keeps the running old agent on its own file.
	if err := os.WriteFile(oldBin+".new", cur, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(oldBin+".new", oldBin); err != nil {
		t.Fatal(err)
	}
	return e
}

func countNotice(stderr string) int {
	return strings.Count(stderr, "gbw: the agent had version "+oldVersion+"; started a new agent with version ")
}

func TestFirstCommandAfterUpgradeRestartsAgentAndWorks(t *testing.T) {
	e := upgradedEnv(t)
	code, out, errs := e.run(t, nil, "list")
	if code != 0 || out == "" || countNotice(errs) != 1 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	code, _, errs = e.run(t, nil, "list")
	if code != 0 || countNotice(errs) != 0 {
		t.Fatalf("second command: exit %d, stderr %q", code, errs)
	}
}

func TestUnlockedAfterUpgradeRestartsAgentOnce(t *testing.T) {
	e := upgradedEnv(t)
	code, _, errs := e.run(t, nil, "unlocked")
	if code != 1 || countNotice(errs) != 1 || !strings.Contains(errs, "agent is locked") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if _, _, errs = e.run(t, nil, "unlocked"); countNotice(errs) != 0 {
		t.Fatalf("a second notice: %q", errs)
	}
}

func TestUnlockedDoesNotStartAnAgent(t *testing.T) {
	e := newITEnv(t)
	code, _, errs := e.run(t, nil, "unlocked")
	if code == 0 || strings.Contains(errs, "the agent had version") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if out, _ := exec.Command("pgrep", "-fa", binPath+" .*agent").Output(); len(out) > 0 {
		t.Fatalf("unlocked started an agent:\n%s", out)
	}
}

func TestProfilesListShowsLoggedOut(t *testing.T) {
	e := newITEnv(t)
	e.must(t, nil, "lock")
	line := strings.TrimRight(e.must(t, nil, "profiles", "list"), "\n")
	if f := strings.Split(line, "\t"); len(f) != 5 || f[4] != "logged out" {
		t.Fatalf("got %q", line)
	}
	e.must(t, nil, "unlock")
	line = strings.TrimRight(e.must(t, nil, "profiles", "list"), "\n")
	if f := strings.Split(line, "\t"); len(f) != 5 || f[4] != "unlocked" {
		t.Fatalf("got %q", line)
	}
	e.must(t, nil, "lock")
	line = strings.TrimRight(e.must(t, nil, "profiles", "list"), "\n")
	if f := strings.Split(line, "\t"); len(f) != 5 || f[4] != "locked" {
		t.Fatalf("got %q", line)
	}
}
