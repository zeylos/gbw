//go:build oracle

package diff

import (
	"context"
	"flag"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

func prepareEnv(t *testing.T, root string) *Env {
	t.Helper()
	if err := ServerAlive(DefaultBaseURL); err != nil {
		t.Fatalf("Vaultwarden is not running (test/docker/vaultwarden.sh up): %v", err)
	}
	bin := t.TempDir()
	pin, err := BuildFakePinentry(root, bin)
	if err != nil {
		t.Fatal(err)
	}
	res, err := SeedServer(context.Background(), DefaultBaseURL, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	px, err := StartProxy(DefaultBaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = px.Close() })
	return &Env{BaseURL: px.URL, Seed: res, Pinentry: pin, Proxy: px}
}

func filtered() bool {
	f := flag.Lookup("test.run")
	return f != nil && f.Value.String() != "" && f.Value.String() != "TestOracle" && f.Value.String() != "^TestOracle$"
}

func TestOracle(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	tool := RBW(root)
	for _, p := range []string{tool.Bin, tool.AgentBin} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("oracle binary missing (make oracle): %v", err)
		}
	}
	env := prepareEnv(t, root)
	table := TableFromSeed(env.Seed)
	if golden.Update() {
		if !filtered() {
			if err := os.RemoveAll(filepath.Join(root, "test", "golden", tool.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	su := NewSuite(tool, env, table)
	su.Logf = t.Logf
	defer su.Close()
	scs := Scenarios()
	for i := range scs {
		sc := &scs[i]
		t.Run(sc.Key(), func(t *testing.T) {
			f, err := su.Run(sc)
			if err != nil {
				t.Fatal(err)
			}
			golden.Check(t, GoldenPath(root, tool.Name, sc), f)
		})
	}
	if golden.Update() {
		// The fixture comes from a new seed after the run. The mutate group changed the first seed, and the
		// server must end in the state that test/fixture/seed.json describes (the tests of other packages use it).
		su.Close()
		res, err := SeedServer(context.Background(), DefaultBaseURL, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		fixEnv := &Env{BaseURL: DefaultBaseURL, Seed: res, Pinentry: env.Pinentry}
		if err := RecordFixtures(context.Background(), DefaultBaseURL, filepath.Join(root, "test", "fixture"), fixEnv, TableFromSeed(res)); err != nil {
			t.Fatal(err)
		}
	}
}

// selectScenarios keeps the scenarios whose key matches one of the comma-separated path.Match patterns
// (for example "auth/2fa-*"). An empty list keeps all of them. The server state of earlier scenarios is not replayed.
func selectScenarios(all []Scenario, only string) []Scenario {
	if strings.TrimSpace(only) == "" {
		return all
	}
	var out []Scenario
	for _, sc := range all {
		for _, pat := range strings.Split(only, ",") {
			if ok, _ := path.Match(strings.TrimSpace(pat), sc.Key()); ok {
				out = append(out, sc)
				break
			}
		}
	}
	return out
}

func TestDiff(t *testing.T) {
	gbw, ok := GBWFromEnv()
	if !ok {
		t.Skip("GBW_BIN is not set")
	}
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	scs := selectScenarios(Scenarios(), os.Getenv("GBW_DIFF_ONLY"))
	var gbwEnv *Env
	run := func(tool Tool) map[string]*golden.File {
		env := prepareEnv(t, root)
		if tool.Name == gbw.Name {
			gbwEnv = env
		}
		su := NewSuite(tool, env, TableFromSeed(env.Seed))
		su.Logf = t.Logf
		defer su.Close()
		out := map[string]*golden.File{}
		for i := range scs {
			env.Proxy.Mark(tool.Name + " " + scs[i].Key())
			f, err := su.Run(&scs[i])
			if err != nil {
				t.Errorf("%s %s: %v", tool.Name, scs[i].Key(), err)
				continue
			}
			out[scs[i].Key()] = f
		}
		return out
	}
	want, got := run(RBW(root)), run(gbw)
	// The proxy adds encryptedFor for rbw, which does not send it. A gbw that needs the proxy is a defect.
	if ins := gbwEnv.Proxy.Inserted(); len(ins) > 0 {
		t.Errorf("gbw sent %d cipher writes without encryptedFor (the proxy added the field): %v", len(ins), ins)
	}
	for i := range scs {
		sc := &scs[i]
		t.Run(sc.Key(), func(t *testing.T) {
			w, g := want[sc.Key()], got[sc.Key()]
			if w == nil || g == nil {
				t.Skip("a tool could not run the scenario")
			}
			for _, d := range CompareTools(sc, w, g) {
				t.Error(d)
			}
		})
	}
}
