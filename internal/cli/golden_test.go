package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/golden"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/test/diff"
)

// Select scenarios with GBW_GOLDEN: a comma list of group or group/name-prefix, or "all".
// The default is the groups that the foundation owns.
const defaultGroups = "config,auth,misc"

var (
	buildOnce sync.Once
	binPath   string
	pinPath   string
	buildErr  error
)

func buildTools(root string) (bin, pin string, err error) {
	buildOnce.Do(func() {
		dir, e := os.MkdirTemp("", "gbw-golden-")
		if e != nil {
			buildErr = e
			return
		}
		binPath = filepath.Join(dir, "gbw")
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, "./cmd/gbw")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, e := cmd.CombinedOutput(); e != nil {
			buildErr = fmt.Errorf("build gbw: %v: %s", e, out)
			return
		}
		pinPath, buildErr = diff.BuildFakePinentry(root, dir)
	})
	return binPath, pinPath, buildErr
}

func selected(sc *diff.Scenario, spec string) bool {
	if spec == "all" {
		return true
	}
	for _, p := range strings.Split(spec, ",") {
		g, name, hasName := strings.Cut(strings.TrimSpace(p), "/")
		if g == sc.Group && (!hasName || strings.HasPrefix(sc.Name, name)) {
			return true
		}
	}
	return false
}

func TestGolden(t *testing.T) {
	if testing.Short() {
		t.Skip("the golden run starts agents")
	}
	root, err := diff.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	bin, pin, err := buildTools(root)
	if err != nil {
		t.Fatal(err)
	}
	spec := os.Getenv("GBW_GOLDEN")
	if spec == "" {
		spec = defaultGroups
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
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	ids, err := os.ReadFile(filepath.Join(fixture, "ids.json"))
	if err != nil {
		t.Fatal(err)
	}
	table, err := diff.UnmarshalTable(ids)
	if err != nil {
		t.Fatal(err)
	}
	env := &diff.Env{BaseURL: srv.URL(), Seed: &res, Pinentry: pin}
	su := diff.NewSuite(diff.GBW(bin), env, table)
	su.Logf = t.Logf
	t.Cleanup(su.Close)

	type tally struct{ exact, fields, normalise, fail int }
	counts := map[string]*tally{}
	scs := diff.Scenarios()
	for i := range scs {
		sc := &scs[i]
		if !selected(sc, spec) {
			continue
		}
		c := counts[sc.Group]
		if c == nil {
			c = &tally{}
			counts[sc.Group] = c
		}
		t.Run(sc.Key(), func(t *testing.T) {
			got, err := su.Run(sc)
			if err != nil {
				c.fail++
				t.Fatal(err)
			}
			want, err := golden.Load(diff.GoldenPath(root, "rbw", sc))
			if err != nil {
				c.fail++
				t.Fatal(err)
			}
			diffs, via := diff.CompareVia(sc, want, got)
			switch via {
			case diff.ViaExact:
				c.exact++
			case diff.ViaFields:
				c.fields++
			case diff.ViaNormalise:
				c.normalise++
			default:
				c.fail++
				for _, d := range diffs {
					t.Error(d)
				}
			}
		})
	}
	var groups []string
	for g := range counts {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		c := counts[g]
		t.Logf("group %-9s exact %3d  fields %3d  normalise %3d  fail %3d", g, c.exact, c.fields, c.normalise, c.fail)
	}
}

func TestGoldenSetsEqual(t *testing.T) {
	root, err := diff.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, sc := range diff.Scenarios() {
		want[sc.Key()] = true
	}
	base := filepath.Join(root, "test", "golden", "rbw")
	have := map[string]bool{}
	err = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".golden") {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		have[strings.TrimSuffix(filepath.ToSlash(rel), ".golden")] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for k := range want {
		if !have[k] {
			t.Errorf("scenario %s has no golden file", k)
		}
	}
	for k := range have {
		if !want[k] {
			t.Errorf("golden file %s has no scenario", k)
		}
	}
}
