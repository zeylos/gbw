package diff

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/zeylos/gbw/internal/testutil/golden"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

const (
	DefaultBaseURL = "http://127.0.0.1:8000"
	adminToken     = "gbw-test-admin-token"
)

// RepoRoot finds the directory with go.mod above the working directory.
func RepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		if parent := filepath.Dir(dir); parent != dir {
			dir = parent
			continue
		}
		return "", fmt.Errorf("go.mod not found above the working directory")
	}
}

// ServerAlive reports whether the server answers.
func ServerAlive(baseURL string) error {
	c := http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(baseURL + "/alive")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// SeedServer deletes the seed accounts and seeds them again.
func SeedServer(ctx context.Context, baseURL string, logf func(string, ...any)) (*seed.Result, error) {
	if err := seed.Reset(ctx, seed.Options{BaseURL: baseURL}, adminToken); err != nil {
		return nil, fmt.Errorf("reset: %w", err)
	}
	return seed.Run(ctx, seed.Options{BaseURL: baseURL, Logf: logf})
}

// BuildFakePinentry compiles the fake pinentry into dir and returns its path.
func BuildFakePinentry(root, dir string) (string, error) {
	out := filepath.Join(dir, "fakepinentry")
	cmd := exec.Command("go", "build", "-o", out, "./internal/testutil/fakepinentry/cmd/fakepinentry")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build fakepinentry: %v: %s", err, b)
	}
	return out, nil
}

// RecordFixtures writes the raw server answers of each account and the id table below dir.
// The ids in the files are the raw ids of the run. ids.json maps them to the tokens of the goldens.
//
// The requests have the headers and paths of rbw, and the recording fails when the sync answer lacks a seeded
// cipher (seed.Record). An account with a second factor also gets token-2fa-required.json: the HTTP 400 answer
// to a login without a code.
func RecordFixtures(ctx context.Context, baseURL, dir string, env *Env, table *Table) error {
	res := env.Seed
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	opt := seed.Options{BaseURL: baseURL, TwoFactorCode: func(a seed.Account) (string, error) {
		clock, err := env.Clock(a.Name)
		if err != nil {
			return "", err
		}
		return clock.Next()
	}}
	for _, a := range res.Accounts {
		rec, err := seed.Record(ctx, opt, a)
		if err != nil {
			return fmt.Errorf("record %s: %w", a.Name, err)
		}
		files := map[string][]byte{"prelogin.json": rec.Prelogin, "token.json": rec.Token, "sync.json": rec.Sync}
		if rec.TwoFactorRequired != nil {
			files["token-2fa-required.json"] = rec.TwoFactorRequired
		}
		for name, data := range files {
			if err := writeFile(filepath.Join(dir, a.Name, name), data); err != nil {
				return err
			}
		}
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "seed.json"), append(b, '\n')); err != nil {
		return err
	}
	tb, err := table.Marshal()
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "ids.json"), append(tb, '\n'))
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// GoldenPath is the golden file of a scenario for a tool.
func GoldenPath(root, tool string, sc *Scenario) string {
	return filepath.Join(root, "test", "golden", tool, sc.Group, sc.Name+".golden")
}

// RunAll runs every scenario with the suite and calls check with each record.
func RunAll(su *Suite, scs []Scenario, each func(sc *Scenario, f *golden.File, err error)) {
	for i := range scs {
		f, err := su.Run(&scs[i])
		each(&scs[i], f, err)
	}
}
