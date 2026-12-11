package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/test/diff"
)

// TestListPerformance measures list and search on a generated vault. Run it with GBW_PERF=5000.
func TestListPerformance(t *testing.T) {
	var n int
	if _, err := fmt.Sscanf(os.Getenv("GBW_PERF"), "%d", &n); err != nil || n <= 0 {
		t.Skip("set GBW_PERF=<entries> to run")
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
	acct := srv.AddAccount(mockserver.AccountConfig{Email: "perf@example.com", Password: "perf-password",
		KDF: seed.KDF{Type: seed.KDFPBKDF2, Iterations: 5000}})
	for f := 0; f < 20; f++ {
		acct.AddFolder(fmt.Sprintf("folder-%d", f))
	}
	for i := 0; i < n; i++ {
		acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: fmt.Sprintf("entry-%05d", n-i), Folder: fmt.Sprintf("folder-%d", i%20),
			Notes: "some notes",
			Login: &seed.Login{Username: fmt.Sprintf("user%d", i), Password: "pw",
				URIs: []seed.URI{{URI: fmt.Sprintf("https://site%d.example", i)}}}})
	}
	r, err := diff.NewRunner(diff.RunnerOptions{Tool: diff.GBW(bin), Email: "perf@example.com", Password: "perf-password",
		BaseURL: srv.URL(), Pinentry: pin, Configure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if res, err := r.Exec([]string{"unlock"}, nil, nil, "ok"); err != nil || res.Exit != 0 {
		t.Fatalf("unlock: %v %v", res, err)
	}
	for _, args := range [][]string{
		{"list"}, {"list", "--fields", "name,user,folder"}, {"list", "--raw"}, {"search", "entry-0000", "--fields", "name,user"},
		{"get", "entry-00007"},
	} {
		start := time.Now()
		res, err := r.Exec(args, nil, nil, "none")
		if err != nil || res.Exit != 0 {
			t.Fatalf("%v: %v %v %s", args, res, err, res.Stderr)
		}
		t.Logf("%d entries, gbw %s: %s (%d lines)", n, strings.Join(args, " "), time.Since(start).Round(time.Millisecond),
			strings.Count(string(res.Stdout), "\n"))
	}
}
