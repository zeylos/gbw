package diff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

func itemKeyDeviation(t *testing.T, name string) Deviation {
	t.Helper()
	for _, d := range Deviations {
		if d.Pattern == "mutate/"+name {
			return d
		}
	}
	t.Fatalf("no deviation for %s", name)
	return Deviation{}
}

func TestItemKeyDeviationAcceptsOnlyValidOutput(t *testing.T) {
	d := itemKeyDeviation(t, "edit-login-itemkey-get-self")
	good := &golden.File{Args: []string{"get", "itemkey-entry"}, Stdout: []byte("pw-itemkey-edited\n")}
	d.Normalise(good)
	if good.Exit != 1 || len(good.Stdout) != 0 ||
		string(good.Stderr) != "rbw get: couldn't find entry for 'itemkey-entry': "+invalidMAC+"\n" {
		t.Fatalf("valid output not mapped: %+v", good)
	}
	for _, bad := range []*golden.File{
		{Args: []string{"get", "itemkey-entry"}, Stdout: []byte("pw-itemkey\n")},
		{Args: []string{"get", "itemkey-entry"}, Exit: 1, Stderr: []byte("gbw get: failed\n")},
		{Args: []string{"get", "itemkey-entry"}, Stdout: []byte("pw-itemkey-edited\n"), Stderr: []byte("WARN: x\n")},
	} {
		before := *bad
		d.Normalise(bad)
		if bad.Exit != before.Exit || string(bad.Stdout) != string(before.Stdout) || string(bad.Stderr) != string(before.Stderr) {
			t.Fatalf("wrong output was mapped: %+v", bad)
		}
	}
}

func TestItemKeyDeviationList(t *testing.T) {
	d := itemKeyDeviation(t, "remove-itemkey-list")
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	exp, err := os.ReadFile(filepath.Join(root, "test", "golden", "gbw", "mutate", "remove-itemkey-list.stdout"))
	if err != nil {
		t.Fatal(err)
	}
	good := &golden.File{Args: []string{"list", "--fields", "name,user"}, Stdout: exp}
	d.Normalise(good)
	if good.Exit != 1 {
		t.Fatal("valid list not mapped")
	}
	for _, mut := range []string{string(exp) + "itemkey-entry\tkeyed\n", strings.Replace(string(exp), "github\t", "githuc\t", 1),
		strings.Replace(string(exp), "\n", "\n\n", 1)} {
		bad := &golden.File{Args: []string{"list", "--fields", "name,user"}, Stdout: []byte(mut)}
		d.Normalise(bad)
		if bad.Exit != 0 {
			t.Fatal("a wrong list was mapped")
		}
	}
}
