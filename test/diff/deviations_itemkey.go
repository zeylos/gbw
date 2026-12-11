package diff

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

// The edit of an entry with an item key corrupts the entry in rbw (see DEVIATIONS.md: Edit of an entry with an item
// key). The nine scenarios after it record the corrupt state. A Normalise rewrites the record of gbw to the rbw
// record only when gbw printed the exact output that a correct edit gives. Any other output stays unchanged and fails.

const itemKeyRaw = `{
  "id": "<id:alice/itemkey-entry@keyed>",
  "folder": null,
  "name": "itemkey-entry",
  "data": {
    "username": "keyed",
    "password": "pw-itemkey-edited",
    "totp": null,
    "uris": [
      {
        "uri": "https://itemkey.example.com",
        "match_type": null
      }
    ]
  },
  "fields": [],
  "notes": "itemkey notes edited",
  "history": [
    {
      "last_used_date": "<now>",
      "password": "pw-itemkey"
    }
  ]
}
`

const invalidMAC = "failed to decrypt: failed to decrypt encrypted secret: invalid mac"

// itemKeyCase describes the output of a correct gbw and the record of rbw.
type itemKeyCase struct {
	ok      func(f *golden.File) bool
	rbwExit int
	rbwErr  func(f *golden.File) string
}

func lines(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func has(ls []string, want string) bool {
	for _, l := range ls {
		if l == want {
			return true
		}
	}
	return false
}

func needleOf(f *golden.File) string {
	if len(f.Args) > 1 {
		return f.Args[1]
	}
	return ""
}

func plain(stdout, stderr string) func(f *golden.File) bool {
	return func(f *golden.File) bool {
		return f.Exit == 0 && string(f.Stdout) == stdout && string(f.Stderr) == stderr
	}
}

func couldNotFind(cmd string) func(f *golden.File) string {
	return func(f *golden.File) string {
		return "rbw " + cmd + ": couldn't find entry for '" + needleOf(f) + "': " + invalidMAC + "\n"
	}
}

// expectedStdout accepts the exact list of a valid vault. The expected text is in test/golden/gbw/mutate/<name>.stdout. It
// was recorded from a gbw run (GBW_RECORD_EXPECTED=1 with the offline golden test) and checked by hand against the
// fixture: the names and users of the seeded alice vault, plus the mutations of the scenarios before it (the entries
// that earlier scenarios added are present, the removed ones are absent, and `itemkey-entry` is present only before its removal).
func expectedStdout(name string) func(f *golden.File) bool {
	return func(f *golden.File) bool {
		if f.Exit != 0 || len(f.Stderr) != 0 {
			return false
		}
		root, err := RepoRoot()
		if err != nil {
			return false
		}
		p := filepath.Join(root, "test", "golden", "gbw", "mutate", name+".stdout")
		if os.Getenv("GBW_RECORD_EXPECTED") == "1" {
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, f.Stdout, 0o644)
		}
		want, err := os.ReadFile(p)
		return err == nil && string(want) == string(f.Stdout)
	}
}

var itemKeyCases = map[string]itemKeyCase{
	"edit-login-itemkey-get-raw":     {ok: plain(itemKeyRaw, ""), rbwExit: 1, rbwErr: couldNotFind("get")},
	"edit-login-itemkey-get-self":    {ok: plain("pw-itemkey-edited\n", ""), rbwExit: 1, rbwErr: couldNotFind("get")},
	"edit-login-itemkey-get-by-uuid": {ok: plain("pw-itemkey-edited\n", ""), rbwExit: 1, rbwErr: couldNotFind("get")},
	"edit-login-itemkey-get-other":   {ok: plain("", "entry for 'gitlab' had no password\n"), rbwExit: 1, rbwErr: couldNotFind("get")},
	"edit-login-itemkey-list": {rbwExit: 1, rbwErr: func(*golden.File) string { return "rbw list: " + invalidMAC + "\n" },
		ok: expectedStdout("edit-login-itemkey-list")},
	"edit-login-itemkey-search": {rbwExit: 1, rbwErr: func(*golden.File) string { return "rbw search: " + invalidMAC + "\n" },
		ok: func(f *golden.File) bool {
			ls := lines(f.Stdout)
			for _, l := range ls {
				if l != "github" {
					return false
				}
			}
			return f.Exit == 0 && len(f.Stderr) == 0 && len(ls) == 5
		}},
	"remove-itemkey": {ok: plain("", ""), rbwExit: 1, rbwErr: couldNotFind("remove")},
	"remove-itemkey-get": {rbwExit: 1, rbwErr: couldNotFind("get"),
		ok: func(f *golden.File) bool {
			return f.Exit == 1 && len(f.Stdout) == 0 &&
				string(f.Stderr) == "gbw get: couldn't find entry for 'itemkey-entry': no entry found\n"
		}},
	"remove-itemkey-list": {rbwExit: 1, rbwErr: func(*golden.File) string { return "rbw list: " + invalidMAC + "\n" },
		ok: expectedStdout("remove-itemkey-list")},
}

func init() {
	for name, c := range itemKeyCases {
		Deviations = append(Deviations, Deviation{
			Pattern: "mutate/" + name,
			Reason: "DEVIATIONS.md: Edit of an entry with an item key. rbw corrupts the entry (the PUT drops the item key and the new " +
				"values use the user key); gbw keeps it valid. The record of gbw maps to the rbw record only when the output is the one of a valid entry.",
			Normalise: func(got *golden.File) {
				if !c.ok(got) {
					return
				}
				got.Exit = c.rbwExit
				got.Stdout = nil
				got.Stderr = []byte(c.rbwErr(got))
			},
		})
	}
}
