package match

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/testutil/golden"
)

// These tests replay the recorded rbw 1.15.0 runs (test/golden/rbw/get and
// search) against the entries of test/fixture/seed.json. They cover the
// scenarios whose arguments are only needle, user, --folder and -i (get) or
// term and --folder (search).

type seedFile struct {
	Accounts []struct {
		Name    string       `json:"name"`
		Ciphers []seedCipher `json:"ciphers"`
	} `json:"accounts"`
	Organizations []struct {
		ID      string   `json:"id"`
		Members []string `json:"members"`
	} `json:"organizations"`
}

type seedCipher struct {
	ID      string  `json:"id"`
	Type    int     `json:"type"`
	Name    string  `json:"name"`
	Notes   *string `json:"notes"`
	Folder  *string `json:"folder"`
	Deleted bool    `json:"deleted"`
	OrgID   string  `json:"organizationId"`
	Login   *struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
		URIs     []struct {
			URI   string `json:"uri"`
			Match *int   `json:"match"`
		} `json:"uris"`
	} `json:"login"`
	Card *struct {
		Number string `json:"number"`
	} `json:"card"`
	Identity *struct {
		Title, FirstName, MiddleName, LastName string
	} `json:"identity"`
	SSHKey *struct {
		PublicKey string `json:"publicKey"`
	} `json:"sshKey"`
	Fields []struct {
		Type  int     `json:"type"`
		Value *string `json:"value"`
	} `json:"fields"`
	raw map[string]any
}

func (c *seedCipher) UnmarshalJSON(b []byte) error {
	type plain seedCipher
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*c = seedCipher(p)
	return json.Unmarshal(b, &c.raw)
}

// leafLines returns every string and number in the seed cipher, and each line
// of a multi-line string.
func (c seedCipher) leafLines() map[string]bool {
	out := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out[x] = true
			for _, l := range strings.Split(x, "\n") {
				out[l] = true
			}
		case float64:
			out[strconv.FormatFloat(x, 'f', -1, 64)] = true
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(c.raw)
	if c.Identity != nil {
		out[c.output()] = true
	}
	if card, ok := c.raw["card"].(map[string]any); ok {
		m, y := fmt.Sprint(card["expMonth"]), fmt.Sprint(card["expYear"])
		if len(m) == 1 {
			m = "0" + m
		}
		out[m+"/"+y] = true
	}
	return out
}

// lineBelongs reports whether a stdout line shows data of the seed cipher: a
// leaf value, or "Label: leaf".
func (c seedCipher) lineBelongs(line string, leaves map[string]bool) bool {
	if line == "" || strings.HasPrefix(line, "<random:") || leaves[line] {
		return true
	}
	if _, v, ok := strings.Cut(line, ": "); ok && (leaves[v] || strings.HasPrefix(v, "<random:")) {
		return true
	}
	return false
}

// output is the first line of `rbw get NAME` for the entry, as rbw prints it.
func (c seedCipher) output() string {
	switch {
	case c.Login != nil && c.Login.Password != nil:
		return *c.Login.Password
	case c.Card != nil:
		return c.Card.Number
	case c.Identity != nil:
		var parts []string
		for _, p := range []string{c.Identity.Title, c.Identity.FirstName, c.Identity.MiddleName, c.Identity.LastName} {
			if p != "" {
				parts = append(parts, p)
			}
		}
		return strings.Join(parts, " ")
	case c.SSHKey != nil:
		return c.SSHKey.PublicKey
	case c.Type == 2 && c.Notes != nil:
		return *c.Notes
	}
	return ""
}

func (c seedCipher) entry() Entry {
	e := Entry{ID: c.ID, Name: c.Name, Folder: c.Folder, Notes: c.Notes}
	if c.Login != nil {
		e.User = c.Login.Username
		for _, u := range c.Login.URIs {
			var mt *MatchType
			if u.Match != nil {
				m := MatchType(*u.Match)
				mt = &m
			}
			e.URIs = append(e.URIs, URI{URI: u.URI, MatchType: mt})
		}
	}
	for _, f := range c.Fields {
		if f.Type != 1 && f.Value != nil {
			e.Fields = append(e.Fields, *f.Value)
		}
	}
	return e
}

type goldenWorld struct {
	vaults  map[string][]seedCipher
	idToTok map[string]string
	tokToID map[string]string
}

func loadWorld(t *testing.T) *goldenWorld {
	t.Helper()
	raw, err := os.ReadFile("../../test/fixture/seed.json")
	if err != nil {
		t.Skip("no seed fixture:", err)
	}
	var seed seedFile
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	w := &goldenWorld{vaults: map[string][]seedCipher{}, tokToID: map[string]string{}}
	var orgCiphers []seedCipher
	for _, a := range seed.Accounts {
		for _, c := range a.Ciphers {
			if c.Deleted {
				continue
			}
			if c.OrgID != "" {
				orgCiphers = append(orgCiphers, c)
				continue
			}
			w.vaults[a.Name] = append(w.vaults[a.Name], c)
		}
	}
	for _, o := range seed.Organizations {
		for _, m := range o.Members {
			w.vaults[m] = append(w.vaults[m], orgCiphers...)
		}
	}
	rawIDs, err := os.ReadFile("../../test/fixture/ids.json")
	if err != nil {
		t.Fatal(err)
	}
	var ids struct {
		IDs map[string]string `json:"ids"`
	}
	if err := json.Unmarshal(rawIDs, &ids); err != nil {
		t.Fatal(err)
	}
	w.idToTok = ids.IDs
	for id, tok := range ids.IDs {
		w.tokToID[tok] = id
	}
	return w
}

var tokenRE = regexp.MustCompile(`<(id|ID|idhex|IDHEX):([^>]+)>`)

func (w *goldenWorld) expand(t *testing.T, s string) string {
	return tokenRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := tokenRE.FindStringSubmatch(m)
		id, ok := w.tokToID[sub[2]]
		if !ok {
			t.Fatalf("unknown id token %s", m)
		}
		switch sub[1] {
		case "ID":
			return strings.ToUpper(id)
		case "idhex":
			return strings.ReplaceAll(id, "-", "")
		case "IDHEX":
			return strings.ToUpper(strings.ReplaceAll(id, "-", ""))
		}
		return id
	})
}

func hasExtra(f *golden.File, name string) bool {
	for _, s := range f.Extra {
		if s.Name == name {
			return true
		}
	}
	return false
}

func account(f *golden.File) string {
	for _, s := range f.Extra {
		if s.Name == "account" {
			return strings.TrimSpace(string(s.Data))
		}
	}
	return ""
}

type findArgs struct {
	needle     string
	user       *string
	folder     *string
	ignoreCase bool
	mode       string
}

func (fa *findArgs) setField() {
	if fa.mode == "" {
		fa.mode = "field"
	} else {
		fa.mode = "other"
	}
}

func parseFindArgs(args []string) (findArgs, bool) {
	var fa findArgs
	var pos []string
	rest := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case rest:
			pos = append(pos, a)
		case a == "--":
			rest = true
		case a == "-i" || a == "--ignorecase":
			fa.ignoreCase = true
		case a == "--raw" || a == "--full":
			if fa.mode == "" {
				fa.mode = strings.TrimPrefix(a, "--")
			} else {
				fa.mode = "other"
			}
		case a == "-c" || a == "--clipboard" || a == "-l" || a == "--list-fields":
			fa.mode = "other"
		case strings.HasPrefix(a, "--field="):
			fa.setField()
		case a == "-f" || a == "--field":
			if i+1 >= len(args) {
				return fa, false
			}
			i++
			fa.setField()
		case a == "--folder":
			if i+1 >= len(args) {
				return fa, false
			}
			i++
			fa.folder = sp(args[i])
		case strings.HasPrefix(a, "--folder="):
			fa.folder = sp(strings.TrimPrefix(a, "--folder="))
		case strings.HasPrefix(a, "-") && a != "-":
			return fa, false
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 1 || len(pos) > 2 {
		return fa, false
	}
	fa.needle = pos[0]
	if len(pos) == 2 {
		fa.user = sp(pos[1])
	}
	return fa, true
}

func sortedNamesOf(msg string) string {
	const p = "multiple entries found: "
	i := strings.Index(msg, p)
	if i < 0 {
		return msg
	}
	names := strings.Split(msg[i+len(p):], ", ")
	sort.Strings(names)
	return msg[:i+len(p)] + strings.Join(names, ", ")
}

func TestGoldenGet(t *testing.T) {
	w := loadWorld(t)
	paths, _ := filepath.Glob("../../test/golden/rbw/get/*.golden")
	if len(paths) == 0 {
		t.Skip("no goldens")
	}
	covered, skipped, weak, unverified, derived := 0, 0, 0, 0, 0
	for _, path := range paths {
		f, err := golden.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Args) == 0 || f.Args[0] != "get" || hasExtra(f, "setup") || hasExtra(f, "prep") || len(f.Env) > 0 {
			skipped++
			continue
		}
		fa, ok := parseFindArgs(f.Args[1:])
		vault, known := w.vaults[account(f)]
		if !ok || !known {
			skipped++
			continue
		}
		stderr := strings.TrimRight(string(f.Stderr), "\n")
		found := f.Exit == 0 || strings.Contains(stderr, "couldn't find entry for")
		if !found {
			skipped++
			continue
		}
		needleArg := w.expand(t, fa.needle)
		if fa.user != nil {
			fa.user = sp(w.expand(t, *fa.user))
		}
		entries := make([]Entry, len(vault))
		byID := map[string]seedCipher{}
		for i, c := range vault {
			entries[i] = c.entry()
			byID[c.ID] = c
		}
		needle := ParseNeedle(needleArg)
		got, err := FindEntry(entries, needle, fa.user, fa.folder, fa.ignoreCase)
		name := strings.TrimSuffix(filepath.Base(path), ".golden")
		if f.Exit == 1 {
			if err == nil {
				t.Errorf("%s: found %q, rbw failed: %s", name, got.DisplayName(), stderr)
				continue
			}
			want := w.expand(t, strings.TrimPrefix(stderr, "rbw get: "))
			have := (&NotFoundError{Desc: Describe(fa.user, needle), Err: err}).Error()
			if sortedNamesOf(want) != sortedNamesOf(have) {
				t.Errorf("%s:\n want %s\n have %s", name, want, have)
				continue
			}
			covered++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v, rbw printed %q", name, err, strings.TrimSpace(string(f.Stdout)))
			continue
		}
		out := strings.TrimSuffix(string(f.Stdout), "\n")
		switch fa.mode {
		case "field":
			for _, l := range strings.Split(out, "\n") {
				if !byID[got.ID].lineBelongs(l, byID[got.ID].leafLines()) {
					t.Errorf("%s: found %q, rbw printed %q, not in that entry", name, got.Name, l)
				}
			}
			covered++
			continue
		case "other":
			unverified++
			covered++
			continue
		case "raw":
			if !strings.Contains(out, `"id": "<id:`+w.idToTok[got.ID]+`>"`) && !strings.Contains(out, `"id": "<ID:`+w.idToTok[got.ID]+`>"`) {
				t.Errorf("%s: found %q, raw output has another id", name, got.Name)
			}
			covered++
			continue
		case "full":
			if o := byID[got.ID].output(); o == "" || strings.Contains(o, "\n") {
				leaves := byID[got.ID].leafLines()
				for _, l := range strings.Split(out, "\n") {
					if !byID[got.ID].lineBelongs(l, leaves) {
						t.Logf("%s: full line %q has derived text", name, l)
						derived++
					}
				}
				covered++
				continue
			}
			out, _, _ = strings.Cut(out, "\n")
		}
		if out == "" {
			m := regexp.MustCompile(`entry for '(.*)' had no `).FindStringSubmatch(stderr)
			if m == nil || m[1] != got.Name {
				t.Errorf("%s: found %q, rbw stderr %q", name, got.Name, stderr)
				continue
			}
			weak++
		} else if strings.HasPrefix(out, "<random:") {
			if !strings.HasPrefix(out, "<random:"+got.Name+":") {
				t.Errorf("%s: found %q, rbw printed %q", name, got.Name, out)
				continue
			}
		} else if byID[got.ID].output() != out {
			t.Errorf("%s: found %q (output %q), rbw printed %q", name, got.Name, byID[got.ID].output(), out)
			continue
		}
		covered++
	}
	t.Logf("%d full lines with derived text", derived)
	t.Logf("get goldens: %d checked (%d by name only, %d only for success), %d skipped", covered, weak, unverified, skipped)
	if covered < 250 {
		t.Errorf("only %d scenarios checked", covered)
	}
}

func TestGoldenSearch(t *testing.T) {
	w := loadWorld(t)
	paths, _ := filepath.Glob("../../test/golden/rbw/search/*.golden")
	if len(paths) == 0 {
		t.Skip("no goldens")
	}
	covered := 0
	for _, path := range paths {
		f, err := golden.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if f.Exit != 0 || hasExtra(f, "setup") || hasExtra(f, "prep") {
			continue
		}
		var term string
		var folder *string
		var pos []string
		ok := len(f.Args) > 0 && f.Args[0] == "search"
		for i := 1; ok && i < len(f.Args); i++ {
			switch a := f.Args[i]; {
			case a == "--folder" && i+1 < len(f.Args):
				i++
				folder = sp(f.Args[i])
			case strings.HasPrefix(a, "-"):
				ok = false
			default:
				pos = append(pos, a)
			}
		}
		vault, known := w.vaults[account(f)]
		if !ok || !known || len(pos) != 1 {
			continue
		}
		term = pos[0]
		var want []string
		if out := strings.TrimSuffix(string(f.Stdout), "\n"); out != "" {
			want = strings.Split(out, "\n")
		}
		var have []string
		for _, c := range vault {
			if SearchMatch(c.entry(), term, folder) {
				have = append(have, c.Name)
			}
		}
		SortByName(have, func(s string) *string { return &s })
		if strings.Join(have, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: have %q, want %q", filepath.Base(path), have, want)
			continue
		}
		covered++
	}
	t.Logf("search goldens: %d checked", covered)
	if covered < 20 {
		t.Errorf("only %d scenarios checked", covered)
	}
}
