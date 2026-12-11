package match

import (
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseNeedle(t *testing.T) {
	const id = "12345678-1234-1234-1234-1234567890ab"
	tests := []struct {
		in   string
		kind NeedleKind
		str  string
	}{
		{id, NeedleUUID, id},
		{strings.ToUpper(id), NeedleUUID, strings.ToUpper(id)},
		{"12345678123412341234" + "1234567890ab", NeedleUUID, "1234567812341234123412345678" + "90ab"},
		{"{" + id + "}", NeedleUUID, "{" + id + "}"},
		{"urn:uuid:" + id, NeedleUUID, "urn:uuid:" + id},
		{"URN:UUID:" + id, NeedleName, "URN:UUID:" + id},
		{"{" + id, NeedleName, "{" + id},
		{"12345678-1234-1234-1234-1234567890a", NeedleName, "12345678-1234-1234-1234-1234567890a"},
		{"1234567-81234-1234-1234-1234567890ab", NeedleName, "1234567-81234-1234-1234-1234567890ab"},
		{"https://Example.com", NeedleURI, "https://example.com/"},
		{"HTTP://a.b:80/x/../y", NeedleURI, "http://a.b/y"},
		{"ftp://h", NeedleURI, "ftp://h/"},
		{"ws://h:81", NeedleURI, "ws://h:81/"},
		{"file:///etc/x", NeedleURI, "file:///etc/x"},
		{"ssh://git@github.com", NeedleName, "ssh://git@github.com"},
		{"mailto:a@b.c", NeedleName, "mailto:a@b.c"},
		{"androidapp://com.x", NeedleName, "androidapp://com.x"},
		{"foo.com", NeedleName, "foo.com"},
		{"foo.com:8080", NeedleName, "foo.com:8080"},
		{"localhost:8080/path", NeedleName, "localhost:8080/path"},
		{"https://", NeedleName, "https://"},
		{"", NeedleName, ""},
		{"github", NeedleName, "github"},
	}
	for _, tc := range tests {
		n := ParseNeedle(tc.in)
		if n.Kind != tc.kind || n.String() != tc.str {
			t.Errorf("%q: kind %d string %q, want %d %q", tc.in, n.Kind, n.String(), tc.kind, tc.str)
		}
	}
}

func TestFindEntryErrors(t *testing.T) {
	entries := []Entry{
		makeEntry("github", sp("foo"), nil),
		makeEntry("github", sp("bar"), nil),
		makeEntry("github", nil, nil),
		makeEntry("github", nil, nil),
	}
	_, err := FindEntry(entries, ParseNeedle("github"), nil, nil, false)
	var multi *MultipleError
	if !errors.As(err, &multi) || err.Error() != "multiple entries found: foo@github, bar@github, github, github" {
		t.Fatalf("got %v", err)
	}
	wrapped := &NotFoundError{Desc: Describe(sp("u"), ParseNeedle("https://X.com")), Err: err}
	if want := "couldn't find entry for 'u@https://x.com/': multiple entries found: foo@github, bar@github, github, github"; wrapped.Error() != want {
		t.Fatalf("got %q", wrapped.Error())
	}
	_, err = FindEntry(entries, ParseNeedle("nothing"), nil, nil, false)
	if !errors.Is(err, ErrNoEntry) || err.Error() != "no entry found" {
		t.Fatalf("got %v", err)
	}
}

func TestFindEntryUUIDPrescan(t *testing.T) {
	entries := []Entry{
		makeEntry("one", sp("a"), sp("f")),
		makeEntry("two", nil, nil),
	}
	got, err := FindEntry(entries, ParseNeedle(strings.ToUpper(entries[0].ID)), sp("zzz"), sp("nofolder"), false)
	if err != nil || got.Name != "one" {
		t.Fatalf("got %v, %v", got.Name, err)
	}
	// FindEntryRaw applies user and folder to a UUID needle too.
	if _, err := FindEntryRaw(entries, ParseNeedle(entries[0].ID), sp("zzz"), nil, false); !errors.Is(err, ErrNoEntry) {
		t.Fatalf("got %v", err)
	}
}

func TestMatchesURLExtras(t *testing.T) {
	given := func(s string) *URL {
		u, err := ParseURL(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	tests := []struct {
		stored string
		mt     *MatchType
		given  string
		want   bool
	}{
		{"example.com", nil, "https://example.com/", true},
		{"example.com", nil, "https://a.example.com/", true},
		{"example.com", nil, "https://badexample.com/", false},
		{"example.com", mtp(MatchHost), "https://a.example.com/", false},
		{"https://example.com:8080", nil, "https://example.com:8080/x", true},
		{"https://example.com:8080", nil, "https://example.com/x", false},
		{"http://example.com", nil, "https://example.com/", false},
		{"example.com:8080", nil, "http://example.com:8080/", true},
		{"192.168.0.128:8080", nil, "http://192.168.0.128:8080/", true},
		{"https://example.com/", mtp(MatchExact), "https://example.com", true},
		{"https://example.com/a/", mtp(MatchExact), "https://example.com/a", false},
		{"https://example.com/a", mtp(MatchExact), "https://example.com/a", true},
		{"https://example.com/a", mtp(MatchStartsWith), "https://example.com/a/b", true},
		{"(", mtp(MatchRegularExpression), "https://example.com/", false},
		{`^https://\d+\.com/$`, mtp(MatchRegularExpression), "https://12.com/", true},
		{`(?x) a`, mtp(MatchRegularExpression), "https://a.com/", false},
		{`example`, mtp(MatchNever), "https://example.com/", false},
		{"x", mtp(MatchType(99)), "https://x.com/", false},
		{"file", nil, "file:///x", false},
	}
	for _, tc := range tests {
		if got := MatchesURL(tc.stored, tc.mt, given(tc.given)); got != tc.want {
			t.Errorf("%q %v %q: got %v", tc.stored, tc.mt, tc.given, got)
		}
	}
}

func TestRustLower(t *testing.T) {
	tests := map[string]string{
		"ABC":        "abc",
		"İ":          "i̇",
		"ΑΣ":         "ας",
		"ΑΣ Β":       "ας β",
		"Σ":          "σ",
		"ΣΑΣ":        "σας",
		"ÄÖÜ":        "äöü",
		"日本語":        "日本語",
		"ÁΣ.":       "áς.",
		"ΑΣͅΒ":       "ασͅβ",
		"Café ÜNÏ 1": "café ünï 1",
	}
	for in, want := range tests {
		if got := rustLower(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSearchMatch(t *testing.T) {
	e := Entry{
		Name: "GitHub", User: sp("Üser"), Folder: sp("work"), Notes: sp("some NOTE"),
		URIs: []URI{{URI: "https://github.com"}}, Fields: []string{"field-Value"},
	}
	tests := []struct {
		term   string
		folder *string
		want   bool
	}{
		{"github", nil, true},
		{"note", nil, true},
		{"üSER", nil, true},
		{"github.com", nil, true},
		{"FIELD-value", nil, true},
		{"nothing", nil, false},
		{"", nil, true},
		{"github", sp("work"), true},
		{"github", sp("Work"), false},
		{"github", sp("wor"), false},
	}
	for _, tc := range tests {
		if got := SearchMatch(e, tc.term, tc.folder); got != tc.want {
			t.Errorf("%q %v: got %v", tc.term, tc.folder, got)
		}
	}
	if SearchMatch(Entry{Name: "x"}, "x", sp("f")) {
		t.Error("entry without folder matched a folder filter")
	}
}

func TestSortByName(t *testing.T) {
	items := []*string{sp("b"), nil, sp("B"), sp("a"), sp("é"), sp("")}
	SortByName(items, func(s *string) *string { return s })
	var got []string
	for _, s := range items {
		if s == nil {
			got = append(got, "<nil>")
		} else {
			got = append(got, *s)
		}
	}
	if want := []string{"<nil>", "", "B", "a", "b", "é"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestTranslateRegex(t *testing.T) {
	tests := map[string]string{
		`a\.b`:          `a\.b`,
		`\d`:            `[\p{Nd}]`,
		`[\d_]`:         `[\p{Nd}_]`,
		`\D`:            `\P{Nd}`,
		`[]\d]`:         `[\]\p{Nd}]`,
		`\\d`:           `\\d`,
		`[[:alpha:]\d]`: `[[:alpha:]\p{Nd}]`,
	}
	for in, want := range tests {
		if got := translateRegex(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func FuzzParseNeedle(f *testing.F) {
	for _, s := range []string{"github", "https://a.b/c", "12345678-1234-1234-1234-1234567890ab", "{12345678-1234-1234-1234-1234567890ab}", "foo.com:80", "file:///", "http://[::1]:80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := ParseNeedle(s)
		if n.Kind == NeedleName && n.String() != s {
			t.Fatalf("name needle changed: %q", n.String())
		}
		if n.Kind == NeedleUUID && n.String() != s {
			t.Fatalf("uuid needle changed: %q", n.String())
		}
		id, isUUID := ParseUUID(s)
		if isUUID != (n.Kind == NeedleUUID) || (isUUID && id != n.UUID) {
			t.Fatalf("%q: kind %d disagrees with ParseUUID", s, n.Kind)
		}
		if isUUID {
			h := hex.EncodeToString(id[:])
			hyph := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
			for _, form := range []string{h, hyph, strings.ToUpper(hyph), "{" + hyph + "}", "urn:uuid:" + hyph} {
				if again, ok := ParseUUID(form); !ok || again != id {
					t.Fatalf("uuid form %q does not round trip", form)
				}
			}
		}
		if n.Kind == NeedleName && len(s) <= maxURLLen {
			if u, err := ParseURL(s); err == nil && u.IsSpecial() {
				t.Fatalf("%q is a special URL but a name needle", s)
			}
		}
		if n.Kind == NeedleURI {
			if n.URL == nil || !n.URL.IsSpecial() {
				t.Fatal("bad URI needle")
			}
			if again := ParseNeedle(n.String()); len(n.String()) <= maxURLLen && again.Kind != NeedleURI {
				t.Fatalf("%q: serialisation %q is not a URI needle", s, n.String())
			}
		}
	})
}

func FuzzFindEntry(f *testing.F) {
	f.Add("github", "foo", "work", "https://github.com", uint8(3), true)
	f.Add("https://a.b/c", "", "", `^https://a\.b`, uint8(4), false)
	f.Fuzz(func(t *testing.T, needle, user, folder, uri string, mt uint8, ic bool) {
		m := MatchType(mt % 8)
		entries := []Entry{
			{ID: "12345678-1234-1234-1234-1234567890ab", Name: needle, User: &user, Folder: &folder, URIs: []URI{{URI: uri, MatchType: &m}, {URI: uri}}},
			{ID: "x", Name: "other"},
			{ID: "y", Name: needle + "z", Folder: &folder},
		}
		n := ParseNeedle(needle)
		for _, u := range []*string{nil, &user} {
			for _, fo := range []*string{nil, &folder} {
				if got, err := FindEntry(entries, n, u, fo, ic); err == nil {
					if !slices.ContainsFunc(entries, func(e Entry) bool { return e.ID == got.ID && e.Name == got.Name }) {
						t.Fatal("result is not an input entry")
					}
					isID := n.Kind == NeedleUUID && got.ID == entries[0].ID
					if !isID && !got.matches(n, u, fo, ic, false, false, false) {
						t.Fatalf("found %q does not satisfy the needle %q", got.Name, needle)
					}
				}
				if got, err := FindEntryRaw(entries, n, u, fo, ic); err == nil && !got.matches(n, u, fo, ic, false, false, false) {
					t.Fatalf("raw found %q does not satisfy the needle %q", got.Name, needle)
				}
			}
		}
		for _, e := range entries {
			SearchMatch(e, needle, &folder)
		}
		idForm := strings.ToUpper(strings.ReplaceAll(entries[0].ID, "-", ""))
		if got, err := FindEntry(entries, ParseNeedle(idForm), nil, nil, false); err != nil || got.ID != entries[0].ID {
			t.Fatalf("uuid needle did not find its entry: %v", err)
		}
	})
}

func TestStartsWithNeedleEmbedsStored(t *testing.T) {
	entries := []Entry{makeEntry("x", nil, nil, []URI{{URI: "https://x.com/a", MatchType: mtp(MatchStartsWith)}})}
	noMatches(t, entries, "https://evil/?r=https://x.com/a", nil, nil, false, "embedded")
	noMatches(t, entries, "https://evil.com/https://x.com/a", nil, nil, false, "embedded path")
	oneMatch(t, entries, "https://x.com/a/b", nil, nil, 0, false, "prefix")
}

func TestRegexCacheEviction(t *testing.T) {
	rxMu.Lock()
	clear(rxCache)
	rxMu.Unlock()
	for i := 0; i < 600; i++ {
		if compileRegex("^a"+strconv.Itoa(i)+"$") == nil {
			t.Fatal("compile failed")
		}
		rxMu.Lock()
		n := len(rxCache)
		rxMu.Unlock()
		if n > 256 {
			t.Fatalf("cache holds %d patterns", n)
		}
	}
	if compileRegex("^a599$") == nil || compileRegex("(") != nil {
		t.Fatal("wrong result after eviction")
	}
}

func TestRustRejects(t *testing.T) {
	reject := []string{
		`\Qa.b\E`, `a\Q`, `\101`, `\0`, `\12`, `\1`, `a{,3}`, `a{`, `{x}`, `a{2,x}`,
		`[\d-z]`, `[a-\d]`, `[\w-]x-[\s-a]`, `\<a`, `a\>`, `(` + strings.Repeat("(", 300) + strings.Repeat(")", 300) + `)`,
	}
	for _, p := range reject {
		if !rustRejects(p) {
			t.Errorf("%q must be refused", p)
		}
		if compileRegex(p) != nil {
			t.Errorf("%q must not compile", p)
		}
	}
	accept := []string{
		`a{2}`, `a{2,}`, `a{2,5}`, `[\d-]`, `[-\d]`, `[\d\-z]`, `\\Q`, `\\101`, `[{,3}]`, `\{`, `\x{41}`,
		`\p{Greek}{2}`, `^https://[a-z]+\.example\.com/`, `[[:alpha:]-z]`, `\d+`,
	}
	for _, p := range accept {
		if rustRejects(p) {
			t.Errorf("%q must be accepted", p)
		}
	}
}

func TestNonASCIIHostFailSafe(t *testing.T) {
	stored := func(uri string, m MatchType) []Entry {
		return []Entry{makeEntry("e", nil, nil, []URI{{URI: uri, MatchType: &m}})}
	}
	for _, m := range []MatchType{MatchDomain, MatchHost} {
		noMatches(t, stored("https://i.com", m), "https://İ.com", nil, nil, false, "dotted capital I")
		noMatches(t, stored("https://xn--i-9bb.com", m), "https://İ.com", nil, nil, false, "punycode of rust")
		noMatches(t, stored("https://i.com", m), "https://i̇.com", nil, nil, false, "combining dot")
		noMatches(t, stored("https://é.com", m), "https://é.com", nil, nil, false, "NFC stored, NFD needle")
		noMatches(t, stored("https://é.com", m), "https://é.com", nil, nil, false, "NFD stored, NFC needle")
		noMatches(t, stored("https://com", MatchDomain), "https://é.com", nil, nil, false, "no suffix logic")
		noMatches(t, stored("https://é.com", m), "https://x.com", nil, nil, false, "ASCII needle")
		oneMatch(t, stored("https://münchen.de", m), "https://münchen.de/x", nil, nil, 0, false, "identical")
		oneMatch(t, stored("https://xn--mnchen-3ya.de", m), "https://xn--mnchen-3ya.de", nil, nil, 0, false, "punycode equal")
		noMatches(t, stored("https://münchen.de:8080", m), "https://münchen.de", nil, nil, false, "port differs")
	}
	oneMatch(t, stored("https://münchen.de", MatchDomain), "https://münchen.de", nil, nil, 0, false, "identical domain")
	noMatches(t, stored("https://münchen.de", MatchDomain), "https://www.münchen.de", nil, nil, false, "no subdomain logic")
}

func TestURLLengthCap(t *testing.T) {
	long := "https://a.com/" + strings.Repeat("x", maxURLLen)
	if _, err := ParseURL(long); err == nil {
		t.Fatal("long URL parsed")
	}
	if n := ParseNeedle(long); n.Kind != NeedleName {
		t.Fatalf("long needle kind %d", n.Kind)
	}
	m := MatchStartsWith
	entries := []Entry{makeEntry("e", nil, nil, []URI{{URI: long, MatchType: &m}})}
	noMatches(t, entries, "https://a.com/x", nil, nil, false, "long stored")
}

func TestHostileURLParseTime(t *testing.T) {
	const n = 400_000
	cases := map[string]string{
		"opaque":   "foo:" + strings.Repeat("a b", n/3),
		"query":    "https://a.com/?" + strings.Repeat("é q", n/3),
		"fragment": "https://a.com/#" + strings.Repeat("é q", n/3),
		"userinfo": "https://" + strings.Repeat("u@", n/2) + "h.com",
		"path":     "https://a.com/" + strings.Repeat("a/../b/", n/7),
		"host":     "https://" + strings.Repeat("a.", n/2) + "com",
		"authat":   "https://" + strings.Repeat("@", n) + "h",
	}
	for name, in := range cases {
		start := time.Now()
		_, _ = parseURLUncapped(in)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
}
