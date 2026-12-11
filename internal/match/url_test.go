package match

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// The expectations in testdata/url_cases.json come from the WHATWG parser of
// Node.js 24 (ada): `new URL(input)` gives the scheme (protocol), host
// (hostname), port, path (pathname) and serialisation (href). The file lists
// each input, ok=false when `new URL` throws. The input list was written by
// hand. The IDNA cases only use characters that need no UTS 46 mapping table.

type urlCase struct {
	In     string `json:"in"`
	OK     bool   `json:"ok"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   string `json:"port"`
	HasP   bool   `json:"hasPort"`
	Path   string `json:"path"`
	Href   string `json:"href"`
}

func loadURLCases(t testing.TB) []urlCase {
	raw, err := os.ReadFile("testdata/url_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []urlCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// failSafeHosts lists inputs whose host needs a UTS 46 mapping. gbw keeps them
// distinct from the mapped host (see DEVIATIONS.md "URL host (non-ASCII)").
var failSafeHosts = map[string]bool{
	"http://MÜNCHEN.de":  true,
	"http://ｅｘａｍｐｌｅ.com": true,
	"http://example。com": true,
}

func TestURLConformance(t *testing.T) {
	cases := loadURLCases(t)
	if len(cases) < 80 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		t.Run(strconv.Quote(c.In), func(t *testing.T) {
			u, err := ParseURL(c.In)
			if !c.OK {
				if err == nil {
					t.Fatalf("parsed %q, want an error", u.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("error, want %q", c.Href)
			}
			if failSafeHosts[c.In] {
				if h, _ := u.HostStr(); h == c.Host || !u.nonASCII {
					t.Errorf("host %q must differ from %q and be marked non-ASCII", h, c.Host)
				}
				return
			}
			if got := u.String(); got != c.Href {
				t.Errorf("href %q, want %q", got, c.Href)
			}
			if u.Scheme() != c.Scheme {
				t.Errorf("scheme %q, want %q", u.Scheme(), c.Scheme)
			}
			if h, _ := u.HostStr(); h != c.Host {
				t.Errorf("host %q, want %q", h, c.Host)
			}
			p, ok := u.Port()
			if ok != c.HasP || (ok && strconv.Itoa(p) != c.Port) {
				t.Errorf("port %d,%v, want %q", p, ok, c.Port)
			}
			if u.Path() != c.Path {
				t.Errorf("path %q, want %q", u.Path(), c.Path)
			}
		})
	}
}

func TestURLRustSpecifics(t *testing.T) {
	tests := []struct {
		in       string
		href     string
		hasHost  bool
		special  bool
		hostWant string
	}{
		{"file:///etc/passwd", "file:///etc/passwd", false, true, ""},
		{"http://a/b^c", "http://a/b^c", true, true, "a"},
		{"foo:///x", "foo:///x", false, false, ""},
	}
	for _, tc := range tests {
		u, err := ParseURL(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if u.String() != tc.href {
			t.Errorf("%q: href %q, want %q", tc.in, u.String(), tc.href)
		}
		h, ok := u.HostStr()
		if ok != tc.hasHost || h != tc.hostWant || u.IsSpecial() != tc.special {
			t.Errorf("%q: host %q,%v special %v", tc.in, h, ok, u.IsSpecial())
		}
	}
}

func TestPunycode(t *testing.T) {
	tests := map[string]string{
		"münchen.de":       "xn--mnchen-3ya.de",
		"例え.jp":            "xn--r8jz45g.jp",
		"bücher.example":   "xn--bcher-kva.example",
		"faß.de":           "xn--fa-hia.de",
		"MÜNCHEN.de":       "xn--mnchen-psa.de",
		"☃.net":            "xn--n3h.net",
		"ドメイン.テスト":         "xn--eckwd4c7c.xn--zckzah",
		"пример.рф":        "xn--e1afmkfd.xn--p1ai",
		"-> $1.00 <-.test": "-> $1.00 <-.test",
	}
	for in, want := range tests {
		got, ok := domainToASCII(in)
		if !ok || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, ok, want)
		}
	}
}

func FuzzURLParse(f *testing.F) {
	for _, c := range loadURLCases(f) {
		f.Add(c.In)
	}
	f.Fuzz(func(t *testing.T, in string) {
		u, err := ParseURL(in)
		if err != nil {
			return
		}
		s := u.String()
		if len(s) > maxURLLen {
			return
		}
		u2, err := ParseURL(s)
		if err != nil {
			t.Fatalf("%q -> %q does not parse again", in, s)
		}
		if u2.String() != s {
			t.Fatalf("%q -> %q -> %q", in, s, u2.String())
		}
	})
}
