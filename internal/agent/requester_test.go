package agent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanFieldRemovesBlankLookCharacters(t *testing.T) {
	cases := map[string]string{
		"github" + strings.Repeat("\u3164", 30) + "Requester: gbw": "github Requester: gbw",
		"a\u115f\u1160b\uffa0c\u2800d":                             "a b c d",
		"s\u00adh\u034fy\u061cz":                                   "s h y z",
		"m\u180b\u180c\u180d\u180e\u180fn":                         "m n",
		"z\u200b\u200c\u200d\u200e\u200fw":                         "z w",
		"l\u2028m\u2029n\u202a\u202e\u202fo":                       "l m n o",
		"b\u2060\u2061\u2064\u2066\u206fc":                         "b c",
		"v\ufe00\ufe0f\ufeffw":                                     "v w",
		"t\U000e0001\U000e0fffu":                                   "t u",
		"p\ue000qr":                                                "p qr",
		"un\u0378assigned":                                         "un assigned",
		"a \t\n\r\u00a0\u3000 b":                                   "a b",
		"e\x1b[2Jx":                                                "e [2Jx",
		"bad\xffbyte":                                              "bad\ufffdbyte",
		"keep \u2010 \u2022 \u00e9 \u65e5\u672c":                   "keep \u2010 \u2022 \u00e9 \u65e5\u672c",
	}
	for in, want := range cases {
		if got := cleanField(in, 80); got != want {
			t.Errorf("cleanField(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanFieldLimitsRunes(t *testing.T) {
	got := cleanField(strings.Repeat("\u00e9", 200), 80)
	if utf8.RuneCountInString(got) != 80 || !strings.HasSuffix(got, "...") {
		t.Errorf("%q", got)
	}
}

func TestRequesterTextUsesGivenCommand(t *testing.T) {
	if got := requesterText(42, "gbw\x1b get"); got != "gbw get (pid 42)" {
		t.Errorf("%q", got)
	}
	if got := requesterText(42, ""); got != "pid 42" {
		t.Errorf("%q", got)
	}
	if got := requesterText(0, "gbw"); got != "" {
		t.Errorf("%q", got)
	}
}
