package match

// The test vectors below are ported from the unit tests of rbw 1.15.0
// (src/bin/rbw/commands.rs, module test), which is licensed under the MIT
// license:
//
//	This software is Copyright (c) 2021 by Jesse Luehrs.
//	This is free software, licensed under: The MIT (X11) License
//
// The names, entries, needles and expected indexes are the ones of rbw.
// The helpers oneMatch, noMatches, manyMatches and makeEntry keep the
// semantics of the Rust helpers one_match, no_matches, many_matches and
// make_entry.

import (
	"crypto/rand"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func sp(s string) *string { return &s }

func mtp(m MatchType) *MatchType { return &m }

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func makeEntry(name string, user, folder *string, uris ...[]URI) Entry {
	e := Entry{ID: newUUIDv4(), Type: "Login", Folder: folder, Name: name, User: user}
	for _, u := range uris {
		e.URIs = append(e.URIs, u...)
	}
	return e
}

func oneMatch(t *testing.T, entries []Entry, needle string, user, folder *string, idx int, ignoreCase bool, msg string) {
	t.Helper()
	got, err := FindEntryRaw(entries, ParseNeedle(needle), user, folder, ignoreCase)
	if err != nil {
		t.Errorf("%s (%q): %v", msg, needle, err)
		return
	}
	if !reflect.DeepEqual(got, entries[idx]) {
		t.Errorf("%s (%q): got %q, want entry %d (%q)", msg, needle, got.DisplayName(), idx, entries[idx].DisplayName())
	}
}

func noMatches(t *testing.T, entries []Entry, needle string, user, folder *string, ignoreCase bool, msg string) {
	t.Helper()
	_, err := FindEntryRaw(entries, ParseNeedle(needle), user, folder, ignoreCase)
	if err == nil || !strings.Contains(err.Error(), "no entry found") {
		t.Errorf("%s (%q): got %v, want no entry found", msg, needle, err)
	}
}

func manyMatches(t *testing.T, entries []Entry, needle string, user, folder *string, ignoreCase bool, msg string) {
	t.Helper()
	_, err := FindEntryRaw(entries, ParseNeedle(needle), user, folder, ignoreCase)
	if err == nil || !strings.Contains(err.Error(), "multiple entries found") {
		t.Errorf("%s (%q): got %v, want multiple entries found", msg, needle, err)
	}
}

func TestFindEntry(t *testing.T) {
	entries := []Entry{
		makeEntry("github", sp("foo"), nil),
		makeEntry("gitlab", sp("foo"), nil),
		makeEntry("gitlab", sp("bar"), nil),
		makeEntry("gitter", sp("baz"), nil),
		makeEntry("git", sp("foo"), nil),
		makeEntry("bitwarden", nil, nil),
		makeEntry("github", sp("foo"), sp("websites")),
		makeEntry("github", sp("foo"), sp("ssh")),
		makeEntry("github", sp("root"), sp("ssh")),
		makeEntry("codeberg", sp("foo"), nil),
		makeEntry("codeberg", nil, nil),
		makeEntry("1password", sp("foo"), nil),
		makeEntry("1password", nil, sp("foo")),
	}
	oneMatch(t, entries, "github", sp("foo"), nil, 0, false, "foo@github")
	oneMatch(t, entries, "GITHUB", sp("foo"), nil, 0, true, "foo@GITHUB")
	oneMatch(t, entries, "github", nil, nil, 0, false, "github")
	oneMatch(t, entries, "GITHUB", nil, nil, 0, true, "GITHUB")
	oneMatch(t, entries, "gitlab", sp("foo"), nil, 1, false, "foo@gitlab")
	oneMatch(t, entries, "GITLAB", sp("foo"), nil, 1, true, "foo@GITLAB")
	oneMatch(t, entries, "git", sp("bar"), nil, 2, false, "bar@git")
	oneMatch(t, entries, "GIT", sp("bar"), nil, 2, true, "bar@GIT")
	oneMatch(t, entries, "gitter", sp("ba"), nil, 3, false, "ba@gitter")
	oneMatch(t, entries, "GITTER", sp("ba"), nil, 3, true, "ba@GITTER")
	oneMatch(t, entries, "git", sp("foo"), nil, 4, false, "foo@git")
	oneMatch(t, entries, "GIT", sp("foo"), nil, 4, true, "foo@GIT")
	oneMatch(t, entries, "git", nil, nil, 4, false, "git")
	oneMatch(t, entries, "GIT", nil, nil, 4, true, "GIT")
	oneMatch(t, entries, "bitwarden", nil, nil, 5, false, "bitwarden")
	oneMatch(t, entries, "BITWARDEN", nil, nil, 5, true, "BITWARDEN")
	oneMatch(t, entries, "github", sp("foo"), sp("websites"), 6, false, "websites/foo@github")
	oneMatch(t, entries, "GITHUB", sp("foo"), sp("websites"), 6, true, "websites/foo@GITHUB")
	oneMatch(t, entries, "github", sp("foo"), sp("ssh"), 7, false, "ssh/foo@github")
	oneMatch(t, entries, "GITHUB", sp("foo"), sp("ssh"), 7, true, "ssh/foo@GITHUB")
	oneMatch(t, entries, "github", sp("root"), nil, 8, false, "ssh/root@github")
	oneMatch(t, entries, "GITHUB", sp("root"), nil, 8, true, "ssh/root@GITHUB")
	noMatches(t, entries, "gitlab", sp("baz"), nil, false, "baz@gitlab")
	noMatches(t, entries, "GITLAB", sp("baz"), nil, true, "baz@")
	noMatches(t, entries, "bitbucket", sp("foo"), nil, false, "foo@bitbucket")
	noMatches(t, entries, "BITBUCKET", sp("foo"), nil, true, "foo@BITBUCKET")
	noMatches(t, entries, "github", sp("foo"), sp("bar"), false, "bar/foo@github")
	noMatches(t, entries, "GITHUB", sp("foo"), sp("bar"), true, "bar/foo@")
	noMatches(t, entries, "gitlab", sp("foo"), sp("bar"), false, "bar/foo@gitlab")
	noMatches(t, entries, "GITLAB", sp("foo"), sp("bar"), true, "bar/foo@GITLAB")
	manyMatches(t, entries, "gitlab", nil, nil, false, "gitlab")
	manyMatches(t, entries, "gitlab", nil, nil, true, "GITLAB")
	manyMatches(t, entries, "gi", sp("foo"), nil, false, "foo@gi")
	manyMatches(t, entries, "GI", sp("foo"), nil, true, "foo@GI")
	manyMatches(t, entries, "git", sp("ba"), nil, false, "ba@git")
	manyMatches(t, entries, "GIT", sp("ba"), nil, true, "ba@GIT")
	manyMatches(t, entries, "github", sp("foo"), sp("s"), false, "s/foo@github")
	manyMatches(t, entries, "GITHUB", sp("foo"), sp("s"), true, "s/foo@GITHUB")
	oneMatch(t, entries, "codeberg", sp("foo"), nil, 9, false, "foo@codeberg")
	oneMatch(t, entries, "codeberg", nil, nil, 10, false, "codeberg")
	noMatches(t, entries, "codeberg", sp("bar"), nil, false, "bar@codeberg")
	manyMatches(t, entries, "1password", nil, nil, false, "1password")
}

func TestFindByUuid(t *testing.T) {
	entries := []Entry{
		makeEntry("github", sp("foo"), nil),
		makeEntry("gitlab", sp("foo"), nil),
		makeEntry("gitlab", sp("bar"), nil),
		makeEntry("12345678-1234-1234-1234-1234567890ab", nil, nil),
		makeEntry("12345678-1234-1234-1234-1234567890AC", nil, nil),
		makeEntry("123456781234123412341234567890AD", nil, nil),
	}
	oneMatch(t, entries, entries[0].ID, nil, nil, 0, false, "foo@github")
	oneMatch(t, entries, entries[1].ID, nil, nil, 1, false, "foo@gitlab")
	oneMatch(t, entries, entries[2].ID, nil, nil, 2, false, "bar@gitlab")
	oneMatch(t, entries, strings.ToUpper(entries[0].ID), nil, nil, 0, false, "foo@github")
	oneMatch(t, entries, strings.ToLower(entries[0].ID), nil, nil, 0, false, "foo@github")
	oneMatch(t, entries, entries[3].ID, nil, nil, 3, false, "")
	oneMatch(t, entries, "12345678-1234-1234-1234-1234567890ab", nil, nil, 3, false, "")
	noMatches(t, entries, "12345678-1234-1234-1234-1234567890AB", nil, nil, false, "")
	oneMatch(t, entries, "12345678-1234-1234-1234-1234567890AB", nil, nil, 3, true, "")
	oneMatch(t, entries, entries[4].ID, nil, nil, 4, false, "")
	oneMatch(t, entries, "12345678-1234-1234-1234-1234567890AC", nil, nil, 4, false, "")
	oneMatch(t, entries, entries[5].ID, nil, nil, 5, false, "")
	oneMatch(t, entries, "123456781234123412341234567890AD", nil, nil, 5, false, "")
}

func TestFindByUrlDefault(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: nil}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: nil}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: nil}}),
		makeEntry("four", nil, nil, []URI{{URI: "four.com", MatchType: nil}}),
		makeEntry("five", nil, nil, []URI{{URI: "https://five.com:8080/", MatchType: nil}}),
		makeEntry("six", nil, nil, []URI{{URI: "six.com:8080", MatchType: nil}}),
		makeEntry("seven", nil, nil, []URI{{URI: "192.168.0.128:8080", MatchType: nil}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	oneMatch(t, entries, "https://login.one.com/", nil, nil, 0, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/other-page", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
	oneMatch(t, entries, "https://four.com/", nil, nil, 3, false, "four")
	oneMatch(t, entries, "https://five.com:8080/", nil, nil, 4, false, "five")
	noMatches(t, entries, "https://five.com/", nil, nil, false, "five")
	oneMatch(t, entries, "https://six.com:8080/", nil, nil, 5, false, "six")
	noMatches(t, entries, "https://six.com/", nil, nil, false, "six")
	oneMatch(t, entries, "https://192.168.0.128:8080/", nil, nil, 6, false, "seven")
	noMatches(t, entries, "https://192.168.0.128/", nil, nil, false, "seven")
}

func TestFindByUrlDomain(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchDomain)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchDomain)}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: mtp(MatchDomain)}}),
		makeEntry("four", nil, nil, []URI{{URI: "four.com", MatchType: mtp(MatchDomain)}}),
		makeEntry("five", nil, nil, []URI{{URI: "https://five.com:8080/", MatchType: mtp(MatchDomain)}}),
		makeEntry("six", nil, nil, []URI{{URI: "six.com:8080", MatchType: mtp(MatchDomain)}}),
		makeEntry("seven", nil, nil, []URI{{URI: "192.168.0.128:8080", MatchType: mtp(MatchDomain)}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	oneMatch(t, entries, "https://login.one.com/", nil, nil, 0, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/other-page", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
	oneMatch(t, entries, "https://four.com/", nil, nil, 3, false, "four")
	oneMatch(t, entries, "https://five.com:8080/", nil, nil, 4, false, "five")
	noMatches(t, entries, "https://five.com/", nil, nil, false, "five")
	oneMatch(t, entries, "https://six.com:8080/", nil, nil, 5, false, "six")
	noMatches(t, entries, "https://six.com/", nil, nil, false, "six")
	oneMatch(t, entries, "https://192.168.0.128:8080/", nil, nil, 6, false, "seven")
	noMatches(t, entries, "https://192.168.0.128/", nil, nil, false, "seven")
}

func TestFindByUrlHost(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchHost)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchHost)}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: mtp(MatchHost)}}),
		makeEntry("four", nil, nil, []URI{{URI: "four.com", MatchType: mtp(MatchHost)}}),
		makeEntry("five", nil, nil, []URI{{URI: "https://five.com:8080/", MatchType: mtp(MatchHost)}}),
		makeEntry("six", nil, nil, []URI{{URI: "six.com:8080", MatchType: mtp(MatchHost)}}),
		makeEntry("seven", nil, nil, []URI{{URI: "192.168.0.128:8080", MatchType: mtp(MatchHost)}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	noMatches(t, entries, "https://login.one.com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/other-page", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
	oneMatch(t, entries, "https://four.com/", nil, nil, 3, false, "four")
	oneMatch(t, entries, "https://five.com:8080/", nil, nil, 4, false, "five")
	noMatches(t, entries, "https://five.com/", nil, nil, false, "five")
	oneMatch(t, entries, "https://six.com:8080/", nil, nil, 5, false, "six")
	noMatches(t, entries, "https://six.com/", nil, nil, false, "six")
	oneMatch(t, entries, "https://192.168.0.128:8080/", nil, nil, 6, false, "seven")
	noMatches(t, entries, "https://192.168.0.128/", nil, nil, false, "seven")
}

func TestFindByUrlStartsWith(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchStartsWith)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchStartsWith)}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: mtp(MatchStartsWith)}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	noMatches(t, entries, "https://login.one.com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/login", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/login/sso", nil, nil, 1, false, "two")
	noMatches(t, entries, "https://two.com/", nil, nil, false, "two")
	noMatches(t, entries, "https://two.com/other-page", nil, nil, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
}

func TestFindByUrlExact(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchExact)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchExact)}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: mtp(MatchExact)}}),
		makeEntry("four", nil, nil, []URI{{URI: "https://four.com", MatchType: mtp(MatchExact)}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	oneMatch(t, entries, "https://one.com", nil, nil, 0, false, "one")
	noMatches(t, entries, "https://one.com/foo", nil, nil, false, "one")
	noMatches(t, entries, "https://login.one.com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/login", nil, nil, 1, false, "two")
	noMatches(t, entries, "https://two.com/login/sso", nil, nil, false, "two")
	noMatches(t, entries, "https://two.com/", nil, nil, false, "two")
	noMatches(t, entries, "https://two.com/other-page", nil, nil, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
	oneMatch(t, entries, "https://four.com/", nil, nil, 3, false, "four")
	oneMatch(t, entries, "https://four.com", nil, nil, 3, false, "four")
	noMatches(t, entries, "https://four.com/foo", nil, nil, false, "four")
}

func TestFindByUrlRegex(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "^https://one\\.com/$", MatchType: mtp(MatchRegularExpression)}}),
		makeEntry("two", nil, nil, []URI{{URI: "^https://two\\.com/(login|start)", MatchType: mtp(MatchRegularExpression)}}),
		makeEntry("three", nil, nil, []URI{{URI: "^https://(login\\.)?three\\.com/$", MatchType: mtp(MatchRegularExpression)}}),
	}
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	noMatches(t, entries, "https://login.one.com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://one.com:443/", nil, nil, 0, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	oneMatch(t, entries, "https://two.com/login", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/start", nil, nil, 1, false, "two")
	oneMatch(t, entries, "https://two.com/login/sso", nil, nil, 1, false, "two")
	noMatches(t, entries, "https://two.com/", nil, nil, false, "two")
	noMatches(t, entries, "https://two.com/other-page", nil, nil, false, "two")
	oneMatch(t, entries, "https://login.three.com/", nil, nil, 2, false, "three")
	oneMatch(t, entries, "https://three.com/", nil, nil, 2, false, "three")
	noMatches(t, entries, "https://www.three.com/", nil, nil, false, "three")
}

func TestFindByUrlNever(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchNever)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchNever)}}),
		makeEntry("three", nil, nil, []URI{{URI: "https://login.three.com/", MatchType: mtp(MatchNever)}}),
		makeEntry("four", nil, nil, []URI{{URI: "four.com", MatchType: mtp(MatchNever)}}),
		makeEntry("five", nil, nil, []URI{{URI: "https://five.com:8080/", MatchType: mtp(MatchNever)}}),
		makeEntry("six", nil, nil, []URI{{URI: "six.com:8080", MatchType: mtp(MatchNever)}}),
	}
	noMatches(t, entries, "https://one.com/", nil, nil, false, "one")
	noMatches(t, entries, "https://login.one.com/", nil, nil, false, "one")
	noMatches(t, entries, "https://one.com:443/", nil, nil, false, "one")
	noMatches(t, entries, "one.com", nil, nil, false, "one")
	noMatches(t, entries, "https", nil, nil, false, "one")
	noMatches(t, entries, "com", nil, nil, false, "one")
	noMatches(t, entries, "https://com/", nil, nil, false, "one")
	noMatches(t, entries, "https://two.com/", nil, nil, false, "two")
	noMatches(t, entries, "https://two.com/other-page", nil, nil, false, "two")
	noMatches(t, entries, "https://login.three.com/", nil, nil, false, "three")
	noMatches(t, entries, "https://three.com/", nil, nil, false, "three")
	noMatches(t, entries, "https://four.com/", nil, nil, false, "four")
	noMatches(t, entries, "https://five.com:8080/", nil, nil, false, "five")
	noMatches(t, entries, "https://five.com/", nil, nil, false, "five")
	noMatches(t, entries, "https://six.com:8080/", nil, nil, false, "six")
	noMatches(t, entries, "https://six.com/", nil, nil, false, "six")
}

func TestFindWithMultipleUrls(t *testing.T) {
	entries := []Entry{
		makeEntry("one", nil, nil, []URI{{URI: "https://one.com/", MatchType: mtp(MatchDomain)}, {URI: "https://two.com/", MatchType: mtp(MatchDomain)}}),
		makeEntry("two", nil, nil, []URI{{URI: "https://two.com/login", MatchType: mtp(MatchDomain)}}),
	}
	noMatches(t, entries, "https://zero.com/", nil, nil, false, "zero")
	oneMatch(t, entries, "https://one.com/", nil, nil, 0, false, "one")
	manyMatches(t, entries, "https://two.com/", nil, nil, false, "two")
}
