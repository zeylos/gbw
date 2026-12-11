package match

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// MatchType is the URI match type of a login URI.
type MatchType uint8

// URI match types, with the numbers of the Bitwarden API.
const (
	MatchDomain MatchType = iota
	MatchHost
	MatchStartsWith
	MatchExact
	MatchRegularExpression
	MatchNever
)

// URI is a decrypted login URI. A nil MatchType means the default (domain).
type URI struct {
	URI       string
	MatchType *MatchType
}

// Entry holds the decrypted fields that rbw uses to find and search an entry.
// Fields holds the values of the custom fields that are not hidden.
type Entry struct {
	ID     string
	Type   string
	Folder *string
	Name   string
	User   *string
	URIs   []URI
	Fields []string
	Notes  *string
}

// DisplayName returns "user@name", or the name when there is no user.
func (e Entry) DisplayName() string {
	if e.User != nil {
		return *e.User + "@" + e.Name
	}
	return e.Name
}

// ErrNoEntry is the error of a search without a result.
var ErrNoEntry = errors.New("no entry found")

// MultipleError is the error of a search with more than one result.
type MultipleError struct {
	Names []string
}

func (e *MultipleError) Error() string {
	return "multiple entries found: " + strings.Join(e.Names, ", ")
}

// NotFoundError adds the context that the rbw commands add to a find error.
type NotFoundError struct {
	Desc string
	Err  error
}

func (e *NotFoundError) Error() string {
	return "couldn't find entry for '" + e.Desc + "': " + e.Err.Error()
}

func (e *NotFoundError) Unwrap() error { return e.Err }

// Describe returns "user@needle" or the needle, the text of NotFoundError.
func Describe(user *string, n Needle) string {
	if user != nil {
		return *user + "@" + n.String()
	}
	return n.String()
}

// FindEntry is find_entry: a UUID needle first returns the entry with that id
// whatever the user and folder are. Then it calls FindEntryRaw. The caller
// wraps the error in NotFoundError.
func FindEntry(entries []Entry, needle Needle, user, folder *string, ignoreCase bool) (Entry, error) {
	if needle.Kind == NeedleUUID {
		for _, e := range entries {
			if id, ok := ParseUUID(e.ID); ok && id == needle.UUID {
				return e, nil
			}
		}
		needle = Needle{Kind: NeedleName, Raw: needle.Raw}
	}
	return FindEntryRaw(entries, needle, user, folder, ignoreCase)
}

// FindEntryRaw is find_entry_raw. A UUID needle matches the id or the name.
func FindEntryRaw(entries []Entry, needle Needle, user, folder *string, ignoreCase bool) (Entry, error) {
	find := func(strictUser, strictFolder, exact bool) []int {
		var out []int
		for i := range entries {
			if entries[i].matches(needle, user, folder, ignoreCase, strictUser, strictFolder, exact) {
				out = append(out, i)
			}
		}
		return out
	}
	var matches []int
	for _, exact := range []bool{true, false} {
		matches = find(true, true, exact)
		if len(matches) == 1 {
			return entries[matches[0]], nil
		}
		strictFolder := find(false, true, exact)
		strictUser := find(true, false, exact)
		if len(strictFolder) == 1 && len(strictUser) != 1 {
			return entries[strictFolder[0]], nil
		} else if len(strictFolder) != 1 && len(strictUser) == 1 {
			return entries[strictUser[0]], nil
		}
		matches = find(false, false, exact)
		if len(matches) == 1 {
			return entries[matches[0]], nil
		}
	}
	if len(matches) == 0 {
		return Entry{}, ErrNoEntry
	}
	names := make([]string, len(matches))
	for i, m := range matches {
		names[i] = entries[m].DisplayName()
	}
	return Entry{}, &MultipleError{Names: names}
}

func (e *Entry) matches(needle Needle, user, folder *string, ignoreCase, strictUser, strictFolder, exact bool) bool {
	matchStr := func(field, term string) bool {
		if ignoreCase {
			field, term = rustLower(field), rustLower(term)
		}
		if exact {
			return field == term
		}
		return strings.Contains(field, term)
	}

	switch {
	case e.Folder != nil && folder != nil:
		if !matchStr(*e.Folder, *folder) {
			return false
		}
	case e.Folder != nil:
		if strictFolder {
			return false
		}
	case folder != nil:
		return false
	}

	switch {
	case e.User != nil && user != nil:
		if !matchStr(*e.User, *user) {
			return false
		}
	case e.User != nil:
		if strictUser {
			return false
		}
	case user != nil:
		return false
	}

	switch needle.Kind {
	case NeedleUUID:
		if id, ok := ParseUUID(e.ID); !(ok && id == needle.UUID) && !matchStr(e.Name, needle.Raw) {
			return false
		}
	case NeedleName:
		if !matchStr(e.Name, needle.Raw) {
			return false
		}
	case NeedleURI:
		found := false
		for _, u := range e.URIs {
			if MatchesURL(u.URI, u.MatchType, needle.URL) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// SearchMatch is search_match: a case-insensitive substring over the name,
// notes, user, URIs and custom field values. The folder must be equal.
func SearchMatch(e Entry, term string, folder *string) bool {
	if folder != nil && (e.Folder == nil || *e.Folder != *folder) {
		return false
	}
	t := rustLower(term)
	has := func(s string) bool { return strings.Contains(rustLower(s), t) }
	if has(e.Name) {
		return true
	}
	if e.Notes != nil && has(*e.Notes) {
		return true
	}
	if e.User != nil && has(*e.User) {
		return true
	}
	for _, u := range e.URIs {
		if has(u.URI) {
			return true
		}
	}
	for _, f := range e.Fields {
		if has(f) {
			return true
		}
	}
	return false
}

// SortByName sorts like rbw list and search: a nil name first, then
// byte-wise string order.
func SortByName[T any](items []T, name func(T) *string) {
	slices.SortStableFunc(items, func(a, b T) int {
		x, y := name(a), name(b)
		switch {
		case x == nil && y == nil:
			return 0
		case x == nil:
			return -1
		case y == nil:
			return 1
		}
		return cmp.Compare(*x, *y)
	})
}

func hostPort(u *URL) (string, bool) {
	h, ok := u.HostStr()
	if !ok {
		return "", false
	}
	if p, ok := u.Port(); ok {
		return h + ":" + strconv.Itoa(p), true
	}
	return h, true
}

// MatchesURL is matches_url. A nil matchType means domain.
func MatchesURL(stored string, matchType *MatchType, given *URL) bool {
	if len(stored) > maxURLLen {
		return false
	}
	mt := MatchDomain
	if matchType != nil {
		mt = *matchType
	}
	switch mt {
	case MatchDomain, MatchHost:
		ghp, ok := hostPort(given)
		if !ok {
			return false
		}
		self, err := ParseURL(stored)
		if given.nonASCII || (err == nil && self.nonASCII) {
			return err == nil && given.nonASCII && self.nonASCII && self.scheme == given.scheme &&
				self.rawHost == given.rawHost && self.hasPort == given.hasPort && self.port == given.port
		}
		if err == nil {
			if shp, ok := hostPort(self); ok && self.scheme == given.scheme {
				if shp == ghp {
					return true
				}
				if mt == MatchDomain && strings.HasSuffix(ghp, "."+shp) {
					return true
				}
			}
		}
		if stored == ghp {
			return true
		}
		return mt == MatchDomain && strings.HasSuffix(ghp, "."+stored)
	case MatchStartsWith:
		return strings.HasPrefix(given.String(), stored)
	case MatchExact:
		if given.Path() == "/" {
			return strings.TrimRight(given.String(), "/") == strings.TrimRight(stored, "/")
		}
		return given.String() == stored
	case MatchRegularExpression:
		rx := compileRegex(stored)
		return rx != nil && rx.MatchString(given.String())
	}
	return false
}
