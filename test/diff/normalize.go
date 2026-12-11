package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var multiRE = regexp.MustCompile(`multiple entries found: (.*)`)

// canonMultiple sorts the names in "multiple entries found: a, b". The tool lists them in the
// order of the server answer, which changes at each seed.
func canonMultiple(b []byte) []byte {
	return multiRE.ReplaceAllFunc(b, func(m []byte) []byte {
		list := strings.TrimPrefix(string(m), "multiple entries found: ")
		parts := strings.Split(list, ", ")
		sort.Strings(parts)
		return []byte("multiple entries found: " + strings.Join(parts, ", "))
	})
}

// fieldsOf returns the value of --fields in the arguments, or the default "name".
func fieldsOf(args []string) []string {
	for i, a := range args {
		if a == "--fields" && i+1 < len(args) {
			return strings.Split(args[i+1], ",")
		}
		if v, ok := strings.CutPrefix(a, "--fields="); ok {
			return strings.Split(v, ",")
		}
	}
	return []string{"name"}
}

func hasArg(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// ListProbe returns the arguments of the call that prints the name of each line, when the output of
// args has no name column and no JSON. The probe is args with the field "name" added at the end.
func ListProbe(args []string) ([]string, bool) {
	if hasArg(args, "--raw") || slices.Contains(fieldsOf(args), "name") {
		return nil, false
	}
	out := slices.Clone(args)
	for i, a := range out {
		if a == "--fields" && i+1 < len(out) {
			out[i+1] += ",name"
			return out, true
		}
		if v, ok := strings.CutPrefix(a, "--fields="); ok {
			out[i] = "--fields=" + v + ",name"
			return out, true
		}
	}
	return nil, false
}

// CanonList puts the output of "list" and "search" in canonical order.
//
// rbw decrypts only the requested fields, then sorts the entries by name with an unstable sort.
//   - With the field "name", the lines are sorted by name. Only lines with EQUAL names can differ in order
//     between two runs, because their order depends on the order of the server answer. CanonList checks that
//     the names do not decrease. Then it sorts, by their text, only the lines inside each run of equal names.
//     All other lines stay in the order of the tool.
//   - Without the field "name", every sort key is empty. rbw then keeps the order of its database, which is
//     the order of the server answer and changes at each seed. The order of the lines has no meaning. The name
//     of a line cannot be found from the line. So probe must be the output of ListProbe(args): the same lines
//     with the name as last column, sorted by name by the tool. CanonList checks that the probe holds the
//     same lines as out (as a multiset), then returns the lines of the probe without the name column, with
//     the ties sorted as above. Both sides of the offline comparison get the same order.
//
// For --raw output (a JSON array) the name is the field "name" of each object. The offline test must call
// CanonList on the normalised output of gbw, and ListProbe and CanonList for the calls without name.
func CanonList(args []string, out, probe []byte) ([]byte, error) {
	if len(out) == 0 {
		return out, nil
	}
	if hasArg(args, "--raw") {
		return canonRaw(out)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	names := make([]string, len(lines))
	if col := slices.Index(fieldsOf(args), "name"); col >= 0 {
		for i, l := range lines {
			cells := strings.Split(l, "\t")
			if col >= len(cells) {
				return nil, fmt.Errorf("line %q has no column %d", l, col)
			}
			names[i] = cells[col]
		}
	} else {
		if probe == nil {
			return nil, fmt.Errorf("the fields have no name and no probe output was given")
		}
		plines := strings.Split(strings.TrimSuffix(string(probe), "\n"), "\n")
		if len(plines) != len(lines) {
			return nil, fmt.Errorf("probe has %d lines, the output has %d", len(plines), len(lines))
		}
		stripped := make([]string, len(plines))
		for i, pl := range plines {
			cells := strings.Split(pl, "\t")
			if len(cells) < 2 {
				return nil, fmt.Errorf("probe line %q has no name column", pl)
			}
			stripped[i], names[i] = strings.Join(cells[:len(cells)-1], "\t"), cells[len(cells)-1]
		}
		sorted := slices.Clone(lines)
		slices.Sort(sorted)
		check := slices.Clone(stripped)
		slices.Sort(check)
		if !slices.Equal(sorted, check) {
			return nil, fmt.Errorf("the probe lines are not the lines of the output")
		}
		lines = stripped
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			return nil, fmt.Errorf("lines are not sorted by name: %q before %q", names[i-1], names[i])
		}
	}
	sortRuns(names, lines)
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// sortRuns sorts the items of each run of equal keys by their text. The keys must be sorted.
func sortRuns(keys, items []string) {
	for start := 0; start < len(keys); {
		end := start + 1
		for end < len(keys) && keys[end] == keys[start] {
			end++
		}
		sort.Strings(items[start:end])
		start = end
	}
}

var nameLineRE = regexp.MustCompile(`^    "name": (".*"),?$`)

func canonRaw(out []byte) ([]byte, error) {
	if string(out) == "[]\n" {
		return out, nil
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if lines[0] != "[" || lines[len(lines)-1] != "]" {
		return nil, fmt.Errorf("raw list is not a pretty JSON array")
	}
	var names, texts []string
	var cur []string
	name := ""
	for _, l := range lines[1 : len(lines)-1] {
		cur = append(cur, l)
		if m := nameLineRE.FindStringSubmatch(l); m != nil {
			if err := json.Unmarshal([]byte(m[1]), &name); err != nil {
				return nil, err
			}
		}
		if l == "  }" || l == "  }," {
			cur[len(cur)-1] = "  }"
			names = append(names, name)
			texts = append(texts, strings.Join(cur, "\n"))
			cur, name = nil, ""
		}
	}
	if cur != nil {
		return nil, fmt.Errorf("raw list has a partial block")
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			return nil, fmt.Errorf("entries are not sorted by name: %q before %q", names[i-1], names[i])
		}
	}
	sortRuns(names, texts)
	return []byte("[\n" + strings.Join(texts, ",\n") + "\n]\n"), nil
}

var (
	historyLineRE = regexp.MustCompile(`(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)(: )`)
	historyJSONRE = regexp.MustCompile(`("last_used_date": ")(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)(")`)
)

// normalizeHistoryTimes replaces the date of a password history entry that lies between from and to by <now>.
// rbw writes "now" there when a password changes (edit). Other timestamps stay as they are. The function
// returns the count of replaced dates.
func normalizeHistoryTimes(b []byte, from, to time.Time) ([]byte, int) {
	n := 0
	inside := func(ts []byte) bool {
		t, err := time.Parse(time.RFC3339Nano, string(ts))
		return err == nil && !t.Before(from) && !t.After(to)
	}
	b = historyLineRE.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := historyLineRE.FindSubmatch(m)
		if !inside(sub[1]) {
			return m
		}
		n++
		return append([]byte("<now>"), sub[2]...)
	})
	b = historyJSONRE.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := historyJSONRE.FindSubmatch(m)
		if !inside(sub[2]) {
			return m
		}
		n++
		return slices.Concat(sub[1], []byte("<now>"), sub[3])
	})
	return b, n
}

var timeRE = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z`)

// recentTime returns the first timestamp in the texts that lies between from and to, or an empty string.
func recentTime(from, to time.Time, texts ...[]byte) string {
	for _, b := range texts {
		for _, m := range timeRE.FindAll(b, -1) {
			if t, err := time.Parse(time.RFC3339Nano, string(m)); err == nil && !t.Before(from) && !t.After(to) {
				return string(m)
			}
		}
	}
	return ""
}

// serverTimeRE matches the clock text of a Vaultwarden error for a wrong second factor code.
var serverTimeRE = regexp.MustCompile(`Server time: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC`)

var genericTmp = regexp.MustCompile(`/tmp/gd-[A-Za-z0-9]+`)

func replacePath(b []byte, path, token string) []byte {
	if path == "" {
		return b
	}
	return bytes.ReplaceAll(b, []byte(path), []byte(token))
}
