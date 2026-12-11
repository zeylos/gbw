package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/match"
	"github.com/zeylos/gbw/internal/sanitize"
)

// listItem is DecryptedListCipher of rbw. Profile is set only for the all-profiles output.
type listItem struct {
	Profile string
	ID      string
	Name    *string
	User    *string
	Folder  *string
	URIs    *[]string
	Type    *string
}

// fieldList is a flag value that splits only at commas, as clap does with value_delimiter: an empty text is one
// empty value (cobra StringSlice returns none). Repeated flags add up.
type fieldList struct {
	vals []string
	set  bool
}

func newFieldList() *fieldList { return &fieldList{vals: []string{"name"}} }

func (f *fieldList) String() string { return "[" + strings.Join(f.vals, ",") + "]" }
func (f *fieldList) Type() string   { return "stringSlice" }
func (f *fieldList) Set(s string) error {
	if !f.set {
		f.vals, f.set = nil, true
	}
	f.vals = append(f.vals, strings.Split(s, ",")...)
	return nil
}

func flagFields(cmd *cobra.Command) []string {
	return cmd.Flags().Lookup("fields").Value.(*fieldList).vals
}

var listFieldNames = []string{"id", "name", "user", "folder", "type"}

// parseListFields is the TryFrom of ListField. With raw, every field is shown and the values are not read.
func parseListFields(fields []string, raw bool) ([]string, error) {
	if raw {
		return []string{"id", "name", "user", "folder", "uri", "type"}, nil
	}
	for _, f := range fields {
		known := false
		for _, n := range listFieldNames {
			known = known || f == n
		}
		if !known {
			return nil, fmt.Errorf("unknown field %s", f)
		}
	}
	return fields, nil
}

func hasField(fields []string, f string) bool {
	for _, x := range fields {
		if x == f {
			return true
		}
	}
	return false
}

// decryptListEntry is decrypt_list_cipher of rbw: it decrypts only the requested fields.
func (v *cmdEnv) decryptListEntry(e *db.Entry, fields []string) (listItem, error) {
	it := listItem{ID: e.ID, Profile: v.S.Profile}
	if hasField(fields, "name") {
		n, err := v.decryptName(e)
		if err != nil {
			return it, err
		}
		it.Name = &n
	}
	if hasField(fields, "user") && e.Type == db.TypeLogin && e.Login != nil {
		it.User = v.decryptWarn(fieldUsername, e, e.Login.Username)
	}
	if hasField(fields, "folder") {
		f, err := v.decryptFolder(e.Folder)
		if err != nil {
			return it, err
		}
		it.Folder = f
	}
	if hasField(fields, "uri") && e.Type == db.TypeLogin {
		uris := []string{}
		if e.Login != nil {
			for _, u := range e.Login.URIs {
				if p := v.decryptWarn(fieldUris, e, u.URI); p != nil {
					uris = append(uris, *p)
				}
			}
		}
		it.URIs = &uris
	}
	if hasField(fields, "type") {
		t := entryTypeName(e)
		it.Type = &t
	}
	return it, nil
}

// printList writes the entry list as rbw does. Entries are sorted by name with equal names in input order.
func printList(out io.Writer, items []listItem, fields []string, raw, withProfile bool) error {
	match.SortByName(items, func(i listItem) *string { return i.Name })
	signal.Ignore(syscall.SIGPIPE)
	w := bufio.NewWriterSize(out, 64<<10)
	if raw {
		arr := make([]any, len(items))
		for i, it := range items {
			var uris any
			if it.URIs != nil {
				uris = *it.URIs
			}
			o := jobject{}
			if withProfile {
				o = append(o, jkv{"profile", it.Profile})
			}
			arr[i] = append(o, jkv{"id", it.ID}, jkv{"name", it.Name}, jkv{"user", it.User},
				jkv{"folder", it.Folder}, jkv{"uris", uris}, jkv{"type", it.Type})
		}
		_, _ = w.Write(marshalPretty(arr))
		_ = w.WriteByte('\n')
		if err := w.Flush(); err != nil {
			return fmt.Errorf("failed to write entries to stdout: %w", err)
		}
		return nil
	}
	for _, it := range items {
		vals := make([]string, 0, len(fields)+1)
		if withProfile {
			vals = append(vals, sanitize.Row(it.Profile))
		}
		for _, f := range fields {
			var s string
			switch f {
			case "id":
				s = it.ID
			case "name":
				s = deref(it.Name)
			case "user":
				s = deref(it.User)
			case "folder":
				s = deref(it.Folder)
			case "type":
				s = deref(it.Type)
			}
			vals = append(vals, sanitize.Row(s))
		}
		_, _ = w.WriteString(strings.Join(vals, "\t"))
		_ = w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil && !errors.Is(err, syscall.EPIPE) {
		return err
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func newListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List all entries in the local Bitwarden database",
		Args:    noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := flagFields(cmd)
			raw, _ := cmd.Flags().GetBool("raw")
			fields, err := parseListFields(fields, raw)
			if err != nil {
				return err
			}
			envs, all, err := readEnvs(cmd)
			if err != nil {
				return err
			}
			defer closeEnvs(envs)
			var items []listItem
			for _, env := range envs {
				env.quiet = true
				d, err := loadDB(env)
				if err != nil {
					return err
				}
				for i := range d.Entries {
					it, err := env.decryptListEntry(&d.Entries[i], fields)
					if err != nil {
						return err
					}
					items = append(items, it)
				}
			}
			return printList(cmd.OutOrStdout(), items, fields, raw, all)
		},
	}
	cmd.Flags().Var(newFieldList(), "fields",
		"Fields to display. Available options are id, name, user, folder, type. Multiple fields will be separated by tabs.")
	cmd.Flags().Lookup("fields").DefValue = "[name]"
	valueName(cmd, "fields", "FIELDS")
	cmd.Flags().Bool("raw", false, "Display output as JSON")
	addAllProfilesFlag(cmd, "List the entries of all profiles that are unlocked")
	return cmd
}
