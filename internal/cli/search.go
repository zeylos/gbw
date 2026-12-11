package cli

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/match"
)

// decryptProtected decrypts a role that the agent can protect with a reprompt (notes, custom field values) without
// a dialogue. A false ok means that the value is not available for the search.
func (v *cmdEnv) decryptProtected(e *db.Entry, cipherstring string) (string, bool, error) {
	o := entryOptions(e)
	o.NoPrompt = true
	pt, err := v.A.Decrypt(cipherstring, o)
	if errors.Is(err, ErrRepromptRequired) {
		return "", false, nil
	}
	return pt, err == nil, err
}

// searchEntry is decrypt_search_cipher of rbw plus the search_match test. The bool is false when the entry does
// not match. Notes and field values are read only for an entry that passes the folder test.
func (v *cmdEnv) searchEntry(e *db.Entry, term string, folder *string) (listItem, bool, error) {
	it := listItem{ID: e.ID, Profile: v.S.Profile}
	me := match.Entry{ID: e.ID}
	name, err := v.decryptName(e)
	if err != nil {
		return it, false, err
	}
	me.Name = name
	if e.Type == db.TypeLogin && e.Login != nil {
		me.User = v.decryptWarn(fieldUsername, e, e.Login.Username)
	}
	if me.Folder, err = v.decryptFolder(e.Folder); err != nil {
		return it, false, err
	}
	if folder != nil && (me.Folder == nil || *me.Folder != *folder) {
		return it, false, nil
	}
	if e.Notes != nil {
		pt, ok, err := v.decryptProtected(e, *e.Notes)
		switch {
		case err != nil:
			v.S.Log.Warn("failed to decrypt notes: %v", err)
		case ok:
			me.Notes = &pt
		}
	}
	uris := []string{}
	if e.Type == db.TypeLogin && e.Login != nil {
		for _, u := range e.Login.URIs {
			if p := v.decryptWarn(fieldUris, e, u.URI); p != nil {
				me.URIs = append(me.URIs, match.URI{URI: *p})
				uris = append(uris, *p)
			}
		}
	}
	for _, f := range e.Fields {
		if f.Value == nil || (f.Type != nil && *f.Type == 1) {
			continue
		}
		pt, ok, err := v.decryptProtected(e, *f.Value)
		if err != nil {
			return it, false, err
		}
		if ok {
			me.Fields = append(me.Fields, pt)
		}
	}
	if !match.SearchMatch(me, term, folder) {
		return it, false, nil
	}
	t := entryTypeName(e)
	it.Name, it.User, it.Folder, it.URIs, it.Type = &name, me.User, me.Folder, &uris, &t
	return it, true, nil
}

func newSearchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "search <TERM>",
		Short: "Search for entries",
		Args:  exactArgs("TERM"),
		RunE: func(cmd *cobra.Command, args []string) error {
			fields := flagFields(cmd)
			raw, _ := cmd.Flags().GetBool("raw")
			fields, err := parseListFields(fields, raw)
			if err != nil {
				return err
			}
			var folder *string
			if cmd.Flags().Changed("folder") {
				f, _ := cmd.Flags().GetString("folder")
				folder = &f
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
					it, ok, err := env.searchEntry(&d.Entries[i], args[0], folder)
					if err != nil {
						return err
					}
					if ok {
						items = append(items, it)
					}
				}
			}
			return printList(cmd.OutOrStdout(), items, fields, raw, all)
		},
	}
	cmd.Flags().Var(newFieldList(), "fields",
		"Fields to display. Available options are id, name, user, folder. Multiple fields will be separated by tabs.")
	cmd.Flags().Lookup("fields").DefValue = "[name]"
	valueName(cmd, "fields", "FIELDS")
	cmd.Flags().String("folder", "", "Folder name to search in")
	valueName(cmd, "folder", "FOLDER")
	cmd.Flags().Bool("raw", false, "Display output as JSON")
	addAllProfilesFlag(cmd, "Search the unlocked profiles")
	return cmd
}
