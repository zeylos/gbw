package cli

import (
	"context"
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/edit"
)

func newEditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "edit <NEEDLE> [USER]",
		Short: "Modify an existing password",
		Long: "Modify an existing password\n\n" +
			"This command will open a text editor with the existing password and notes of the given entry for editing. " +
			"The editor to use is determined  by the value of the $VISUAL or $EDITOR environment variables. " +
			"The first line will be saved as the password and the remainder will be saved as a note.",
		Args: findPositional(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEdit(cmd, args)
		},
	}
	addFindFlags(cmd)
	return cmd
}

func runEdit(cmd *cobra.Command, args []string) error {
	ws, err := openWriter(cmd)
	if err != nil {
		return err
	}
	defer ws.env.Close()
	ctx := ws.env.S.Ctx
	entry, err := ws.findTarget(ctx, ReadFindOptions(cmd, args))
	if err != nil {
		return err
	}
	cw, err := ws.editedEntry(ctx, entry, time.Now())
	if err != nil {
		return err
	}
	if err := ws.call(ctx, func(access string) error { return ws.api.EditCipher(ctx, access, entry.ID, cw) }); err != nil {
		return err
	}
	return ws.ag.Sync()
}

// editedEntry runs the editor for the entry and returns the write body: every field as stored, except the ones
// that the editor changes. The new secrets are encrypted under the key of the entry.
func (w *writer) editedEntry(ctx context.Context, entry *db.Entry, now time.Time) (api.CipherWrite, error) {
	cw := api.CipherWrite{Type: entry.Type, Name: entry.Name, FolderID: entry.FolderID, OrgID: entry.OrgID, Key: entry.Key,
		Fields: entry.Fields, History: entry.History}
	switch entry.Type {
	case db.TypeLogin:
		if entry.Login == nil {
			return cw, errors.New("the login entry has no login data")
		}
		var password, notes *string
		if err := w.decryptEntry(entry, entry.Login.Password, &password); err != nil {
			return cw, err
		}
		if err := w.decryptEntry(entry, entry.Notes, &notes); err != nil {
			return cw, err
		}
		contents := ""
		if password != nil {
			contents = *password
		}
		contents += "\n"
		if notes != nil {
			contents += "\n" + *notes + "\n"
		}
		edited, err := edit.Edit(contents, edit.HelpPW)
		if err != nil {
			return cw, err
		}
		newPassword, newNotes := edit.ParseEditor(edited)
		login := *entry.Login
		if login.Password, err = w.encryptForEntry(entry, newPassword); err != nil {
			return cw, err
		}
		if cw.Notes, err = w.encryptForEntry(entry, newNotes); err != nil {
			return cw, err
		}
		cw.Login = &login
		cw.History = pushHistory(entry.History, entry.Login.Password, now)
	case db.TypeSecureNote:
		var notes *string
		if err := w.decryptEntry(entry, entry.Notes, &notes); err != nil {
			return cw, err
		}
		contents := "\n"
		if notes != nil {
			contents = *notes + "\n"
		}
		edited, err := edit.Edit(contents, edit.HelpNotes)
		if err != nil {
			return cw, err
		}
		if cw.Notes, err = w.encryptForEntry(entry, edit.ParseNotes(edited)); err != nil {
			return cw, err
		}
	default:
		return cw, errors.New("modifications are only supported for login and note entries")
	}
	return cw, nil
}

// decryptEntry decrypts one value of the entry into *dst. A failure stops the edit: an empty buffer that the
// user saves would erase the value.
func (w *writer) decryptEntry(entry *db.Entry, cs *string, dst **string) error {
	if cs == nil {
		return nil
	}
	pt, err := w.ag.Decrypt(*cs, entryOptions(entry))
	if err != nil {
		return err
	}
	*dst = &pt
	return nil
}

func (w *writer) encryptForEntry(entry *db.Entry, plain *string) (*string, error) {
	if plain == nil {
		return nil, nil
	}
	cs, err := w.ag.EncryptForEntry(*plain, entry.ID)
	if err != nil {
		return nil, err
	}
	return &cs, nil
}
