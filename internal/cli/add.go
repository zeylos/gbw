package cli

import (
	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/edit"
)

func newAddCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add <NAME> [USER]",
		Short: "Add a new password to the database",
		Long: "Add a new password to the database\n\n" +
			"This command will open a text editor to enter the password and notes. The editor to use is determined " +
			"by the value of the $VISUAL or $EDITOR environment variables.\n" +
			"The first line will be saved as the password and the remainder will be saved as a note.",
		Args: argRange([]string{"NAME", "USER"}, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAdd(cmd, args)
		},
	}
	cmd.Flags().StringArray("uri", nil, "URI for the password entry")
	valueName(cmd, "uri", "URI")
	cmd.Flags().String("folder", "", "Folder for the password entry")
	valueName(cmd, "folder", "FOLDER")
	return cmd
}

func runAdd(cmd *cobra.Command, args []string) error {
	ws, err := openWriter(cmd)
	if err != nil {
		return err
	}
	defer ws.env.Close()

	n := newLogin{Name: args[0]}
	if len(args) > 1 {
		n.User = &args[1]
	}
	n.URIs, _ = cmd.Flags().GetStringArray("uri")
	if cmd.Flags().Changed("folder") {
		f, _ := cmd.Flags().GetString("folder")
		n.Folder = &f
	}
	contents, err := edit.Edit("", edit.HelpPW)
	if err != nil {
		return err
	}
	n.Password, n.Notes = edit.ParseEditor(contents)
	return ws.create(ws.env.S.Ctx, n)
}
