package cli

import "github.com/spf13/cobra"

func newRemoveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "remove <NEEDLE> [USER]",
		Aliases: []string{"rm"},
		Short:   "Remove a given entry",
		Args:    findPositional(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRemove(cmd, args)
		},
	}
	addFindFlags(cmd)
	cmd.Flags().Bool("permanent", false, "Delete the entry for good instead of moving it to the trash")
	return cmd
}

func runRemove(cmd *cobra.Command, args []string) error {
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
	permanent, _ := cmd.Flags().GetBool("permanent")
	remove := ws.api.TrashCipher
	if permanent {
		remove = ws.api.RemoveCipher
	}
	if err := ws.call(ctx, func(access string) error { return remove(ctx, access, entry.ID) }); err != nil {
		return err
	}
	return ws.ag.Sync()
}
