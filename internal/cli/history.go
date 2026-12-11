package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/sanitize"
)

func newHistoryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "history <NEEDLE> [USER]",
		Short: "View the password history for a given entry",
		Args:  findPositional(),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := openEnv(cmd)
			if err != nil {
				return err
			}
			defer env.Close()
			hit, err := lookupEntry(cmd.Context(), []*cmdEnv{env}, false, ReadFindOptions(cmd, args))
			if err != nil {
				return err
			}
			c, err := env.decryptCipher(hit.entry)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			printHistory(out, isTerminal(out), c.History)
			return nil
		},
	}
	addFindFlags(cmd)
	return cmd
}

// printHistory writes one `date: password` line for each old password. The date is always escaped. The password
// is escaped on a terminal and raw in a pipe, as the single value of `get` is.
func printHistory(out io.Writer, tty bool, history []decHistory) {
	for _, h := range history {
		pw := h.Password
		if tty {
			pw = sanitize.Row(pw)
		}
		fmt.Fprintf(out, "%s: %s\n", sanitize.Row(h.LastUsedDate), pw)
	}
}
