package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

func newCodeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "code <NEEDLE> [USER]",
		Aliases: []string{"totp"},
		Short:   "Display the authenticator code for a given entry",
		Args:    findPositional(),
		RunE: func(cmd *cobra.Command, args []string) error {
			clipboard, _ := cmd.Flags().GetBool("clipboard")
			envs, all, err := readEnvs(cmd)
			if err != nil {
				return err
			}
			defer closeEnvs(envs)
			hit, err := lookupEntry(cmd.Context(), envs, all, ReadFindOptions(cmd, args))
			if err != nil {
				return err
			}
			c, err := hit.env.decryptCipher(hit.entry)
			if err != nil {
				return err
			}
			if c.Data.Kind != "login" {
				return errors.New("not a login entry")
			}
			if c.Data.TOTP == nil {
				return errors.New("entry does not contain a totp secret")
			}
			code, err := currentTOTP(*c.Data.TOTP)
			if err != nil {
				return err
			}
			outPrinter(cmd, hit.env, clipboard).val(code)
			return nil
		},
	}
	addFindFlags(cmd)
	cmd.Flags().Bool("clipboard", false, "Copy result to clipboard")
	addAllProfilesFlag(cmd, "Search the unlocked profiles; succeeds with exactly one match")
	return cmd
}
