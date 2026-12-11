package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/totp"
)

// currentTOTP is generate_totp of rbw with the current time.
func currentTOTP(secret string) (string, error) { return totp.Code(secret, time.Now()) }

// outPrinter builds the output side of a command: stdout, or the clipboard of the agent of env.
func outPrinter(cmd *cobra.Command, env *cmdEnv, clipboard bool) *printer {
	out := cmd.OutOrStdout()
	return &printer{out: out, errw: cmd.ErrOrStderr(), clipboard: clipboard, store: env.A.ClipboardStore, tty: isTerminal(out)}
}

func newGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <NEEDLE> [USER]",
		Short: "Display the password for a given entry",
		Args:  findPositional(),
		RunE: func(cmd *cobra.Command, args []string) error {
			f := cmd.Flags()
			field, _ := f.GetString("field")
			full, _ := f.GetBool("full")
			raw, _ := f.GetBool("raw")
			clipboard, _ := f.GetBool("clipboard")
			listFields, _ := f.GetBool("list-fields")
			if clipboard {
				for _, conflict := range []struct {
					flag string
					set  bool
				}{{"--full", full}, {"--raw", raw}} {
					if conflict.set {
						return UsageErrorf("the argument '--clipboard' cannot be used with '%s'", conflict.flag)
					}
				}
			}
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
			p := outPrinter(cmd, hit.env, clipboard)
			switch {
			case listFields:
				c.displayFieldsList(p)
			case raw:
				if _, err := p.out.Write(append(marshalPretty(c.json()), '\n')); err != nil {
					return fmt.Errorf("failed to write entry '%s' to stdout: %w", hit.desc, err)
				}
			case full:
				c.displayLong(p, hit.desc)
			case f.Changed("field"):
				c.displayField(p, hit.desc, field, currentTOTP)
			default:
				c.displayShort(p, hit.desc)
			}
			return nil
		},
	}
	addFindFlags(cmd)
	cmd.Flags().StringP("field", "f", "", "Field to get")
	valueName(cmd, "field", "FIELD")
	cmd.Flags().Bool("full", false, "Display the notes in addition to the password")
	cmd.Flags().Bool("raw", false, "Display output as JSON")
	cmd.Flags().BoolP("clipboard", "c", false, "Copy result to clipboard")
	cmd.Flags().BoolP("list-fields", "l", false, "List fields in this entry")
	addAllProfilesFlag(cmd, "Search the unlocked profiles; succeeds with exactly one match")
	return cmd
}
