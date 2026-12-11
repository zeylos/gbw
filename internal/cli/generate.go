package cli

import (
	"fmt"
	"math"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/pwgen"
)

func newGenerateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "generate <LEN> [NAME] [USER]",
		Aliases: []string{"gen"},
		Short:   "Generate a new password",
		Long: "Generate a new password\n\n" +
			"If given a password entry name, also save the generated password to the database.",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := checkExclusive(cmd, "no-symbols", "only-numbers", "nonconfusables", "diceware"); err != nil {
				return err
			}
			if err := argRange([]string{"LEN", "NAME", "USER"}, 1)(cmd, args); err != nil {
				return err
			}
			_, err := parseUsize("LEN", args[0])
			return err
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGenerate(cmd, args)
		},
	}
	cmd.Flags().StringArray("uri", nil, "URI for the password entry")
	valueName(cmd, "uri", "URI")
	cmd.Flags().String("folder", "", "Folder for the password entry")
	valueName(cmd, "folder", "FOLDER")
	cmd.Flags().Bool("no-symbols", false, "Generate a password with no special characters")
	cmd.Flags().Bool("only-numbers", false, "Generate a password consisting of only numbers")
	cmd.Flags().Bool("nonconfusables", false,
		"Generate a password without visually similar characters (useful for passwords intended to be written down)")
	cmd.Flags().Bool("diceware", false,
		"Generate a password of multiple dictionary words chosen from the EFF word list. "+
			"The len parameter for this option will set the number of words to generate, rather than characters.")
	return cmd
}

func generateKind(cmd *cobra.Command) pwgen.Type {
	for _, k := range []struct {
		flag string
		kind pwgen.Type
	}{{"no-symbols", pwgen.NoSymbols}, {"only-numbers", pwgen.Numbers},
		{"nonconfusables", pwgen.NonConfusables}, {"diceware", pwgen.Diceware}} {
		if on, _ := cmd.Flags().GetBool(k.flag); on {
			return k.kind
		}
	}
	return pwgen.AllChars
}

func runGenerate(cmd *cobra.Command, args []string) error {
	n, err := parseUsize("LEN", args[0])
	if err != nil {
		return err
	}
	if n > math.MaxInt32 {
		return fmt.Errorf("the length %d is too large", n)
	}
	pw, err := pwgen.GenerateBytes(generateKind(cmd), int(n))
	if err != nil {
		return err
	}
	defer locked.Wipe(pw)
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n", pw); err != nil {
		return err
	}
	if len(args) < 2 {
		return nil
	}

	ws, err := openWriter(cmd)
	if err != nil {
		return err
	}
	defer ws.env.Close()
	password := string(pw)
	e := newLogin{Name: args[1], Password: &password}
	if len(args) > 2 {
		e.User = &args[2]
	}
	e.URIs, _ = cmd.Flags().GetStringArray("uri")
	if cmd.Flags().Changed("folder") {
		f, _ := cmd.Flags().GetString("folder")
		e.Folder = &f
	}
	return ws.create(ws.env.S.Ctx, e)
}
