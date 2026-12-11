package cli

import (
	_ "embed"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/sanitize"
)

//go:embed completion/gbw.bash
var bashExtra string

//go:embed completion/gbw.zsh
var zshExtra string

//go:embed completion/gbw.fish
var fishExtra string

// The shells that rbw lists. Cobra has no generator for the last three.
var (
	completionShells = []string{"bash", "zsh", "fish", "powershell", "elvish", "nushell", "fig"}
	supportedShells  = []string{"bash", "zsh", "fish", "powershell"}
)

func newGenCompletionsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "gen-completions <SHELL>",
		Short: "Generate completion script for the given shell",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := exactArgs("SHELL")(cmd, args); err != nil {
				return err
			}
			for _, s := range completionShells {
				if args[0] == s {
					return nil
				}
			}
			return &usageError{msg: fmt.Sprintf("invalid value '%s' for '<SHELL>'\n  [possible values: %s]",
				sanitize.Row(args[0]), strings.Join(completionShells, ", "))}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return genCompletions(cmd.Root(), cmd.OutOrStdout(), args[0])
		},
	}
}

func genCompletions(root *cobra.Command, w io.Writer, shell string) error {
	var err error
	switch shell {
	case "bash":
		if err = root.GenBashCompletionV2(w, true); err == nil {
			_, err = fmt.Fprintln(w, bashExtra)
		}
	case "zsh":
		if err = root.GenZshCompletion(w); err == nil {
			_, err = fmt.Fprintln(w, zshExtra)
		}
	case "fish":
		if err = root.GenFishCompletion(w, true); err == nil {
			_, err = fmt.Fprintln(w, fishExtra)
		}
	case "powershell":
		err = root.GenPowerShellCompletionWithDesc(w)
	default:
		return fmt.Errorf("completions for %s are not supported; the supported shells are %s",
			shell, strings.Join(supportedShells, ", "))
	}
	return err
}
