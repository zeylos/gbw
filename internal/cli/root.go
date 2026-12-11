package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/sanitize"
	"github.com/zeylos/gbw/internal/version"
)

// NewRootCmd builds the command tree of gbw: every rbw command and the gbw commands.
func NewRootCmd() *cobra.Command {
	cobra.EnableCommandSorting = false
	cmd := &cobra.Command{
		Use:           "gbw",
		Short:         "Unofficial Bitwarden CLI",
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{msg: fmt.Sprintf("unrecognized subcommand '%s'", sanitize.Row(args[0]))}
			}
			return &usageError{showHelp: true}
		},
	}
	cmd.SetVersionTemplate("gbw {{.Version}}\n")
	cmd.Flags().BoolP("version", "V", false, "Print version")
	cmd.CompletionOptions.DisableDefaultCmd = true
	cmd.PersistentFlags().String("profile", "", "Profile to use (default: $GBW_PROFILE, then the configured default profile)")
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &usageError{msg: flagErrorText(err)} })
	cmd.SetHelpCommand(newHelpCmd())
	installHelpTemplate(cmd)

	cmd.AddCommand(
		newConfigCmd(),
		newRegisterCmd(), newLoginCmd(), newUnlockCmd(), newUnlockedCmd(), newSyncCmd(),
		newListCmd(), newGetCmd(), newSearchCmd(), newCodeCmd(),
		newAddCmd(), newGenerateCmd(), newEditCmd(), newRemoveCmd(), newHistoryCmd(),
		newLockCmd(), newPurgeCmd(), newStopAgentCmd(), newGenCompletionsCmd(),
		newAgentCmd(), newProfilesCmd(), newImportRBWCmd(),
	)
	wrapRunErrors(cmd, true)
	setHelpFlag(cmd)
	strictBoolFlags(cmd, "all-profiles")
	return cmd
}

// wrapRunErrors turns every error of a RunE into a runtimeError, so that Execute can tell it from a usage
// error. It wraps the RunE that exists when the tree is built: the entry commands only replace their own RunE.
func wrapRunErrors(c *cobra.Command, root bool) {
	if orig := c.RunE; orig != nil && !root {
		c.RunE = func(cmd *cobra.Command, args []string) error {
			err := orig(cmd, args)
			var ue *usageError
			if err == nil || errors.As(err, &ue) {
				return err
			}
			return &runtimeError{sub: subcommandName(cmd), err: err}
		}
	}
	for _, child := range c.Commands() {
		wrapRunErrors(child, false)
	}
}

// subcommandName is the name that rbw puts in front of an error: the canonical command path without aliases.
func subcommandName(c *cobra.Command) string {
	return strings.TrimPrefix(c.CommandPath(), c.Root().Name()+" ")
}

// Execute runs gbw and returns the process exit code: 0 for success, 1 for a runtime error and 2 for a
// usage error.
func Execute(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if !utf8.ValidString(a) {
			printUsageError(stderr, nil, &usageError{msg: fmt.Sprintf("invalid UTF-8 was detected in one or more arguments: %q", a)})
			return 2
		}
	}
	cmd := NewRootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	found, err := cmd.ExecuteC()
	if err == nil {
		return 0
	}
	var rt *runtimeError
	if errors.As(err, &rt) {
		fmt.Fprintf(stderr, "gbw %s: %s\n", rt.sub, sanitize.Row(rt.err.Error()))
		return 1
	}
	printUsageError(stderr, found, err)
	return 2
}

func printUsageError(w io.Writer, c *cobra.Command, err error) {
	var ue *usageError
	if errors.As(err, &ue) && ue.showHelp {
		fmt.Fprint(w, c.UsageString())
		return
	}
	if c == nil {
		c = NewRootCmd()
	}
	msg := err.Error()
	fmt.Fprintf(w, "error: %s\n\nUsage: %s\n\nFor more information, try '--help'.\n", msg, useLine(c))
}
