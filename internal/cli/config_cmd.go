package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/sanitize"

	"github.com/zeylos/gbw/internal/config"
)

// groupCmd returns the parent of subcommands. Without a subcommand it prints the help text and exits with 2, and an
// unknown word is a usage error, as in clap.
func groupCmd(use, short string) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{msg: fmt.Sprintf("unrecognized subcommand '%s'", sanitize.Row(args[0]))}
			}
			return nil
		},
		RunE: func(*cobra.Command, []string) error { return &usageError{showHelp: true} },
	}
}

func newConfigCmd() *cobra.Command {
	cmd := groupCmd("config", "Get or set configuration options")
	cmd.AddCommand(
		&cobra.Command{
			Use:   "show",
			Short: "Show the values of all configuration settings",
			Args:  noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				s, err := NewSession(cmd)
				if err != nil {
					return err
				}
				c, err := s.LoadConfig()
				if err != nil {
					return err
				}
				out, err := config.Show(c)
				if err != nil {
					return fmt.Errorf("failed to write config to stdout: %w", err)
				}
				_, err = s.Out.Write(out)
				return err
			},
		},
		&cobra.Command{
			Use:   "set <KEY> <VALUE>",
			Short: "Set a configuration option",
			Args:  exactArgs("KEY", "VALUE"),
			RunE: func(cmd *cobra.Command, args []string) error {
				return modifyConfig(cmd, func(s *Session, c *config.Config) error {
					warning, err := config.Set(c, args[0], args[1])
					switch {
					case warning == config.LockTimeoutLongWarning, warning == config.LogoutTimeoutNotice:
						s.Log.Warn("%s", warning)
					case warning != "":
						s.Log.Error("%s", warning)
					}
					return err
				})
			},
		},
		&cobra.Command{
			Use:   "unset <KEY>",
			Short: "Reset a configuration option to its default",
			Args:  exactArgs("KEY"),
			RunE: func(cmd *cobra.Command, args []string) error {
				return modifyConfig(cmd, func(_ *Session, c *config.Config) error {
					return config.Unset(c, args[0])
				})
			},
		},
	)
	return cmd
}

// modifyConfig loads the config of the profile (a missing or unreadable file gives the defaults, so the first
// `config set` creates it), applies change, saves, and stops the agent: its keys can be wrong after a change of the email or
// the server.
func modifyConfig(cmd *cobra.Command, change func(*Session, *config.Config) error) error {
	s, err := NewSession(cmd)
	if err != nil {
		return err
	}
	// rbw: Config::load().unwrap_or_else(|_| Config::new()). A broken file is replaced.
	c, _, err := config.LoadOrDefault(s.Paths)
	if err != nil {
		c = config.Default()
	}
	if err := change(s, &c); err != nil {
		return err
	}
	if err := config.Save(s.Paths, c); err != nil {
		return err
	}
	return s.StopAgent()
}
