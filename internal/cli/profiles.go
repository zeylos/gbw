package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/profile"
	"github.com/zeylos/gbw/internal/sanitize"
)

func newProfilesCmd() *cobra.Command {
	cmd := groupCmd("profiles", "Manage profiles")
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List the profiles",
			Long: "List the profiles, one line for each profile, with five tab-separated fields:\n" +
				"name, `*` for the default profile (else empty), server, email, and state.\n" +
				"The state is logged out, locked, unlocked, or stopped. A running agent without a login is logged out. An unlocked agent that has not synced yet adds\n" +
				"\"(offline mode)\" or \"(cache not verified)\". The command starts no agent.\n" +
				"When stdout is a terminal, the output is an aligned table with a header line.",
			Args: noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				names, err := profile.List()
				if err != nil {
					return err
				}
				g, err := profile.LoadGlobal()
				if err != nil {
					return err
				}
				def := g.DefaultProfile
				if def == "" {
					def = profile.Default
				}
				var out io.Writer = cmd.OutOrStdout()
				tty := isTerminal(out)
				var tw *tabwriter.Writer
				if tty {
					tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
					out = tw
					fmt.Fprintln(out, "NAME\tDEFAULT\tSERVER\tEMAIL\tSTATE")
				}
				for _, name := range names {
					s, err := NewSessionFor(cmd, name)
					if err != nil {
						return err
					}
					marker := ""
					if name == def {
						marker = "*"
					}
					server, email := profileIdentity(s)
					fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\n", sanitize.Row(name), marker, sanitize.Row(server),
						sanitize.Row(email), profileState(s))
				}
				if tw != nil {
					return tw.Flush()
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "add <NAME>",
			Short: "Create an empty profile",
			Args:  exactArgs("NAME"),
			RunE:  func(_ *cobra.Command, args []string) error { return profile.Add(args[0]) },
		},
		&cobra.Command{
			Use:   "remove <NAME>",
			Short: "Stop the agent of a profile and delete its config, cache and data",
			Args:  exactArgs("NAME"),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := dirs.ValidateProfileName(args[0]); err != nil {
					return err
				}
				s, err := NewSessionFor(cmd, args[0])
				if err != nil {
					return err
				}
				if err := s.StopAgent(); err != nil {
					return err
				}
				g, gerr := profile.LoadGlobal()
				wasDefault := gerr == nil && g.DefaultProfile == args[0]
				if err := profile.Remove(args[0]); err != nil {
					return err
				}
				if wasDefault {
					now, rerr := profile.Resolve("")
					if rerr != nil {
						now = profile.Default
					}
					s.Log.Info("the default profile setting is cleared; the profile %q is used now", now)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "default [NAME]",
			Short: "Set the default profile, or show it without a name",
			Args:  argRange([]string{"NAME"}, 0),
			RunE: func(cmd *cobra.Command, args []string) error {
				if len(args) == 1 {
					return profile.SetDefault(args[0])
				}
				g, err := profile.LoadGlobal()
				if err != nil {
					return err
				}
				name := g.DefaultProfile
				if name == "" {
					name = profile.Default
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), name)
				return err
			},
		},
	)
	return cmd
}

func profileIdentity(s *Session) (server, email string) {
	c, _, err := config.Load(s.Paths)
	if err != nil {
		return "", ""
	}
	if c.Email != nil {
		email = *c.Email
	}
	server = strings.TrimSuffix(c.BaseURL(), "/api")
	if c.BaseURLRaw != nil {
		server = strings.TrimRight(*c.BaseURLRaw, "/")
	}
	return server, email
}

func profileState(s *Session) string {
	if !agentproc.Running(s.Paths) {
		return "stopped"
	}
	st, err := agentproc.Status(s.Ctx, s.Paths)
	if err != nil {
		return "stopped"
	}
	switch {
	case !st.LoggedIn:
		return "logged out"
	case st.Locked:
		return "locked"
	case st.Unverified:
		return "unlocked (cache not verified)"
	case st.Offline:
		return "unlocked (offline mode)"
	}
	return "unlocked"
}
