package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/profile"
	"github.com/zeylos/gbw/internal/session"
)

// agentCommand runs steps on one agent connection after ensure_agent.
func agentCommand(use, short string, steps func(a *Agent) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := NewSession(cmd)
			if err != nil {
				return err
			}
			a, err := s.EnsureAgent()
			if err != nil {
				return err
			}
			defer a.Close()
			return steps(a)
		},
	}
}

func newRegisterCmd() *cobra.Command {
	cmd := agentCommand("register", "Register this device with the Bitwarden server", func(a *Agent) error { return a.Register() })
	cmd.Long = "Register this device with the Bitwarden server\n\n" +
		"The official Bitwarden server includes bot detection to prevent brute force attacks. In order to avoid " +
		"being detected as bot traffic, you will need to use this command to log in with your personal API key " +
		"(instead of your password) first before regular logins will work."
	return cmd
}

func newLoginCmd() *cobra.Command {
	return agentCommand("login", "Log in to the Bitwarden server", func(a *Agent) error { return a.Login() })
}

func newUnlockCmd() *cobra.Command {
	return agentCommand("unlock", "Unlock the local Bitwarden database", func(a *Agent) error {
		if err := a.Login(); err != nil {
			return err
		}
		return a.Unlock()
	})
}

func newSyncCmd() *cobra.Command {
	return agentCommand("sync", "Update the local copy of the Bitwarden database", func(a *Agent) error {
		if err := a.Login(); err != nil {
			return err
		}
		return a.Sync()
	})
}

func newUnlockedCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unlocked",
		Short: "Check if the local Bitwarden database is unlocked",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := NewSession(cmd)
			if err != nil {
				return err
			}
			// `unlocked` starts no agent for a missing one. After a version mismatch, restartOldAgent starts a new agent.
			if err := s.restartOldAgent(); err != nil {
				return err
			}
			a, err := s.DialAgent()
			if err != nil {
				return err
			}
			defer a.Close()
			return a.CheckLock()
		},
	}
}

func newLockCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Lock the password database",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all, _ := cmd.Flags().GetBool("all-profiles"); all {
				return eachRunningAgent(cmd, func(s *Session) error {
					a, err := s.DialAgent()
					if err != nil {
						return err
					}
					defer a.Close()
					return a.Lock()
				})
			}
			s, err := NewSession(cmd)
			if err != nil {
				return err
			}
			a, err := s.EnsureAgent()
			if err != nil {
				return err
			}
			defer a.Close()
			return a.Lock()
		},
	}
	addAllProfilesFlag(cmd, "Lock the agents of all profiles that run")
	return cmd
}

func newStopAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "stop-agent",
		Short: "Terminate the background agent",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all, _ := cmd.Flags().GetBool("all-profiles"); all {
				return eachRunningAgent(cmd, func(s *Session) error { return s.StopAgent() })
			}
			s, err := NewSession(cmd)
			if err != nil {
				return err
			}
			return s.StopAgent()
		},
	}
	addAllProfilesFlag(cmd, "Stop the agents of all profiles that run")
	return cmd
}

// eachRunningAgent calls fn for each profile whose agent runs. It never starts an agent. It runs all
// profiles and joins the errors, each with the profile name.
func eachRunningAgent(cmd *cobra.Command, fn func(*Session) error) error {
	if f := cmd.Flags().Lookup("profile"); f != nil && f.Changed {
		return UsageErrorf("the argument '--profile' cannot be used with '--all-profiles'")
	}
	names, err := profile.List()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		s, err := NewSessionFor(cmd, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("profile %s: %w", name, err))
			continue
		}
		if !agentproc.Running(s.Paths) {
			continue
		}
		if err := fn(s); err != nil {
			errs = append(errs, fmt.Errorf("profile %s: %w", name, err))
		}
	}
	return joinLines(errs)
}

// joinLines joins errors with a separator that keeps the single-line error format.
func joinLines(errs []error) error {
	switch len(errs) {
	case 0:
		return nil
	case 1:
		return errs[0]
	}
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.Error()
	}
	return errors.New(strings.Join(parts, "; "))
}

func newPurgeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "purge",
		Short: "Remove the local copy of the password database",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := NewSession(cmd)
			if err != nil {
				return err
			}
			if err := s.StopAgent(); err != nil {
				return err
			}
			if err := session.Remove(s.Paths.Cache); err != nil {
				return err
			}
			c, err := s.LoadConfig()
			if err != nil {
				return err
			}
			path, err := s.DBPath(c)
			if err != nil {
				return err
			}
			return db.Remove(path)
		},
	}
}
