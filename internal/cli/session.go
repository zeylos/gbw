package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/profile"
)

// Session is the state of one command run: the profile, its directories and the output streams.
// A command resolves the profile once and passes the Session down.
type Session struct {
	Profile string
	Paths   dirs.Paths
	Out     io.Writer
	Err     io.Writer
	Log     *Logger
	Ctx     context.Context
}

// NewSession resolves the profile of cmd (flag --profile, $GBW_PROFILE, gbw.json, "default") and its directories.
// An invalid profile name is an error, never a fall-through to the next source.
func NewSession(cmd *cobra.Command) (*Session, error) {
	name, err := resolveProfile(cmd)
	if err != nil {
		return nil, err
	}
	return NewSessionFor(cmd, name)
}

// NewSessionFor builds the Session of a named profile, for the commands that act on several profiles.
func NewSessionFor(cmd *cobra.Command, name string) (*Session, error) {
	paths, err := dirs.ForProfile(name)
	if err != nil {
		return nil, err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	return &Session{
		Profile: name, Paths: paths, Out: cmd.OutOrStdout(), Err: cmd.ErrOrStderr(),
		Log: newLogger(cmd.ErrOrStderr()), Ctx: ctx,
	}, nil
}

// LoadConfig reads the config of the profile. A missing file has the text of rbw: `failed to load config from
// <path>: No such file or directory (os error 2)`. Warnings of the loader go to the log.
func (s *Session) LoadConfig() (config.Config, error) {
	c, warns, err := config.Load(s.Paths)
	if err != nil {
		if errors.Is(err, config.ErrNotFound) {
			return c, fmt.Errorf("failed to load config from %s: %s", s.Paths.ConfigFile(), rustIOText(syscallENOENT))
		}
		return c, fmt.Errorf("failed to load config from %s: %w", s.Paths.ConfigFile(), err)
	}
	for _, w := range warns {
		s.Log.Warn("%s", w)
	}
	return c, nil
}

// CheckConfig is check_config of rbw: it logs the help text and fails when the config is missing or has no email.
func (s *Session) CheckConfig() (config.Config, error) {
	c, err := s.LoadConfig()
	if err != nil {
		s.Log.Error(config.MissingConfigHelp)
		return c, err
	}
	for _, is := range c.Issues() {
		if errors.Is(is.Err, config.ErrNoEmail) {
			s.Log.Error(config.MissingConfigHelp)
			return c, errors.New("email address not set")
		}
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// DBPath returns the db file of the server and the email in the config.
func (s *Session) DBPath(c config.Config) (string, error) {
	if c.Email == nil {
		return "", errors.New("failed to find email address in config")
	}
	return s.Paths.DBFile(c.ServerName(), *c.Email), nil
}

// resolveProfile resolves the profile of cmd. An empty --profile is a usage error, as is an empty $GBW_PROFILE a
// runtime error: both would otherwise select the default profile by mistake.
func resolveProfile(cmd *cobra.Command) (string, error) {
	flagValue, _ := cmd.Flags().GetString("profile")
	if f := cmd.Flags().Lookup("profile"); f != nil && f.Changed && flagValue == "" {
		return "", UsageErrorf("a value is required for '--profile <PROFILE>' but none was supplied")
	}
	return profile.Resolve(flagValue)
}
