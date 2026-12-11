package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/agent"
	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/version"
	"github.com/zeylos/gbw/internal/webauthn"
)

// newAgentServer is the single place that selects the agent core.
var newAgentServer agentproc.NewServerFunc = func(o agentproc.ServerOptions) (agentproc.Server, error) {
	a, err := agent.New(agent.Options{
		Profile:  o.Profile,
		Paths:    o.Paths,
		Version:  o.Version,
		Log:      stderrLog,
		Asserter: webauthn.New(webauthn.Options{Logf: stderrLog}),
	})
	if err != nil {
		return nil, err
	}
	return exitMapper{a}, nil
}

// exitMapper gives the same exit code for a live socket as for a held pidfile.
type exitMapper struct{ *agent.Agent }

func (m exitMapper) Serve(ctx context.Context) error {
	err := m.Agent.Serve(ctx)
	if errors.Is(err, agent.ErrAlreadyRunning) {
		return &agentproc.ExitError{Code: agentproc.ExitAlreadyRunning, Err: agentproc.ErrAlreadyRunning}
	}
	return err
}

// stderrLog writes one sanitised line with a timestamp. The daemon stderr is the agent.err file.
func stderrLog(format string, args ...any) {
	line := api.SanitizeMessage(fmt.Sprintf(format, args...))
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format(time.RFC3339), line)
}

// exitProcess ends the process with the exit code of an agent error. A test replaces it.
var exitProcess = os.Exit

func newAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Run the background agent",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, err := resolveProfile(cmd)
			if err != nil {
				return err
			}
			paths, err := dirs.ForProfile(name)
			if err != nil {
				return err
			}
			if err := paths.CheckSocketPaths(); err != nil {
				return err
			}
			foreground, _ := cmd.Flags().GetBool("no-daemonize")
			err = agentproc.RunDaemon(cmd.Context(), agentproc.DaemonOptions{
				Profile:    name,
				Paths:      paths,
				Version:    version.String(),
				Foreground: foreground,
				NewServer:  newAgentServer,
			})
			var ee *agentproc.ExitError
			if errors.As(err, &ee) {
				fmt.Fprintf(cmd.ErrOrStderr(), "gbw: %v\n", ee)
				exitProcess(ee.ExitCode())
			}
			return err
		},
	}
	cmd.Flags().Bool("no-daemonize", false, "stay in the foreground")
	return cmd
}
