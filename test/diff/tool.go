// Package diff runs one CLI scenario table against rbw and gbw in full isolation.
//
// The files without a build tag work offline. The test files with the tag oracle need
// Docker (Vaultwarden) and the rbw binaries.
package diff

import (
	"os"
	"path/filepath"
)

// Tool describes one CLI under test.
type Tool struct {
	Name string
	// Bin is the path of the CLI binary.
	Bin string
	// AgentBin is the path of the agent binary, or empty when the CLI has no separate agent.
	AgentBin string
	// AgentEnv is the variable that tells the CLI where its agent is.
	AgentEnv string
	// EnvPrefix starts the tool variables. A scenario variable "@X=v" sets EnvPrefix+"X=v".
	EnvPrefix string
	// StopArgs stops the agent.
	StopArgs []string
}

// Settings are the config values that a configured account receives.
type Settings struct {
	Email, BaseURL, Pinentry string
}

// ConfigCommands returns the CLI calls that write the standard config.
func (t Tool) ConfigCommands(s Settings) [][]string {
	return [][]string{
		{"config", "set", "email", s.Email},
		{"config", "set", "base_url", s.BaseURL},
		{"config", "set", "pinentry", s.Pinentry},
	}
}

// RBW returns the oracle. Root is the repository root.
func RBW(root string) Tool {
	return Tool{
		Name: "rbw", Bin: root + "/test/oracle/bin/rbw", AgentBin: root + "/test/oracle/bin/rbw-agent",
		AgentEnv: "RBW_AGENT", EnvPrefix: "RBW_", StopArgs: []string{"stop-agent"},
	}
}

// GBW returns the tool under test for the binary at bin. gbw has no agent variable: the agent is the same executable.
func GBW(bin string) Tool {
	return Tool{Name: "gbw", Bin: bin, AgentBin: bin, EnvPrefix: "GBW_", StopArgs: []string{"stop-agent"}}
}

// GBWFromEnv returns the gbw tool when GBW_BIN is set. A relative path is relative to the repository root.
func GBWFromEnv() (Tool, bool) {
	bin := os.Getenv("GBW_BIN")
	if bin == "" {
		return Tool{}, false
	}
	if !filepath.IsAbs(bin) {
		if root, err := RepoRoot(); err == nil {
			bin = filepath.Join(root, bin)
		}
	}
	return GBW(bin), true
}
