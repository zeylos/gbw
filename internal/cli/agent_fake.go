//go:build gbwfakeagent

package cli

import "github.com/zeylos/gbw/internal/agentproc/fakeagent"

// Only the process tests of internal/agentproc build with this tag.
func init() { newAgentServer = fakeagent.New }
