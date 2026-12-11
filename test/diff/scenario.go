package diff

import "strings"

// Setup is the state of the account before a scenario runs.
type Setup string

const (
	// SetupDefault is logged in, unlocked and synced, with the agent running.
	SetupDefault Setup = ""
	// SetupLocked is logged in and synced, with the agent running and locked.
	SetupLocked Setup = "locked"
	// SetupNoAgent is logged in and synced, with no agent process.
	SetupNoAgent Setup = "noagent"
	// SetupLoggedOut has the config but no local database and no agent.
	SetupLoggedOut Setup = "loggedout"
	// SetupConfigured is a new private tree with the standard config and no login.
	SetupConfigured Setup = "configured"
	// SetupFresh is a new private tree with no config at all.
	SetupFresh Setup = "fresh"
)

// Scenario is one CLI call and the state around it.
type Scenario struct {
	Group   string
	Name    string
	Account string
	// Args may hold id tokens such as <id:alice/github@nofolder>. The suite expands them.
	Args  []string
	Stdin string
	// Env adds variables. The prefix "@" stands for the variable prefix of the tool (RBW_ or GBW_).
	Env []string
	// Notes say what the scenario shows. They are not stored.
	Notes string
	Setup Setup
	// Pinentry names the script for the prompts of the call (see the presets in runner.go). The default is ok.
	Pinentry string
	// Prep lists calls that run before the scenario and are not recorded. They use the preset PrepPinentry.
	Prep         [][]string
	PrepPinentry string
	// PinLog adds the argument list and the forwarded environment of the pinentry process to the record.
	PinLog bool

	// Mutates marks a scenario that changes the vault. The suite then learns the new ids.
	Mutates bool
	// TimeDependent marks output with a timestamp of the run time.
	TimeDependent bool
	// Random marks output that is random. Shape then describes it.
	Random bool
	// Shape describes the generated password in the first line of stdout.
	Shape *Shape
	// Capture names the generated password, so that later output shows a token for it.
	Capture string
	// TOTP names an entry of the account. Stdout must be its current code.
	TOTP string
}

// Key is the unique id and the golden path without extension.
func (s *Scenario) Key() string { return s.Group + "/" + s.Name }

func (s *Scenario) Shared() bool { return s.Setup != SetupFresh && s.Setup != SetupConfigured }

func (s *Scenario) command() string {
	for _, a := range s.Args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// The account dave has a second factor. Its scenarios start from a private tree (SetupConfigured or SetupFresh),
// because the shared state of an account is brought up with the master password only.

// Group names in run order. The mutating group is last.
var GroupOrder = []string{"config", "auth", "list", "get", "search", "code", "history", "generate", "misc", "mutate"}

var table []Scenario

func register(group string, list []Scenario) {
	for i := range list {
		list[i].Group = group
		if list[i].Account == "" {
			list[i].Account = "alice"
		}
	}
	table = append(table, list...)
}

// Scenarios returns the full table in run order.
func Scenarios() []Scenario {
	var out []Scenario
	for _, g := range GroupOrder {
		for _, s := range table {
			if s.Group == g {
				out = append(out, s)
			}
		}
	}
	return out
}
