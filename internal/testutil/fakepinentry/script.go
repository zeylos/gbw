// Package fakepinentry is a scripted replacement for the pinentry program.
//
// A JSON script maps prompts to answers. Every dialogue goes to a JSON-lines log next to the script.
//
// The script is a JSON list of rules, or an object with the options Strict and Behavior and the list Rules.
// The list form behaves as before: the last response repeats, an unknown command gets OK, and an empty
// response list gives an empty PIN.
package fakepinentry

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	EnvScript         = "PINENTRY_USER_DATA"
	EnvScriptFallback = "FAKE_PINENTRY_SCRIPT"

	errCancelled    = "ERR 83886179 Operation cancelled <Pinentry>"
	errNotConfirmed = "ERR 83886194 Not confirmed <Pinentry>"
	errGeneral      = 83886360
)

// Match selects a dialogue. Every field is a substring test, and an empty field matches all.
type Match struct {
	Title  string `json:"title,omitempty"`
	Prompt string `json:"prompt,omitempty"`
	Desc   string `json:"desc,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Behaviors of a script that make the program a broken pinentry.
const (
	// BehaviorCrash exits without the greeting.
	BehaviorCrash = "crash"
	// BehaviorGarbage prints a line that is not an Assuan reply instead of the greeting.
	BehaviorGarbage = "garbage"
)

// Script is the full form of a script file.
type Script struct {
	// Strict makes an exhausted response list an error (ERR), an unknown command an ERR, an empty response list
	// a cancel, and a dialogue that no rule matches an ERR (not a cancel).
	Strict bool `json:"strict,omitempty"`
	// Behavior is empty for a working pinentry, or BehaviorCrash or BehaviorGarbage.
	Behavior string `json:"behavior,omitempty"`
	Rules    []Rule `json:"rules"`
}

// Rule answers the dialogues that Match selects. The first matching rule wins.
type Rule struct {
	Match Match `json:"match"`
	// Responses are the successive answers to GETPIN. The last one repeats.
	Responses []string `json:"responses,omitempty"`
	Cancel    bool     `json:"cancel,omitempty"`
	// Confirm answers CONFIRM only: "cancel" or "notconfirmed" refuses it, "ok" or empty accepts it.
	Confirm string `json:"confirm,omitempty"`
	// Error is the text of an Assuan ERR reply. A leading number is the error code.
	Error string `json:"error,omitempty"`
}

// LogEntry is one line of the dialogue log.
type LogEntry struct {
	Title    string   `json:"title"`
	Prompt   string   `json:"prompt"`
	Desc     string   `json:"desc"`
	Error    string   `json:"error"`
	Commands []string `json:"commands"`
	// Action is GETPIN, CONFIRM or MESSAGE.
	Action string `json:"action"`
	// Reply is one of pin, ok, cancel, error or nomatch.
	Reply string `json:"reply"`
	Rule  int    `json:"rule"`
	// Response is the secret that the program sent. It is test data.
	Response string `json:"response,omitempty"`
	// Argv and Env are set on the entry with Action START, which the program writes once when it starts.
	// Env holds the variables of the pinentry environment list that the caller forwarded, as NAME=value.
	Argv []string `json:"argv,omitempty"`
	Env  []string `json:"env,omitempty"`
}

func WriteScript(path string, rules []Rule) error {
	b, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func ReadScript(path string) ([]Rule, error) {
	sc, err := ReadScriptFile(path)
	if err != nil {
		return nil, err
	}
	return sc.Rules, nil
}

// WriteScriptFile writes a script in the object form.
func WriteScriptFile(path string, sc Script) error {
	if sc.Rules == nil {
		sc.Rules = []Rule{}
	}
	b, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// ReadScriptFile reads a script in the list form or in the object form.
func ReadScriptFile(path string) (*Script, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sc := &Script{}
	if t := strings.TrimSpace(string(b)); strings.HasPrefix(t, "{") {
		if err := json.Unmarshal(b, sc); err != nil {
			return nil, fmt.Errorf("script %s: %w", path, err)
		}
		return sc, nil
	}
	if err := json.Unmarshal(b, &sc.Rules); err != nil {
		return nil, fmt.Errorf("script %s: %w", path, err)
	}
	return sc, nil
}

func LogPath(script string) string { return script + ".log" }

func statePath(script string) string { return script + ".state" }

// ReadLog returns the dialogues that the program logged for the script. A missing log gives no entries.
func ReadLog(script string) ([]LogEntry, error) {
	b, err := os.ReadFile(LogPath(script))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []LogEntry
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e LogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("log %s: %w", LogPath(script), err)
		}
		out = append(out, e)
	}
	return out, nil
}

func (m Match) matches(d dialogue) bool {
	return strings.Contains(d.title, m.Title) &&
		strings.Contains(d.prompt, m.Prompt) &&
		strings.Contains(d.desc, m.Desc) &&
		strings.Contains(d.err, m.Error)
}
