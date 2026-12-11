package fakepinentry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// forwardedEnv lists the variables that rbw forwards to the pinentry (ENVIRONMENT_VARIABLES in protocol.rs).
// PINENTRY_USER_DATA is not logged: it holds the script path.
var forwardedEnv = []string{"TERM", "DISPLAY", "XAUTHORITY", "XMODIFIERS", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE", "QT_QPA_PLATFORM",
	"GTK_IM_MODULE", "DBUS_SESSION_BUS_ADDRESS", "QT_IM_MODULE", "PINENTRY_GEOM_HINT"}

// Process is the start data of a pinentry process. Serve logs it only when it is set.
type Process struct {
	Argv    []string
	Environ []string
}

// brokenWait is how long a broken pinentry waits for the client to close its input. A client that writes
// all commands first (rbw) closes at once. A client that waits for the greeting is released after the delay.
const brokenWait = 300 * time.Millisecond

// strictCommands are the commands that a strict script accepts. rbw sends the first five and BYE is the end.
var strictCommands = []string{"SETTITLE", "SETPROMPT", "SETDESC", "SETERROR", "GETPIN", "BYE", "OPTION", "NOP", "GETINFO",
	"SETOK", "SETCANCEL", "SETNOTOK", "CONFIRM", "MESSAGE"}

type dialogue struct {
	title, prompt, desc, err string
	commands                 []string
}

// ScriptFromEnv returns the script path from the environment, or an empty string.
func ScriptFromEnv() string {
	if p := os.Getenv(EnvScript); p != "" {
		return p
	}
	return os.Getenv(EnvScriptFallback)
}

// Serve speaks the Assuan pinentry protocol on in and out, with the rules of the script.
// An empty script path means that no rule exists.
func Serve(in io.Reader, out io.Writer, script string) error {
	return ServeProcess(in, out, script, Process{})
}

// ServeProcess is Serve for a real process: it logs the argument list and the forwarded environment.
func ServeProcess(in io.Reader, out io.Writer, script string, proc Process) error {
	sc := &Script{}
	if script != "" {
		var err error
		if sc, err = ReadScriptFile(script); err != nil {
			return err
		}
	}
	if proc.Argv != nil || proc.Environ != nil {
		start := LogEntry{Action: "START", Reply: "start", Rule: -1, Argv: proc.Argv, Env: forwarded(proc.Environ)}
		if script != "" {
			if err := withLock(script, func() error { return appendLog(script, start) }); err != nil {
				return err
			}
		}
	}
	switch sc.Behavior {
	case "":
	case BehaviorCrash, BehaviorGarbage:
		if sc.Behavior == BehaviorGarbage {
			fmt.Fprint(out, "this is not an assuan reply\n")
		}
		drain(in, brokenWait)
		return nil
	default:
		return fmt.Errorf("script %s: unknown behavior %q", script, sc.Behavior)
	}
	rules := sc.Rules
	w := bufio.NewWriter(out)
	reply := func(format string, args ...any) error {
		fmt.Fprintf(w, format+"\n", args...)
		return w.Flush()
	}
	if err := reply("OK Pleased to meet you, process %d", os.Getpid()); err != nil {
		return err
	}

	var d dialogue
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64*1024), 1<<20)
	for lines.Scan() {
		line := lines.Text()
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)
		d.commands = append(d.commands, cmd)
		if sc.Strict && !slices.Contains(strictCommands, cmd) {
			if err := reply("ERR %d unknown command %s", errGeneral, cmd); err != nil {
				return err
			}
			continue
		}
		switch cmd {
		case "SETTITLE":
			d.title = percentDecode(arg)
		case "SETPROMPT":
			d.prompt = percentDecode(arg)
		case "SETDESC":
			d.desc = percentDecode(arg)
		case "SETERROR":
			d.err = percentDecode(arg)
		case "GETPIN", "CONFIRM", "MESSAGE":
			line, err := answer(rules, sc.Strict, script, cmd, d)
			if err != nil {
				return err
			}
			if werr := reply("%s", line); werr != nil {
				return werr
			}
			// A new dialogue starts after each answer. The error text belongs to one prompt only.
			d = dialogue{}
			continue
		case "BYE":
			return reply("OK closing connection")
		}
		if err := reply("OK"); err != nil {
			return err
		}
	}
	return lines.Err()
}

// answer finds the rule, logs the dialogue and returns the reply text (one or two lines).
func answer(rules []Rule, strict bool, script, action string, d dialogue) (string, error) {
	entry := LogEntry{
		Title: d.title, Prompt: d.prompt, Desc: d.desc, Error: d.err,
		Commands: append([]string(nil), d.commands...), Action: action, Rule: -1,
	}
	var text string
	run := func() error {
		for i, r := range rules {
			if r.Match.matches(d) {
				entry.Rule = i
				break
			}
		}
		idx := entry.Rule
		switch {
		case idx < 0 && action == "GETPIN" && strict:
			entry.Reply, text = "nomatch", fmt.Sprintf("ERR %d no rule matches the dialogue", errGeneral)
		case idx < 0 && action == "GETPIN":
			entry.Reply, text = "nomatch", errCancelled
		case idx < 0:
			entry.Reply, text = "ok", "OK"
		case rules[idx].Cancel:
			entry.Reply, text = "cancel", errCancelled
		case action == "CONFIRM" && rules[idx].Confirm == "cancel":
			entry.Reply, text = "cancel", errCancelled
		case action == "CONFIRM" && rules[idx].Confirm == "notconfirmed":
			entry.Reply, text = "cancel", errNotConfirmed
		case rules[idx].Error != "":
			entry.Reply, text = "error", errorLine(rules[idx].Error)
		case action == "GETPIN":
			n, err := nextCount(script, idx)
			if err != nil {
				return err
			}
			rs := rules[idx].Responses
			switch {
			case strict && len(rs) == 0:
				entry.Reply, text = "cancel", errCancelled
			case strict && n >= len(rs):
				entry.Reply, text = "exhausted", fmt.Sprintf("ERR %d the response list is used up", errGeneral)
			default:
				resp := ""
				if len(rs) > 0 {
					resp = rs[min(n, len(rs)-1)]
				}
				entry.Reply, entry.Response = "pin", resp
				text = "D " + percentEncode(resp) + "\nOK"
			}
		default:
			entry.Reply, text = "ok", "OK"
		}
		if script == "" {
			return nil
		}
		return appendLog(script, entry)
	}
	var err error
	if script == "" {
		err = run()
	} else {
		err = withLock(script, run)
	}
	return text, err
}

func forwarded(environ []string) []string {
	out := []string{}
	for _, e := range environ {
		if name, _, _ := strings.Cut(e, "="); slices.Contains(forwardedEnv, name) {
			out = append(out, e)
		}
	}
	slices.Sort(out)
	return out
}

// drain reads and drops the input until it ends or the delay has passed.
func drain(in io.Reader, wait time.Duration) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, in)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(wait):
	}
}

func errorLine(s string) string {
	first, _, _ := strings.Cut(s, " ")
	if _, err := strconv.Atoi(first); err == nil {
		return "ERR " + s
	}
	return fmt.Sprintf("ERR %d %s", errGeneral, s)
}

func nextCount(script string, rule int) (int, error) {
	counts := map[string]int{}
	if b, err := os.ReadFile(statePath(script)); err == nil {
		if err := json.Unmarshal(b, &counts); err != nil {
			return 0, fmt.Errorf("state file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	key := strconv.Itoa(rule)
	n := counts[key]
	counts[key] = n + 1
	b, err := json.Marshal(counts)
	if err != nil {
		return 0, err
	}
	return n, os.WriteFile(statePath(script), b, 0o600)
}

func appendLog(script string, e LogEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(LogPath(script), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '%':
			b.WriteString("%25")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// percentDecode decodes valid %XX pairs only and keeps any other text.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
