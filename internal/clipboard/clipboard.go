// Package clipboard puts a secret in the system clipboard through an
// external tool and clears it again after a timeout.
package clipboard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	// ErrNoTool means that no clipboard tool fits the session.
	ErrNoTool = errors.New("no clipboard tool found")
	// ErrNoPaste means that the backend cannot read the clipboard.
	ErrNoPaste = errors.New("clipboard tool cannot read the clipboard")
	// ErrBadEnv means that a client environment value is not safe.
	ErrBadEnv = errors.New("invalid client environment value")
	// ErrRelativeTool means that the lookup function gave a relative path.
	ErrRelativeTool = errors.New("clipboard tool path is not absolute")
	// ErrTimeout means that a tool did not finish in time.
	ErrTimeout = errors.New("clipboard tool timed out")
	// ErrTooLarge means that the text is larger than MaxText.
	ErrTooLarge = errors.New("clipboard text is too large")
)

// MaxText is the largest text, in bytes, that the package copies or reads.
const MaxText = 1 << 20

const maxEnvValue = 4096

// ClientEnvVars lists the variables that the client request can set for the
// tool. XDG_RUNTIME_DIR is not in the list: the agent keeps its own value.
var ClientEnvVars = []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"}

// Backend is one clipboard tool.
type Backend interface {
	Name() string
	Copy(ctx context.Context, text []byte) error
	// Paste can return ErrNoPaste. The caller must wipe the result.
	Paste(ctx context.Context) ([]byte, error)
	Clear(ctx context.Context) error
}

// Detect selects the tool for the client environment.
func Detect(env map[string]string, lookPath func(string) (string, error)) (Backend, error) {
	return detect(runtime.GOOS, env, lookPath, os.Environ())
}

type toolSpec struct {
	name                 string
	copyArgs, pasteArgs  []string
	clearArgs            []string // nil: clear is a copy of empty input
	pasteTool, pasteName string
}

func detect(goos string, env map[string]string, lookPath func(string) (string, error), base []string) (Backend, error) {
	client, err := clientEnv(env)
	if err != nil {
		return nil, err
	}
	var hints []string
	for _, spec := range candidates(goos, client) {
		path, err := find(lookPath, spec.name)
		if err != nil {
			return nil, err
		}
		if path == "" {
			continue
		}
		b := &toolBackend{
			name: spec.name, path: path, spec: spec,
			env: childEnv(base, client), timeout: toolTimeout,
		}
		if spec.pasteTool != "" {
			if b.pastePath, err = find(lookPath, spec.pasteTool); err != nil {
				return nil, err
			}
		} else if spec.pasteArgs != nil {
			b.pastePath = path
		}
		return b, nil
	}
	hints = installHints(goos, client)
	return nil, fmt.Errorf("%w: %s", ErrNoTool, strings.Join(hints, "; "))
}

func candidates(goos string, client map[string]string) []toolSpec {
	switch goos {
	case "darwin":
		return []toolSpec{{name: "pbcopy", pasteTool: "pbpaste", pasteArgs: []string{}}}
	case "linux":
	default:
		return nil
	}
	var out []toolSpec
	if client["WAYLAND_DISPLAY"] != "" {
		out = append(out, toolSpec{
			name:      "wl-copy",
			copyArgs:  []string{"--type", "text/plain"},
			clearArgs: []string{"--clear"},
			pasteTool: "wl-paste", pasteArgs: []string{"--no-newline"},
		})
	}
	if client["DISPLAY"] != "" {
		out = append(out,
			toolSpec{
				name:      "xclip",
				copyArgs:  []string{"-selection", "clipboard", "-in"},
				pasteArgs: []string{"-selection", "clipboard", "-out"},
			},
			toolSpec{
				name:      "xsel",
				copyArgs:  []string{"--clipboard", "--input"},
				pasteArgs: []string{"--clipboard", "--output"},
				clearArgs: []string{"--clipboard", "--clear"},
			})
	}
	return out
}

func installHints(goos string, client map[string]string) []string {
	switch goos {
	case "darwin":
		return []string{"pbcopy and pbpaste are missing"}
	case "linux":
	default:
		return []string{"no clipboard tool exists for " + goos}
	}
	var hints []string
	if client["WAYLAND_DISPLAY"] != "" {
		hints = append(hints, "Wayland session: install wl-clipboard (wl-copy, wl-paste)")
	}
	if client["DISPLAY"] != "" {
		hints = append(hints, "X11 session: install xclip or xsel")
	}
	if len(hints) == 0 {
		hints = append(hints, "the client set neither WAYLAND_DISPLAY nor DISPLAY")
	}
	return hints
}

func find(lookPath func(string) (string, error), name string) (string, error) {
	p, err := lookPath(name)
	if err != nil || p == "" {
		return "", nil
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%w: %s", ErrRelativeTool, name)
	}
	return p, nil
}

func clientEnv(env map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(ClientEnvVars))
	for _, k := range ClientEnvVars {
		v, ok := env[k]
		if !ok || v == "" {
			continue
		}
		if len(v) > maxEnvValue || strings.ContainsAny(v, "\x00\r\n") {
			return nil, fmt.Errorf("%w: %s", ErrBadEnv, k)
		}
		out[k] = v
	}
	return out, nil
}

func childEnv(base []string, client map[string]string) []string {
	out := make([]string, 0, len(base)+len(client))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if !isClientVar(k) {
			out = append(out, kv)
		}
	}
	for _, k := range ClientEnvVars {
		if v, ok := client[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func isClientVar(k string) bool {
	for _, c := range ClientEnvVars {
		if c == k {
			return true
		}
	}
	return false
}
