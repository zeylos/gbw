// Package edit lets the user edit text in an editor, like rbw src/edit.rs.
package edit

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/dirs"
)

// exitFunc is a variable so that tests can observe the exit status.
var exitFunc = os.Exit

const maxSize = 16 << 20

const (
	fileName      = "gbw"
	defaultEditor = "/usr/bin/vim"
)

type config struct {
	stdin      *os.File
	stdout     *os.File
	stderr     *os.File
	isTerminal func(*os.File) bool
	lookupEnv  func(string) (string, bool)
	tempBase   func() string
	maxSize    int64
}

func defaultConfig() config {
	return config{
		stdin:      os.Stdin,
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		isTerminal: isTerminal,
		lookupEnv:  os.LookupEnv,
		tempBase:   tempBase,
		maxSize:    maxSize,
	}
}

// Edit returns the text for contents and help. When stdin is not a terminal,
// it returns all of stdin and starts no editor. Else it starts the editor
// that $VISUAL or $EDITOR names (default /usr/bin/vim) on a private file
// that holds contents and help, and returns the file after the editor exits.
func Edit(contents, help string) (string, error) {
	return edit(defaultConfig(), contents, help)
}

// tempBase prefers the per-user runtime directory, which is a tmpfs. Else it uses the private gbw runtime root
// under the system temp directory; it uses the bare system temp directory only when that root is not usable.
func tempBase() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
	}
	root := dirs.FallbackRuntimeRoot()
	if err := dirs.EnsurePrivateDir(root); err == nil {
		return root
	}
	return os.TempDir()
}

func edit(cfg config, contents, help string) (string, error) {
	if !cfg.isTerminal(cfg.stdin) {
		b, err := readLimited(cfg.stdin, cfg.maxSize)
		if err != nil {
			return "", fmt.Errorf("failed to read from stdin: %s", ioErrText(err))
		}
		return string(b), nil
	}

	editor, varName := chooseEditor(cfg.lookupEnv)
	cmd, args, shell, err := editorCommand(editor, varName)
	if err != nil {
		return "", err
	}

	// Go runs no defer when a signal ends the process, so the signals are
	// caught here and the cleanup runs before gbw exits.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)

	dir, err := os.MkdirTemp(cfg.tempBase(), ".gbw-")
	if err != nil {
		return "", fmt.Errorf("failed to create temporary directory: %s", ioErrText(err))
	}
	cleanup := func() {
		zeroFiles(dir)
		_ = os.RemoveAll(dir)
	}
	defer cleanup()
	path := filepath.Join(dir, fileName)
	if err := writeNew(path, contents+help); err != nil {
		return "", fmt.Errorf("failed to create temporary file: %s", ioErrText(err))
	}

	if shell {
		args = []string{"-c", editor + " " + shellQuote(path)}
	} else {
		args = append(args, path)
	}
	select {
	case sig := <-sigs:
		cleanup()
		exitFunc(128 + int(sig.(syscall.Signal)))
		return "", errors.New("interrupted")
	default:
	}
	run := exec.Command(cmd, args...)
	run.Stdin, run.Stdout, run.Stderr = cfg.stdin, cfg.stdout, cfg.stderr
	runErr := run.Start()
	var got syscall.Signal
	if runErr == nil {
		done := make(chan struct{})
		fwd := make(chan syscall.Signal, 1)
		go func() {
			for {
				select {
				case sig := <-sigs:
					if s, ok := sig.(syscall.Signal); ok {
						_ = run.Process.Signal(s)
						select {
						case fwd <- s:
						default:
						}
					}
				case <-done:
					return
				}
			}
		}()
		runErr = run.Wait()
		close(done)
		select {
		case got = <-fwd:
		default:
		}
		if got == 0 {
			select {
			case sig := <-sigs:
				got, _ = sig.(syscall.Signal)
			default:
			}
		}
	}
	if got != 0 {
		cleanup()
		exitFunc(128 + int(got))
		return "", errors.New("interrupted")
	}
	if err := runErr; err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("failed to run editor %s %s: %s", cmd, strings.Join(args, " "), exitStatusText(ee))
		}
		return "", fmt.Errorf("failed to run editor %s: %s", cmd, ioErrText(err))
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("failed to read edited file: %s", ioErrText(err))
	}
	defer f.Close()
	b, err := readLimited(f, cfg.maxSize)
	if err != nil {
		return "", fmt.Errorf("failed to read edited file: %s", ioErrText(err))
	}
	return string(b), nil
}

// chooseEditor returns the editor and the name of the variable it came from.
// A variable that is set but empty counts as set, as in rbw.
func chooseEditor(lookup func(string) (string, bool)) (editor, varName string) {
	if v, ok := lookup("VISUAL"); ok {
		return v, "VISUAL"
	}
	if v, ok := lookup("EDITOR"); ok {
		return v, "EDITOR"
	}
	return defaultEditor, "EDITOR"
}

// editorCommand returns the program and its arguments without the file.
// For a shell command it returns /bin/sh, no arguments and true.
func editorCommand(editor, varName string) (cmd string, args []string, shell bool, err error) {
	if strings.ContainsAny(editor, " $'\"") {
		return "/bin/sh", nil, true, nil
	}
	switch baseName(editor) {
	case "":
		return "", nil, false, fmt.Errorf("invalid value for $%s: %s", varName, editor)
	case "vim", "nvim":
		// Disables the swap file and the viminfo file for password entry.
		return editor, []string{"-ni", "NONE"}, false, nil
	}
	return editor, nil, false, nil
}

// baseName is Path::file_name of Rust: "" when there is no file name.
func baseName(p string) string {
	var last string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			last = c
		}
	}
	if last == ".." {
		return ""
	}
	return last
}

func writeNew(path, data string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

var errTooLarge = errors.New("input is larger than 16 MiB")

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		clear(b)
		return nil, errTooLarge
	}
	if !utf8.Valid(b) {
		clear(b)
		return nil, errors.New("stream did not contain valid UTF-8")
	}
	return b, nil
}

// zeroFiles overwrites each regular file under dir. Editors can leave backup
// or swap files next to the edited file.
func zeroFiles(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		f, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil
		}
		zeros := make([]byte, 32<<10)
		for left := st.Size(); left > 0; {
			n := min(left, int64(len(zeros)))
			if _, err := f.Write(zeros[:n]); err != nil {
				break
			}
			left -= n
		}
		_ = f.Sync()
		return nil
	})
}

// shellQuote leaves a plain path as it is, so that error texts equal rbw.
func shellQuote(s string) string {
	plain := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._-+:@%,=", c) >= 0) {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// exitStatusText is the Debug text of std::process::ExitStatus on Unix.
func exitStatusText(ee *exec.ExitError) string {
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
		return fmt.Sprintf("ExitStatus(unix_wait_status(%d))", int(ws))
	}
	return ee.Error()
}

// ioErrText gives the text of std::io::Error, for example
// "No such file or directory (os error 2)".
func ioErrText(err error) string {
	if errors.Is(err, exec.ErrNotFound) {
		err = syscall.ENOENT
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		msg := errno.Error()
		if msg != "" {
			msg = strings.ToUpper(msg[:1]) + msg[1:]
		}
		return fmt.Sprintf("%s (os error %d)", msg, int(errno))
	}
	return err.Error()
}
