// Command fakepinentry is a scripted pinentry. It ignores all arguments.
package main

import (
	"fmt"
	"os"

	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

func main() {
	if err := fakepinentry.ServeProcess(os.Stdin, os.Stdout, fakepinentry.ScriptFromEnv(),
		fakepinentry.Process{Argv: os.Args[1:], Environ: os.Environ()}); err != nil {
		fmt.Fprintln(os.Stderr, "fakepinentry:", err)
		os.Exit(1)
	}
}
