package main

import (
	"os"

	"github.com/zeylos/gbw/internal/cli"
	"github.com/zeylos/gbw/internal/locked"
)

func main() {
	if !isAgentCommand(os.Args[1:]) {
		// The CLI holds plaintext secrets for a short time. An unsupported platform returns an error that is ignored.
		_ = locked.HardenProcess()
	}
	os.Exit(cli.Execute(os.Args[1:], os.Stdout, os.Stderr))
}

// isAgentCommand reports whether the first command word is the hidden agent command, which hardens itself.
func isAgentCommand(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--profile":
			i++
		case len(a) > 0 && a[0] == '-':
		default:
			return a == "agent"
		}
	}
	return false
}
