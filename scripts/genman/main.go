// Command genman writes the man pages of gbw into the directory in its argument.
package main

import (
	"fmt"
	"os"

	"github.com/zeylos/gbw/internal/cli"
	"github.com/zeylos/gbw/internal/genman"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./scripts/genman <outdir>")
		os.Exit(2)
	}
	config, err := os.ReadFile("docs/CONFIGURATION.md")
	if err == nil {
		err = genman.Generate(cli.NewRootCmd(), config, os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "genman:", err)
		os.Exit(1)
	}
}
