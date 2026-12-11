// Command seed fills an empty Vaultwarden with the test accounts and vault content.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8000", "base URL of the server")
	out := flag.String("out", "", "file for the JSON result (default: standard output)")
	reset := flag.Bool("reset", false, "delete the seed accounts through the admin panel before seeding")
	admin := flag.String("admin-token", "gbw-test-admin-token", "admin token for -reset")
	flag.Parse()
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }

	if *reset {
		if err := seed.Reset(context.Background(), seed.Options{BaseURL: *url}, *admin); err != nil {
			fmt.Fprintln(os.Stderr, "seed:", err)
			os.Exit(1)
		}
		logf("seed accounts deleted")
	}

	res, err := seed.Run(context.Background(), seed.Options{
		BaseURL: *url,
		Logf:    logf,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
	b, err := res.WriteJSON()
	if err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
	b = append(b, '\n')
	if *out == "" {
		os.Stdout.Write(b)
		return
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}
