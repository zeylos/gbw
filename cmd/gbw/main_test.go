package main

import (
	"strings"
	"testing"
)

func TestIsAgentCommand(t *testing.T) {
	for args, want := range map[string]bool{
		"agent":                 true,
		"--profile work agent":  true,
		"--profile=work agent":  true,
		"get agent":             false,
		"--profile agent get":   false,
		"--profile agent agent": true,
		"":                      false,
		"--help":                false,
	} {
		if got := isAgentCommand(strings.Fields(args)); got != want {
			t.Errorf("%q: got %v, want %v", args, got, want)
		}
	}
}
