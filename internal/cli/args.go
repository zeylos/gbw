package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/sanitize"
)

// noArgs rejects every positional argument with a usage error.
func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return &usageError{msg: fmt.Sprintf("unexpected argument '%s' found", sanitize.Row(args[0]))}
	}
	return nil
}

// exactArgs requires the named arguments (the names are those of the help text) and no more.
func exactArgs(names ...string) cobra.PositionalArgs {
	return argRange(names, len(names))
}

// argRange requires the first required names, accepts up to len(names), and rejects more.
func argRange(names []string, required int) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) < required {
			missing := names[len(args):required]
			var b strings.Builder
			b.WriteString("the following required arguments were not provided:")
			for _, n := range missing {
				b.WriteString("\n  <" + n + ">")
			}
			return &usageError{msg: b.String()}
		}
		if len(args) > len(names) {
			return &usageError{msg: fmt.Sprintf("unexpected argument '%s' found", sanitize.Row(args[len(names)]))}
		}
		return nil
	}
}

// parseUsize parses a number like the Rust usize parser and reports a usage error for a bad value.
func parseUsize(name, value string) (uint64, error) {
	digits := strings.TrimPrefix(value, "+")
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || digits == "" {
		reason := "invalid digit found in string"
		if value == "" {
			reason = "cannot parse integer from empty string"
		}
		return 0, &usageError{msg: fmt.Sprintf("invalid value '%s' for '<%s>': %s", sanitize.Row(value), name, reason)}
	}
	return n, nil
}
