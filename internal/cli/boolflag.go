package cli

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/zeylos/gbw/internal/sanitize"
)

// bareBool is the value that pflag passes for a flag that has no `=value`. Any other value is explicit.
const bareBool = "\x00bare"

// strictBool makes a bool flag behave like clap ArgAction::SetTrue: no explicit value and no repetition.
type strictBool struct {
	pflag.Value
	name string
	seen bool
}

func (b *strictBool) Set(s string) error {
	if s != bareBool {
		return fmt.Errorf("unexpected value '%s' for '--%s' found; no more were expected", s, b.name)
	}
	if b.seen {
		return fmt.Errorf("the argument '--%s' cannot be used multiple times", b.name)
	}
	b.seen = true
	return b.Value.Set("true")
}

// strictBoolFlags applies strictBool to every bool flag of the tree, except the gbw flags in skip.
func strictBoolFlags(c *cobra.Command, skip ...string) {
	for _, fs := range []*pflag.FlagSet{c.Flags(), c.PersistentFlags()} {
		fs.VisitAll(func(f *pflag.Flag) {
			if f.Value.Type() != "bool" {
				return
			}
			if _, ok := f.Value.(*strictBool); ok {
				return
			}
			for _, s := range skip {
				if s == f.Name {
					return
				}
			}
			f.Value = &strictBool{Value: f.Value, name: f.Name}
			f.NoOptDefVal = bareBool
		})
	}
	for _, child := range c.Commands() {
		strictBoolFlags(child, skip...)
	}
}

var wrappedFlagErr = regexp.MustCompile(`^invalid argument .* flag: ((?:unexpected value|the argument) .*)$`)

// flagErrorText removes the pflag prefix from the errors of strictBool.
func flagErrorText(err error) string {
	if m := wrappedFlagErr.FindStringSubmatch(err.Error()); m != nil {
		return sanitize.Row(m[1])
	}
	return sanitize.Row(err.Error())
}

// checkExclusive is the clap conflict check: the flags are named in the order of the command line.
func checkExclusive(cmd *cobra.Command, names ...string) error {
	fs := cmd.Flags()
	sorted := fs.SortFlags
	fs.SortFlags = false
	defer func() { fs.SortFlags = sorted }()
	var set []string
	fs.Visit(func(f *pflag.Flag) {
		for _, n := range names {
			if n == f.Name {
				set = append(set, n)
			}
		}
	})
	switch {
	case len(set) == 2:
		return UsageErrorf("the argument '--%s' cannot be used with '--%s'", set[0], set[1])
	case len(set) > 2:
		return UsageErrorf("the argument '--%s' cannot be used with:\n  --%s", set[0], strings.Join(set[1:], "\n  --"))
	}
	return nil
}
