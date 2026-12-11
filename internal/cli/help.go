package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/zeylos/gbw/internal/sanitize"
)

// valueNameAnnotation names the value of a flag in the help text (`--folder <FOLDER>`), as clap does.
const valueNameAnnotation = "gbw_value_name"

func newHelpCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "help [COMMAND]...",
		Short: "Print this message or the help of the given subcommand(s)",
		RunE: func(cmd *cobra.Command, args []string) error {
			target, _, err := cmd.Root().Find(args)
			if err != nil || target == nil || (target == cmd.Root() && len(args) > 0) {
				name := ""
				if len(args) > 0 {
					name = args[0]
				}
				return &usageError{msg: fmt.Sprintf("unrecognized subcommand '%s'", sanitize.Row(name))}
			}
			return target.Help()
		},
	}
}

func installHelpTemplate(root *cobra.Command) {
	cobra.AddTemplateFunc("gbwFlags", flagUsages)
	cobra.AddTemplateFunc("gbwUse", useLine)
	root.SetUsageTemplate(usageTemplate)
}

const usageTemplate = `Usage: {{gbwUse .}}{{if gt (len .Aliases) 0}}

Aliases:
  {{.NameAndAliases}}{{end}}{{if .HasAvailableSubCommands}}

Commands:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Options:
{{gbwFlags .LocalFlags | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Global options:
{{gbwFlags .InheritedFlags | trimTrailingWhitespaces}}{{end}}
`

// flagUsages renders a flag set in the layout of the rbw help: `-f, --field <FIELD>  text [default: x]`.
func flagUsages(fs *pflag.FlagSet) string {
	type row struct{ left, right string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		left := "      --" + f.Name
		if f.Shorthand != "" {
			left = "  -" + f.Shorthand + ", --" + f.Name
		}
		if f.Value.Type() != "bool" {
			name := f.Annotations[valueNameAnnotation]
			v := strings.ToUpper(f.Name)
			if len(name) > 0 {
				v = name[0]
			}
			left += " <" + v + ">"
		}
		right := f.Usage
		def := f.DefValue
		if f.Value.Type() == "stringSlice" || f.Value.Type() == "stringArray" {
			def = strings.Trim(def, "[]")
		}
		if def != "" && def != "false" {
			right += " [default: " + def + "]"
		}
		if len(left) > width {
			width = len(left)
		}
		rows = append(rows, row{left, right})
	})
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-*s  %s\n", width, r.left, r.right)
	}
	return b.String()
}

// valueName sets the name that the help text shows for the value of a flag.
func valueName(cmd *cobra.Command, flag, name string) {
	_ = cmd.Flags().SetAnnotation(flag, valueNameAnnotation, []string{name})
}

// useLine is the usage line: `gbw get <NEEDLE> [USER]`, or `gbw config <COMMAND>` for a command with subcommands.
func useLine(c *cobra.Command) string {
	if c.HasAvailableSubCommands() {
		return c.CommandPath() + " <COMMAND>"
	}
	_, rest, _ := strings.Cut(c.Use, " ")
	return strings.TrimSpace(c.CommandPath() + " " + rest)
}

// setHelpFlag gives every command the flag -h/--help with the text of clap.
func setHelpFlag(c *cobra.Command) {
	if c.Flags().Lookup("help") == nil {
		c.Flags().BoolP("help", "h", false, "Print help")
	}
	for _, child := range c.Commands() {
		setHelpFlag(child)
	}
}
