package cli

import "github.com/spf13/cobra"

// findArgs are the arguments that rbw shares between get, code, edit, remove and history (FindArgs in main.rs).
var findArgNames = []string{"NEEDLE", "USER"}

func findPositional() cobra.PositionalArgs { return argRange(findArgNames, 1) }

// addFindFlags adds --folder and -i/--ignorecase.
func addFindFlags(cmd *cobra.Command) {
	cmd.Flags().String("folder", "", "Folder name to search in")
	valueName(cmd, "folder", "FOLDER")
	cmd.Flags().BoolP("ignorecase", "i", false, "Ignore case")
}

// FindOptions are the values of the find arguments of a command.
type FindOptions struct {
	Needle, User, Folder string
	// HasUser and HasFolder tell whether the argument or the flag was given: an empty string is a value.
	HasUser, HasFolder bool
	IgnoreCase         bool
}

// ReadFindOptions reads the positional arguments and the flags that addFindFlags defines.
func ReadFindOptions(cmd *cobra.Command, args []string) FindOptions {
	o := FindOptions{Needle: args[0]}
	if len(args) > 1 {
		o.User, o.HasUser = args[1], true
	}
	o.Folder, _ = cmd.Flags().GetString("folder")
	o.HasFolder = cmd.Flags().Changed("folder")
	o.IgnoreCase, _ = cmd.Flags().GetBool("ignorecase")
	return o
}
