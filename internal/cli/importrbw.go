package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/importrbw"
)

// import-rbw has its own --profile: the name of the rbw profile. It hides the global gbw --profile.
func newImportRBWCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import-rbw",
		Short: "Copy the config and the device id of an rbw profile into a gbw profile",
		Long: "Copy the config and the device id of an rbw profile into a gbw profile.\n\n" +
			"Without --profile the command reads the unnamed rbw profile. The gbw profile is the one of --as, " +
			"else the sanitised name of the rbw profile (\"default\" for the unnamed one). The command never " +
			"changes rbw files and does not copy the database.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rbwName, _ := cmd.Flags().GetString("profile")
			as, _ := cmd.Flags().GetString("as")
			force, _ := cmd.Flags().GetBool("force")
			all, _ := cmd.Flags().GetBool("all")
			if all && (cmd.Flags().Changed("profile") || as != "") {
				return UsageErrorf("the argument '--all' cannot be used with '--profile' or '--as'")
			}
			s, err := NewSessionFor(cmd, "default")
			if err != nil {
				return err
			}
			sources, err := importrbw.Discover()
			if err != nil {
				return err
			}
			if len(sources) == 0 {
				return errors.New("no rbw profile found")
			}
			var picked []importrbw.Source
			if all {
				picked = sources
			} else {
				for _, src := range sources {
					if src.RBWProfile == rbwName {
						picked = append(picked, src)
					}
				}
				if len(picked) == 0 {
					names := make([]string, len(sources))
					for i, src := range sources {
						names[i] = fmt.Sprintf("%q", src.RBWProfile)
					}
					return fmt.Errorf("rbw profile %q not found; found: %s", rbwName, strings.Join(names, ", "))
				}
			}
			var errs []error
			for _, src := range picked {
				target := as
				if target == "" {
					target = src.DefaultTarget
				}
				if src.NeedsRename && as == "" {
					errs = append(errs, fmt.Errorf("rbw profile %q is not a valid gbw profile name; use --as", src.RBWProfile))
					continue
				}
				rep, err := importrbw.Import(src, target, importrbw.Options{Force: force})
				if err != nil {
					errs = append(errs, fmt.Errorf("rbw profile %q: %w", src.RBWProfile, err))
					continue
				}
				fmt.Fprintf(s.Out, "imported rbw profile %q into gbw profile %q\n", src.RBWProfile, rep.Target)
				if rep.ConfigWritten != "" {
					fmt.Fprintf(s.Out, "config: %s\n", rep.ConfigWritten)
				}
				if rep.DeviceIDWritten != "" {
					fmt.Fprintf(s.Out, "device id: %s\n", rep.DeviceIDWritten)
				}
				for _, w := range rep.Warnings {
					s.Log.Warn("%s: %s", rep.Target, w)
				}
			}
			return joinLines(errs)
		},
	}
	cmd.Flags().String("profile", "", "Name of the rbw profile to import (default: the unnamed profile)")
	valueName(cmd, "profile", "RBW_PROFILE")
	cmd.Flags().String("as", "", "Name of the gbw profile to write")
	valueName(cmd, "as", "GBW_PROFILE")
	cmd.Flags().Bool("force", false, "Replace the config and the device id of an existing gbw profile")
	cmd.Flags().Bool("all", false, "Import every rbw profile into the gbw profile of the same name")
	return cmd
}
