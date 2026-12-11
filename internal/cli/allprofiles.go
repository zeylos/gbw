package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/profile"
)

// addAllProfilesFlag adds --all-profiles. Only list, search, get, code, lock and stop-agent have it.
func addAllProfilesFlag(cmd *cobra.Command, usage string) {
	cmd.Flags().Bool("all-profiles", false, usage)
}

// ReadProfiles returns the profiles that a read command (list, search, get, code) works on.
//
// --all-profiles selects every profile. The global key all_profiles of gbw.json makes it the default, and
// --all-profiles=false switches it off. A --profile on the command line (or $GBW_PROFILE) selects one profile
// when --all-profiles is not given. --profile together with --all-profiles is a usage error.
// The result is one resolved profile name, or the sorted list of all profiles. The bool is true for all profiles.
func ReadProfiles(cmd *cobra.Command) ([]string, bool, error) {
	flag := cmd.Flags().Lookup("all-profiles")
	profileFlag := cmd.Flags().Lookup("profile")
	explicit := flag != nil && flag.Changed
	all := explicit && flag.Value.String() == "true"
	if all && profileFlag != nil && profileFlag.Changed {
		return nil, false, UsageErrorf("the argument '--profile' cannot be used with '--all-profiles'")
	}
	single := (profileFlag != nil && profileFlag.Changed) || envSet(profile.EnvVar)
	if !explicit && flag != nil && !single {
		g, err := profile.LoadGlobal()
		if err != nil {
			return nil, false, err
		}
		all = g.AllProfiles
	}
	if all {
		names, err := profile.List()
		return names, true, err
	}
	name, err := resolveProfile(cmd)
	if err != nil {
		return nil, false, err
	}
	return []string{name}, false, nil
}

func envSet(name string) bool {
	_, ok := os.LookupEnv(name)
	return ok
}
