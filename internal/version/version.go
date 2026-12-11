package version

import (
	"runtime/debug"
	"strings"
)

const devVersion = "0.0.0-dev"

var version = devVersion

// A build without ldflags still gets a version that changes with the commit, so an old agent stops after a rebuild.
func init() {
	if version != devVersion {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

func String() string { return version }
