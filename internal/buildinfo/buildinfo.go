// Package buildinfo holds the one version string all three programs report.
//
// Release builds set it with
//
//	-ldflags "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=1.2.3"
//
// (the Makefile, scripts/repro.sh, .goreleaser.yaml and the Dockerfiles all
// do). A program installed with `go install ...@v1.2.3` reports the version
// Go recorded. Anything else, such as go build or go install in a checkout,
// reports the development default below.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

const development = "0.4.0-dev"

// Version is the release version, without a leading "v".
var Version = development

func init() {
	if Version != development {
		return // set by the linker
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		Version = installedVersion(info)
	}
}

// installedVersion returns the module version of a program built from a
// downloaded module. A build in a checkout records either "(devel)" or a
// version derived from Git together with vcs settings: that names a commit,
// not a published version, so it stays a development build.
func installedVersion(info *debug.BuildInfo) string {
	for _, s := range info.Settings {
		if strings.HasPrefix(s.Key, "vcs") {
			return development
		}
	}
	v, ok := strings.CutPrefix(info.Main.Version, "v")
	if !ok || v == "" {
		return development
	}
	return v
}
