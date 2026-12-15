// Package buildinfo holds the one version string both binaries report.
//
// Release builds set it with
//
//	-ldflags "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=1.2.3"
//
// (the Makefile, scripts/repro.sh, .goreleaser.yaml and the Dockerfiles all
// do). Anything else, such as go build or go install from a checkout, reports
// the development default below.
package buildinfo

// Version is the release version, without a leading "v".
var Version = "0.1.0-dev"
