package report

import (
	"regexp"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
)

// Results of FleetRune 0.2.0 and earlier have two faults that nothing in them shows.
// They took the first release of a WordPress series for an older one than the
// advisories mean (WordPress says 6.9 and the data 6.9.0), so most
// vulnerabilities of 6.9 are missing. And update_to can name a vulnerable version.

var (
	reNumbered     = regexp.MustCompile(`^v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:[-+].*)?$`)
	rePseudo021    = regexp.MustCompile(`^v?0\.2\.1-0\.[0-9]{14}-`)
	reCommit       = regexp.MustCompile(`(?:^|-g)[0-9a-f]{7,40}$`)
	reFirstRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
)

// oldProgram reports whether a program of that version can have written such a
// result: 0.2.0 and earlier, also a build of a commit or a pre-release of them
// (0.2.0-dev, 0.2.0-3-gabc1234), and what Go calls a commit between 0.2.0 and 0.2.1
// (0.2.1-0.DATE-HASH). A name without a version, such as "dev" or a bare hash, can be
// any of them, so it counts too, unless it is the commit of the running program.
func oldProgram(version string) bool {
	if version == buildinfo.Version && reCommit.MatchString(version) {
		return false
	}
	m := reNumbered.FindStringSubmatch(version)
	if m == nil || rePseudo021.MatchString(version) {
		return true
	}
	c, ok := advisory.CompareReleases(m[1], "0.2.0")
	return !ok || c <= 0
}

// MissedCore says in a few words that the result of a scan can miss vulnerabilities
// of WordPress for that reason, and is "" for every other one. A plugin or theme can be
// concerned too, but only the data knows which.
func MissedCore(inv *model.Inventory) string {
	if v := inv.WordPress.Version; v != nil && reFirstRelease.MatchString(*v) &&
		inv.Findings != nil && inv.Advisories != nil && oldProgram(inv.MatcherVersion()) {
		return "FleetRune " + inv.MatcherVersion() + " can miss vulnerabilities of WordPress " + *v + ", scan again"
	}
	return ""
}

// missedCoreText is the same for the report of one site.
func missedCoreText(inv *model.Inventory) string {
	if MissedCore(inv) == "" {
		return ""
	}
	v := *inv.WordPress.Version
	return "Vulnerabilities of WordPress can be missing here. This result is from FleetRune " + inv.MatcherVersion() + ". Up to 0.2.0 it did not know that WordPress " + v +
		" is the release that advisories call " + v + ".0. Scan the site again with this version."
}

// OtherProgram reports whether before and now can differ although the site did not
// change, because of how the program of before compared versions.
func OtherProgram(before, now *model.Inventory) bool {
	return oldProgram(before.MatcherVersion()) && !oldProgram(now.MatcherVersion())
}
