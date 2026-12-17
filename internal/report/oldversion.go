package report

import (
	"regexp"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// FleetRune 0.2.0 and earlier took the first release of a WordPress series for an
// older one than the advisories mean: WordPress says 6.9 and the data 6.9.0. Most
// vulnerabilities of 6.9 were not found, and nothing in the saved result says so.

// missesSpellings reports whether the program of that version compared versions so.
func missesSpellings(version string) bool {
	return strings.HasPrefix(version, "0.1.") || uncheckedTargets(version)
}

var reFirstRelease = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// MissedCore says in a few words that the result of a scan misses vulnerabilities
// of WordPress for that reason, and is "" for every other one. A plugin or theme can be
// concerned too, but only the data knows which.
func MissedCore(inv *model.Inventory) string {
	if v := inv.WordPress.Version; v != nil && reFirstRelease.MatchString(*v) &&
		inv.Findings != nil && inv.Advisories != nil && missesSpellings(inv.ScannerVersion) {
		return "FleetRune " + inv.ScannerVersion + " misses vulnerabilities of WordPress " + *v + ", scan again"
	}
	return ""
}

// missedCoreText is the same for the report of one site.
func missedCoreText(inv *model.Inventory) string {
	if MissedCore(inv) == "" {
		return ""
	}
	v := *inv.WordPress.Version
	return "Vulnerabilities of WordPress can be missing here. This result is from FleetRune " + inv.ScannerVersion + ", which did not know that WordPress " + v +
		" is the release that advisories call " + v + ".0. Scan the site again with this version."
}

// ReadsMore reports whether now can have a finding that before missed although the
// site did not change, because of how the program of before compared versions.
func ReadsMore(before, now *model.Inventory) bool {
	return missesSpellings(before.ScannerVersion) && !missesSpellings(now.ScannerVersion)
}
