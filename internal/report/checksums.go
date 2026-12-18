package report

import (
	"fmt"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func showChecksums(inv *model.Inventory) bool {
	return inv.ChecksumsRequested()
}

func checksumLines(inv *model.Inventory) []string {
	x := inv.CoreChecksums
	c := findCheck(inv, model.CheckCoreChecksums)
	if x == nil {
		return []string{"No comparison (" + deref(c.Reason) + ")."}
	}
	lines := []string{fmt.Sprintf("WordPress %s. Compared %s of %s listed files. Different: %s. Missing: %s. Too large: %s. Not read: %s.",
		x.Version, FormatInt(x.Compared), FormatInt(x.Files), FormatInt(x.Different), FormatInt(x.Missing), FormatInt(x.TooLarge), FormatInt(x.NotRead))}
	if x.Reason != nil && deref(c.Reason) != *x.Reason {
		lines = append(lines, ReasonText(*x.Reason))
	}
	show := func(paths []string, what string) {
		shown := min(len(paths), policy.MaxChecksumPaths)
		for _, p := range paths[:shown] {
			lines = append(lines, p+what)
		}
		if n := len(paths) - shown; n > 0 {
			lines = append(lines, "("+FormatInt(n)+" more not shown)")
		}
	}
	show(x.DifferentPaths, " differs from the checksum in the supplied file.")
	show(x.MissingPaths, " is missing.")
	show(x.TooLargePaths, " exceeds the per-file size limit.")
	show(x.NotReadPaths, " was not read before the byte or time limit.")
	show(x.NotComparedPaths, " was not compared (outside the read rules).")
	if n := x.NotCompared - len(x.NotComparedPaths); n > 0 {
		lines = append(lines, plural(n, "listed file was not compared", "listed files were not compared")+": themes, plugins and other files FleetRune does not read.")
	}
	if x.Changes() > 0 {
		lines = append(lines, "Compare with a clean copy of the same version and locale. If needed, reinstall core and scan again.")
	}
	return lines
}
