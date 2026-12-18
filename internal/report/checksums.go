package report

import (
	"fmt"

	"github.com/fleetrune/fleetrune/internal/model"
)

func showChecksums(inv *model.Inventory) bool {
	return inv.ChecksumsRequested()
}

func checksumLines(inv *model.Inventory) []string {
	x := inv.CoreChecksums
	c := findCheck(inv, model.CheckCoreChecksums)
	if x == nil {
		return []string{"Skipped (" + deref(c.Reason) + "). " + CheckText(*c)}
	}
	lines := []string{fmt.Sprintf("WordPress %s. Compared %s of %s listed files. Different: %s. Missing: %s. Too large: %s. Outside the read rules: %s.",
		x.Version, FormatInt(x.Compared), FormatInt(x.Files), FormatInt(x.Different), FormatInt(x.Missing), FormatInt(x.TooLarge), FormatInt(x.NotCompared))}
	if x.Reason != nil {
		lines = append(lines, "wp-includes/version.php differs from the supplied file; either the file is for another release or locale, or version.php was changed. The other files were not checked.")
	}
	if n := x.Files - x.Compared - x.Missing - x.NotCompared - x.TooLarge; n > 0 && x.Reason == nil {
		lines = append(lines, plural(n, "more file could not be checked", "more files could not be checked")+".")
	}
	show := func(paths []string, n int, what string) {
		for _, p := range paths {
			lines = append(lines, p+what)
		}
		if n > len(paths) {
			lines = append(lines, FormatInt(n-len(paths))+" more not shown.")
		}
	}
	if x.Reason == nil {
		show(x.DifferentPaths, x.Different, " differs from the checksum in the supplied file.")
	}
	show(x.TooLargePaths, x.TooLarge, " exceeds the size or remaining byte limit.")
	show(x.NotComparedPaths, x.NotCompared, " was not compared (outside the read rules).")
	show(x.MissingPaths, x.Missing, " is missing.")
	if x.Different+x.Missing > 0 {
		lines = append(lines, "Compare with a clean copy of the same version and locale. If needed, reinstall core and scan again.")
	}
	return lines
}
