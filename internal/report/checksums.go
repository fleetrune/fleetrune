package report

import (
	"fmt"
	"slices"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

func checksumLines(inv *model.Inventory) []string {
	x := inv.CoreChecksums
	c := findCheck(inv, model.CheckCoreChecksums)
	lines := []string{fmt.Sprintf("Checksums for WordPress %s (%s). Compared %s of %s listed core files. "+
		"Different: %s. Missing: %s. Unchecked: %s.", x.Version, c.Status,
		FormatInt(x.Compared), FormatInt(x.Files), FormatInt(x.Different),
		FormatInt(x.Missing), FormatInt(x.Files-x.Compared-x.Missing))}
	show := func(paths []string, n int, what string) {
		paths = slices.Clone(paths)
		slices.SortFunc(paths, textfmt.NaturalCompare)
		for _, p := range paths {
			lines = append(lines, p+what)
		}
		if n > len(paths) {
			lines = append(lines, FormatInt(n-len(paths))+" more not shown.")
		}
	}
	show(x.DifferentPaths, x.Different, " differs from the published checksum.")
	show(x.MissingPaths, x.Missing, " is missing.")
	if x.Different+x.Missing > 0 {
		lines = append(lines, "Compare with a clean copy of the same version and locale. If needed, reinstall core and scan again.")
	}
	return lines
}
