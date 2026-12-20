package report

import (
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

func pendingChecks(refs []model.ComponentRef) []model.ComponentRef {
	var pending []model.ComponentRef
	for _, r := range refs {
		if !r.CheckedByHand {
			pending = append(pending, r)
		}
	}
	return pending
}

// uncheckedLines gives the ranges and all branch fixes. None of these
// records is a finding about the installed version.
func uncheckedLines(names ComponentNames, refs []model.ComponentRef) []string {
	var lines []string
	for _, r := range displayUndetermined(refs) {
		for _, d := range r.Details {
			var ranges []string
			for _, a := range d.Affected {
				var bounds []string
				if a.From != "" {
					bounds = append(bounds, pick(a.FromInclusive, "≥ ", "> ")+a.From)
				}
				if a.To != "" {
					bounds = append(bounds, pick(a.ToInclusive, "≤ ", "< ")+a.To)
				}
				if len(bounds) == 0 {
					bounds = append(bounds, "all versions")
				}
				ranges = append(ranges, strings.Join(bounds, " and "))
			}
			ranges = append(ranges, d.AffectedVersions...)
			if d.Incomplete {
				ranges = append(ranges, "other versions not specified")
			}
			line := names.undeterminedLabel(r) + ": " + d.AdvisoryID + " (" + d.Severity + "), affected: " + strings.Join(ranges, " or ")
			if len(d.FixedVersions) > 0 {
				line += ", fixed in " + strings.Join(d.FixedVersions, ", ")
			}
			lines = append(lines, line)
		}
	}
	return lines
}
