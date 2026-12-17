package fleet

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Results of FleetRune 0.2.0 and earlier miss findings (see report.MissedCore). The
// views name such sites, and a diff says why a site that did not change has new
// findings.

const textMissedBefore = "FleetRune 0.2.0 or earlier, which took versions such as 6.9 and 2.0 for older ones than 6.9.0 and 2.0.0 and missed vulnerabilities of them."

// missedBefore reports whether one of the new findings may be new only because the
// program of the old scan did not find it: the component has the same version as
// then, written in a way that matters.
func missedBefore(before, after *model.Inventory, found []model.Finding) bool {
	if !report.ReadsMore(before, after) {
		return false
	}
	old := items(before, false)
	return slices.ContainsFunc(found, func(f model.Finding) bool {
		if f.ComponentType == TypeComposer || !advisory.SpellingMatters(f.InstalledVersion) {
			return false
		}
		if f.ComponentType == model.ComponentCore {
			return deref(before.WordPress.Version) == f.InstalledVersion
		}
		for _, x := range old {
			if x.typ == f.ComponentType && strings.EqualFold(x.slug, f.Slug) && deref(x.version) == f.InstalledVersion {
				return true
			}
		}
		return false
	})
}

func (d DiffResult) missedBefore() bool { return missedBefore(d.before, d.after, d.New) }

// missedSites is the sentence of the summary about results that miss findings.
func missedSites(s FleetSummary) string {
	var names, causes, out []string
	for _, r := range s.Sites {
		if r.missed != "" {
			names, causes = append(names, r.Name), append(causes, r.missed)
		}
	}
	for _, x := range ByCause("Vulnerabilities can be missing here", names, causes) {
		out = append(out, x.Text+": "+someNames(x.Sites)+".")
	}
	return strings.Join(out, " ")
}

// CheckedPartly says in a few words why the result of a site that was checked is
// not the whole answer; "" when it is.
func CheckedPartly(inv *model.Inventory) string {
	var causes []string
	if inv.Status == model.StatusPartial {
		causes = append(causes, report.PartialCause(inv))
	}
	if s := report.MissedCore(inv); s != "" {
		causes = append(causes, s)
	}
	return strings.Join(causes, "; ")
}
