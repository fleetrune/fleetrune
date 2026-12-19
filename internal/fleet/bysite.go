package fleet

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

func matchesID(f model.Finding, id string) bool {
	if id == "" || f.AdvisoryID == id || strings.EqualFold(deref(f.CVE), id) {
		return true
	}
	for _, c := range f.OtherCVEs {
		if strings.EqualFold(c, id) {
			return true
		}
	}
	for _, r := range f.AlsoReported {
		if r.AdvisoryID == id {
			return true
		}
	}
	return false
}

// SiteWork covers the open findings shown on one site. Accepted findings
// stay in their own list and cannot raise the priority of a site.
type SiteWork struct {
	Site       string                 `json:"site"`
	Severity   string                 `json:"severity"`
	Exploited  bool                   `json:"known_exploited"`
	Components []report.ComponentWork `json:"components"`
}

func (l *FindingList) groupBySite(name nameCmp) {
	bySite := map[string][]model.Finding{}
	for _, f := range l.Findings {
		bySite[f.Site] = append(bySite[f.Site], f.Finding)
	}
	l.BySite = make([]SiteWork, 0, len(bySite))
	for site, fs := range bySite {
		var work report.WorkList
		work.AddSite("", l.sites[site], fs)
		l.BySite = append(l.BySite, SiteWork{Site: site, Severity: report.CountFindings(fs).Worst(), Exploited: len(report.WithExploited(fs)) > 0, Components: work.Components()})
	}
	slices.SortFunc(l.BySite, func(a, b SiteWork) int {
		if a.Exploited != b.Exploited {
			if a.Exploited {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)), name(a.Site, b.Site))
	})
	rank := map[string]int{}
	for i, s := range l.BySite {
		rank[s.Site] = i
	}
	slices.SortStableFunc(l.Findings, func(a, b FleetFinding) int { return cmp.Compare(rank[a.Site], rank[b.Site]) })
	slices.SortStableFunc(l.Accepted, func(a, b FleetFinding) int { return name(a.Site, b.Site) })
}

// distinct is for counts only. Keep the individual files in the details
// and in machine-readable output.
func distinct(fs []FleetFinding, names map[string]report.ComponentNames) []FleetFinding {
	seen := map[string]bool{}
	var out []FleetFinding
	for i, f := range fs {
		if id := names[f.Site].FolderAdvisory(f.Finding); id != "" {
			key := f.Site + "\x00" + id
			if seen[key] {
				if out == nil {
					out = slices.Clone(fs[:i])
				}
				continue
			}
			seen[key] = true
		}
		if out != nil {
			out = append(out, f)
		}
	}
	if out == nil {
		return fs
	}
	return out
}
