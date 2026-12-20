package fleet

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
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
	for site := range l.manual {
		if _, ok := bySite[site]; !ok {
			bySite[site] = nil
		}
	}
	l.BySite = make([]SiteWork, 0, len(bySite))
	for site, fs := range bySite {
		var work report.WorkList
		work.AddSite("", l.sites[site], fs)
		work.AddManual("", l.manual[site])
		worst := report.CountFindings(fs).Worst()
		for _, c := range l.manual[site] {
			if model.SeverityRank(c.Severity) > model.SeverityRank(worst) {
				worst = c.Severity
			}
		}
		l.BySite = append(l.BySite, SiteWork{Site: site, Severity: worst, Exploited: len(report.WithExploited(fs)) > 0, Components: work.Components()})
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
	bySite := map[string][]model.Finding{}
	for _, f := range fs {
		bySite[f.Site] = append(bySite[f.Site], f.Finding)
	}
	var out []FleetFinding
	for site, findings := range bySite {
		for _, f := range names[site].Distinct(findings) {
			out = append(out, FleetFinding{Site: site, Finding: f})
		}
	}
	return out
}

// workSection holds one site or, without --by, the whole work list.
type workSection struct {
	heading string
	lines   []string
}

func (l FindingList) workSections() []workSection {
	if l.BySite == nil {
		if lines := l.workList(); len(lines) > 0 {
			return []workSection{{"Work list", lines}}
		}
		return nil
	}
	refs := map[string][]string{}
	seen := map[[2]string]bool{}
	for _, f := range l.Findings {
		k := [2]string{f.Site, f.AdvisoryID}
		if !seen[k] {
			refs[f.Site] = append(refs[f.Site], report.AdvisoryLabel(f.Finding))
			seen[k] = true
		}
	}
	var out []workSection
	for _, site := range l.BySite {
		section := workSection{heading: site.Site}
		for _, c := range site.Components {
			section.lines = append(section.lines, c.Line())
		}
		if !l.WorkOnly && l.Advisory == "" && len(refs[site.Site]) > 0 {
			section.lines = append(section.lines, "See "+strings.Join(refs[site.Site], ", "))
		}
		if len(section.lines) > 0 {
			out = append(out, section)
		}
	}
	return out
}

// Never put an unchecked site in a list that looks clear.
func (l FindingList) noFindings() string {
	if l.BySite == nil {
		return ""
	}
	has := map[string]bool{}
	for _, s := range l.BySite {
		has[s.Site] = true
	}
	var none, accepted []string
	for _, f := range l.Accepted {
		if !has[f.Site] {
			accepted = append(accepted, f.Site)
			has[f.Site] = true
		}
	}
	for site, inv := range l.sites {
		if has[site] || !checked(inv) || inv.Advisories == nil {
			continue
		}
		none = append(none, site)
	}
	slices.SortFunc(none, textfmt.NaturalCompare)
	var lines []string
	if len(none) > 0 {
		label := "No findings: "
		if l.Active != nil || l.Advisory != "" || l.MinSeverity != "" && l.MinSeverity != model.SeverityUnknown {
			label = "No matching findings: "
		}
		lines = append(lines, label+joinNames(none)+".")
	}
	if len(accepted) > 0 {
		lines = append(lines, "Only accepted findings: "+joinNames(accepted)+".")
	}
	return strings.Join(lines, " ")
}

// Each advisory gets one title and link. Keep different versions, fixes
// and warnings on their own lines, with the sites they apply to.
type advisoryDetail struct {
	first model.Finding
	lines []string
	sites map[string][]string
}

func (l FindingList) details(names map[string]report.ComponentNames) []*advisoryDetail {
	var out []*advisoryDetail
	type key struct{ id, title, reference, label string }
	index := map[key]*advisoryDetail{}
	for _, list := range [][]FleetFinding{l.Findings, l.Accepted} {
		for _, f := range list {
			k := key{f.AdvisoryID, f.Title, f.Reference, report.AdvisoryLabel(f.Finding)}
			d := index[k]
			if d == nil {
				d = &advisoryDetail{first: f.Finding, sites: map[string][]string{}}
				index[k] = d
				out = append(out, d)
			}
			line := names[f.Site].Finding(f.Finding) + " " + f.InstalledVersion + " · " + report.SeverityLabel(f.Severity)
			switch {
			case f.Malicious:
				line += " · " + report.MaliciousAdvice
			case f.FixedVersion == nil:
				line += " · no fix listed"
			default:
				line += " · fixed in " + report.FixedVersionText(f.Finding)
			}
			if f.target.tell {
				line += " · update to " + f.target.text()
			}
			if s := report.ExploitedText(f.Finding); s != "" {
				line += " · " + s
			}
			if f.Confidence == model.ConfidenceLow {
				line += " · low confidence, check the plugin's origin"
			}
			if a := f.Accepted; a != nil {
				line += " · accepted until " + a.Expires + ": " + report.ReasonOf(a)
			} else if s := acceptanceText(f.Finding); s != "" {
				line += " · acceptance " + s
			}
			for _, s := range report.RelatedText(f.Finding) {
				line += " · " + s
			}
			if d.sites[line] == nil {
				d.lines = append(d.lines, line)
			}
			d.sites[line] = append(d.sites[line], f.Site)
		}
	}
	return out
}

func (d advisoryDetail) heading() string {
	label := report.AdvisoryLabel(d.first)
	if id := report.AdvisoryIDNote(d.first); id != "" {
		label += " (" + id + ")"
	}
	return label + " — " + d.first.Title
}
