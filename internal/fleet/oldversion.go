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

const textOldProgram = "FleetRune 0.2.0 or earlier, or a build that does not say its version. Up to 0.2.0 FleetRune took versions such as 6.9, 2.0 and v2.1 for older ones than they are."

// oldProgramText ends the sentence "The old scan is from" when the program of the old
// scan can be the reason why a finding is new, or is gone; else it is "". The
// component then has the same version as before, written in a way that matters.
func oldProgramText(before, after *model.Inventory, found, resolved, missing []model.Finding) string {
	if before == nil || after == nil || !report.OtherProgram(before, after) {
		return ""
	}
	text := ""
	if slices.ContainsFunc(found, func(f model.Finding) bool {
		return f.ComponentType != TypeComposer && advisory.SpellingMatters(f.InstalledVersion) && sameVersionIn(before, f)
	}) {
		text += " It missed vulnerabilities of them, so findings shown as new may have been there before."
	}
	misread := func(f model.Finding) bool {
		wrong := advisory.Misread(f.InstalledVersion) || f.ComponentType == model.ComponentCore && advisory.SpellingMatters(f.InstalledVersion)
		return f.ComponentType != TypeComposer && wrong && sameVersionIn(after, f)
	}
	if slices.ContainsFunc(missing, misread) {
		text += " Some findings missing from the new data may have been wrong."
	} else if slices.ContainsFunc(resolved, misread) {
		text += " It reported some that these versions do not have, so findings shown as resolved may have been wrong."
	}
	if text == "" {
		return ""
	}
	return textOldProgram + text
}

// oldProgramNotices names the sites of d with such a text, grouped by text.
func (d FleetDiff) oldProgramNotices() []string {
	var out, texts []string
	sites := map[string][]string{}
	for _, s := range d.Sites {
		if s.State != StateCompared {
			continue
		}
		if text := oldProgramText(s.before, s.after, s.New, s.Resolved, s.NoLongerInData); text != "" {
			if sites[text] == nil {
				texts = append(texts, text)
			}
			sites[text] = append(sites[text], s.Site)
		}
	}
	for _, text := range texts {
		out = append(out, "The old scan is from "+text+" On: "+someNames(sites[text])+".")
	}
	return out
}

// newMeans says what can make a finding new in a comparison.
func (d FleetDiff) newMeans() string {
	if slices.ContainsFunc(d.Sites, func(s SiteDiff) bool { return s.SameCollection }) {
		return "New means absent from the earlier report. A rematch cannot show whether the site changed."
	}
	if slices.ContainsFunc(d.Sites, func(s SiteDiff) bool {
		return s.State == StateCompared && oldProgramText(s.before, s.after, s.New, nil, nil) != ""
	}) {
		return "New means not in the old scan: the site has changed, or the advisory data has, or FleetRune has."
	}
	return "New means new since the old scan: the site has changed, or the advisory data has."
}

// sameVersionIn reports whether inv has the component of f in the same version.
func sameVersionIn(inv *model.Inventory, f model.Finding) bool {
	if f.ComponentType == model.ComponentCore {
		return advisory.SameRelease(f.ComponentType, deref(inv.WordPress.Version), f.InstalledVersion)
	}
	for _, x := range items(inv, false) {
		if x.typ == f.ComponentType && strings.EqualFold(x.slug, f.Slug) && advisory.SameRelease(f.ComponentType, deref(x.version), f.InstalledVersion) {
			return true
		}
	}
	return false
}

// missedOf returns the sites whose result misses findings, with the cause.
func missedOf(sites []Site) []PartlyChecked {
	var out []PartlyChecked
	for _, s := range sites {
		if cause := report.MissedCore(s.Inv); cause != "" {
			out = append(out, PartlyChecked{s.Name, cause})
		}
	}
	return out
}

// missedText is the sentence about them; "" without one.
func missedText(missed []PartlyChecked, join func([]string) string) string {
	var names, causes, out []string
	for _, m := range missed {
		names, causes = append(names, m.Site), append(causes, m.Cause)
	}
	for _, x := range ByCause("Vulnerabilities can be missing here", names, causes) {
		out = append(out, x.Text+": "+join(x.Sites)+".")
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
