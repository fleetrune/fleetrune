package advisory

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// mergeWordPress joins only reports from different datasets. Index the
// earlier findings by exact installation and CVE. A later report goes to
// the first match, once, even when several CVEs agree. Keep it separate
// when the list is full.
func mergeWordPress(earlier, next []model.Finding) []model.Finding {
	type key struct {
		component updateKey
		cve       string
	}
	byCVE := map[key]*model.Finding{}
	for i := range earlier {
		f := &earlier[i]
		if f.ComponentType == model.ComponentComposer || f.Malicious {
			continue
		}
		for _, c := range cvesOf(f) {
			k := key{findingKey(f), c}
			if byCVE[k] == nil {
				byCVE[k] = f
			}
		}
	}
	out := next[:0]
	for i := range next {
		g := &next[i]
		if g.Malicious {
			out = append(out, *g)
			continue
		}
		var into *model.Finding
		for _, c := range cvesOf(g) {
			if f := byCVE[key{findingKey(g), c}]; f != nil && len(f.AlsoReported) < maxOtherReports {
				into = f
				break
			}
		}
		if into == nil {
			out = append(out, *g)
		} else {
			absorb(into, g)
		}
	}
	return out
}

// Composer can install WordPress plugins and themes, so the two datasets can
// each have a report about the same software: one about the plugin folder,
// one about the package. mergeReports makes them one finding, so that nobody
// counts or triages one vulnerability twice.
//
// Two reports are the same vulnerability when they share a CVE number and the
// package provides the plugin or theme (providesSoftware). The plugin's or
// theme's finding stays, because its version was read from the installed
// files, and the package's report moves into also_reported. The finding takes
// the higher severity of the two, so that --fail-on cannot miss it, and the
// package's fixed version when it has none itself.
//
// Without a common CVE number nothing proves that two reports mean the same
// flaw, so both stay. The package's finding then names the plugin or theme in
// installed_as, and reports say that the two are probably the same software. A
// malicious package is never merged: its advice, to remove it, differs.
func mergeReports(inv *model.Inventory, fs []model.Finding) []model.Finding {
	type part struct{ name, cve string }
	byCVE := map[part][]int{}
	for i := range fs {
		f := &fs[i]
		if f.ComponentType != model.ComponentPlugin && f.ComponentType != model.ComponentTheme {
			continue
		}
		for _, c := range cvesOf(f) {
			k := part{model.SoftwareSlug(f.ComponentType, f.Slug, f.EntryID), c}
			byCVE[k] = append(byCVE[k], i)
		}
	}
	software := model.InstalledSoftware(inv)
	out := fs[:0:0]
	merged := map[int]bool{}
	for i := range fs {
		f := &fs[i]
		if f.ComponentType != model.ComponentComposer {
			continue
		}
		vendor, name, _ := strings.Cut(model.LowerASCII(f.Slug), "/")
		if !f.Malicious {
			into := map[int]bool{}
			for _, c := range cvesOf(f) {
				for _, j := range byCVE[part{name, c}] {
					if !into[j] && providesType(vendor, fs[j].ComponentType) && len(fs[j].AlsoReported) < maxOtherReports {
						into[j] = true
						absorb(&fs[j], f)
					}
				}
			}
			if len(into) > 0 {
				merged[i] = true
				continue
			}
		}
		for _, ref := range software[name] {
			if providesType(vendor, ref.ComponentType) {
				r := ref
				f.InstalledAs = &r
				break
			}
		}
	}
	for i := range fs {
		if !merged[i] {
			out = append(out, fs[i])
		}
	}
	return out
}

// providesType reports whether packages of a vendor can be components of type
// typ. The WordPress Packagist mirror names the type in its vendor; any other
// vendor can publish both.
func providesType(vendor, typ string) bool {
	switch vendor {
	case "wpackagist-plugin":
		return typ == model.ComponentPlugin
	case "wpackagist-theme":
		return typ == model.ComponentTheme
	}
	return true
}

// cvesOf returns every CVE number of a finding.
func cvesOf(f *model.Finding) []string {
	if f.CVE == nil {
		return nil
	}
	return append([]string{*f.CVE}, f.OtherCVEs...)
}

// maxOtherReports bounds also_reported: a hostile dataset could hold thousands
// of records for one CVE number. Further reports stay findings of their own.
const maxOtherReports = policy.MaxOtherReports

// absorb adds another report of the same vulnerability.
func absorb(f, g *model.Finding) {
	f.AlsoReported = append(f.AlsoReported, model.OtherReport{
		ComponentType: g.ComponentType, Slug: g.Slug, ComposerGroup: g.ComposerGroup, InstalledVersion: g.InstalledVersion,
		AdvisoryID: g.AdvisoryID, Severity: g.Severity, CVSS: g.CVSS, FixedVersion: g.FixedVersion, Source: g.Source, Reference: g.Reference,
	})
	if model.SeverityRank(g.Severity) > model.SeverityRank(f.Severity) {
		f.Severity, f.CVSS = g.Severity, g.CVSS
		f.SeveritySource = nil
		if g.Source != f.Source {
			f.SeveritySource = model.Str(g.Source)
		}
	}
	if f.FixedVersion == nil && g.FixedVersion != nil && FixedAbove(f.ComponentType, f.InstalledVersion, []string{*g.FixedVersion}) != nil {
		f.FixedVersion, f.FixedVersionBranchDependent = g.FixedVersion, g.FixedVersionBranchDependent
	}
	have := cvesOf(f)
	for _, c := range cvesOf(g) {
		if !slices.Contains(have, c) && len(f.OtherCVEs) < MaxOtherCVEs {
			f.OtherCVEs = append(slices.Clone(f.OtherCVEs), c)
			have = append(have, c)
		}
	}
	slices.Sort(f.OtherCVEs)
}
