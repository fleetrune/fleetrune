package advisory

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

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
			k := part{softwareSlug(f.ComponentType, f.Slug, f.EntryID), c}
			byCVE[k] = append(byCVE[k], i)
		}
	}
	software := installedSoftware(inv)
	out := fs[:0:0]
	merged := map[int]bool{}
	for i := range fs {
		f := &fs[i]
		if f.ComponentType != model.ComponentComposer {
			continue
		}
		vendor, name, _ := strings.Cut(asciiLower(f.Slug), "/")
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

// softwareSlug is the name a package that provides the component has after its
// vendor: Composer installs a plugin or theme into a folder of that name.
func softwareSlug(typ, slug string, entry *string) string {
	if typ == model.ComponentPlugin && slug == "hello" && entry != nil && *entry == "hello.php" {
		return helloDollySlug
	}
	return matchSlug(typ, slug)
}

// installedSoftware lists the plugins and themes of inv by softwareSlug,
// plugins first, without entry IDs.
func installedSoftware(inv *model.Inventory) map[string][]model.ComponentRef {
	out := map[string][]model.ComponentRef{}
	add := func(typ, slug string, entry *string) {
		k := softwareSlug(typ, slug, entry)
		ref := model.ComponentRef{ComponentType: typ, Slug: slug}
		if !slices.Contains(out[k], ref) {
			out[k] = append(out[k], ref)
		}
	}
	for _, p := range inv.Plugins {
		add(model.ComponentPlugin, p.Slug, &p.EntryID)
	}
	for _, t := range inv.Themes {
		add(model.ComponentTheme, t.Slug, nil)
	}
	return out
}

// MissingSoftware returns the runtime packages of the WordPress Packagist mirror
// whose plugin or theme is not in inv. Their vendor says that they are one, and
// the advisories for plugins and themes are only compared with what was found in
// the folders. Development packages are often left out of a deployment.
func MissingSoftware(inv *model.Inventory) []model.ComposerPackage {
	software := installedSoftware(inv)
	var out []model.ComposerPackage
	for _, p := range inv.Composer {
		vendor, name, _ := strings.Cut(asciiLower(p.Name), "/")
		typ, listed := model.ComponentPlugin, inv.Plugins != nil
		switch vendor {
		case "wpackagist-plugin":
		case "wpackagist-theme":
			typ, listed = model.ComponentTheme, inv.Themes != nil
		default:
			continue
		}
		// Without a list the report already says that none was read.
		if listed && p.Group == model.ComposerRuntime &&
			!slices.ContainsFunc(software[name], func(r model.ComponentRef) bool { return r.ComponentType == typ }) {
			out = append(out, p)
		}
	}
	return out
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

// absorb adds the report g about a package to the finding f about the plugin
// or theme it provides.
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
	if f.FixedVersion == nil && g.FixedVersion != nil {
		if c, ok := CompareVersions(*g.FixedVersion, f.InstalledVersion); ok && c > 0 {
			f.FixedVersion, f.FixedVersionBranchDependent = g.FixedVersion, g.FixedVersionBranchDependent
		}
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
