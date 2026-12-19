package fleet

import (
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// What only inventories of format 1.1 have, and how the views go on without it.

// packageSite has one package in the versions given, "runtime" and "development"
// of composer.lock, "" for none. Those in unsure could not be compared, and
// those in found have a finding.
func packageSite(at, runtime, dev string, unsure, found []string) *model.Inventory {
	i := scanOf("acme", at)
	i.Composer, i.ComposerAdvisories = []model.ComposerPackage{}, composerMeta(at)
	i.Checks[3] = ok(model.CheckComposer)
	if dev != "" {
		i.Composer = append(i.Composer, cp("twig/twig", dev, model.ComposerDevelopment))
	}
	if runtime != "" {
		i.Composer = append(i.Composer, cp("twig/twig", runtime, model.ComposerRuntime))
	}
	group := func(v string) string {
		if v == runtime {
			return model.ComposerRuntime
		}
		return model.ComposerDevelopment
	}
	for _, v := range found {
		i.Findings = append(i.Findings, twigHigh(v, group(v)))
	}
	for _, v := range unsure {
		i.ComposerAdvisories.Undetermined = append(i.ComposerAdvisories.Undetermined,
			model.ComponentRef{ComponentType: TypeComposer, Slug: "twig/twig", InstalledVersion: ptr(v), ComposerGroup: ptr(group(v))})
		i.Status, i.Checks[4] = model.StatusPartial, chk(model.CheckAdvisories, model.CheckPartial, model.ReasonUndetermined)
	}
	i.Extend()
	return i
}

func valid(t *testing.T, invs ...*model.Inventory) {
	t.Helper()
	for _, i := range invs {
		if err := report.Validate(i); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFindPackageVersions: a package that could not be compared in one version
// says nothing about the other one, whatever group the report names.
func TestFindPackageVersions(t *testing.T) {
	for name, tc := range map[string]struct {
		inv  *model.Inventory
		want map[string]string // by group: the findings, or "?" for not checked
	}{
		"dev on a branch": {packageSite(newScan, "3.14.0", "dev-main", []string{"dev-main"}, []string{"3.14.0"}), map[string]string{"runtime": "1", "development": "?"}},
		"both the same":   {packageSite(newScan, "dev-main", "dev-main", []string{"dev-main"}, nil), map[string]string{"runtime": "?", "development": "?"}},
		"runtime":         {packageSite(newScan, "dev-main", "3.14.1", []string{"dev-main"}, nil), map[string]string{"runtime": "?", "development": "0"}},
	} {
		valid(t, tc.inv)
		for _, versioned := range []bool{true, false} {
			if !versioned { // an entry without a version is about every one
				tc.inv.ComposerAdvisories.Undetermined[0].InstalledVersion = nil
				tc.want = map[string]string{"runtime": "?", "development": "?"}
			}
			hits := Search(sites(tc.inv), Query{Type: TypeComposer, Slug: "twig/twig"}).Hits
			if len(hits) != 2 {
				t.Fatalf("%s: %d hits", name, len(hits))
			}
			for _, h := range hits {
				got := "?"
				if !h.Undetermined {
					got = optInt(h.Findings)
				}
				if got != tc.want[h.Kind] {
					t.Errorf("%s, version in the entry %v: %s has %q, want %q", name, versioned, h.Kind, got, tc.want[h.Kind])
				}
			}
		}
	}
}

// TestDiffPackageStillUnsure: a version that could not be compared before either
// keeps no finding of another version open, as long as both lists show that
// nothing else went there.
func TestDiffPackageStillUnsure(t *testing.T) {
	old := func() *model.Inventory {
		return packageSite(oldScan, "3.14.0", "dev-main", []string{"dev-main"}, []string{"3.14.0"})
	}
	main := []string{"dev-main"}
	for _, tc := range []struct {
		name     string
		before   *model.Inventory
		after    *model.Inventory
		resolved bool
	}{
		{"updated", old(), packageSite(newScan, "3.14.1", "dev-main", main, nil), true},
		{"removed", old(), packageSite(newScan, "", "dev-main", main, nil), true},
		{"went to the same branch", old(), packageSite(newScan, "dev-main", "dev-main", main, nil), false},
		{"went to the branch, the other one is gone", old(), packageSite(newScan, "dev-main", "", main, nil), false},
		{"went to another branch", old(), packageSite(newScan, "dev-next", "dev-main", []string{"dev-main", "dev-next"}, nil), false},
		{"the other one is on a new branch", old(), packageSite(newScan, "3.14.1", "dev-next", []string{"dev-next"}, nil), false},
		{"was compared before", packageSite(oldScan, "3.14.0", "dev-main", nil, []string{"3.14.0"}), packageSite(newScan, "3.14.1", "dev-main", main, nil), false},
		{"the same version is unsure now", packageSite(oldScan, "3.14.0", "", []string{"3.14.0"}, []string{"3.14.0"}), packageSite(newScan, "3.14.0", "", []string{"3.14.0"}, nil), false},
	} {
		valid(t, tc.before, tc.after)
		check := func(name string, resolved bool) {
			t.Helper()
			d := DiffSites(sites(tc.before)[0], sites(tc.after)[0], false)
			if s := d.Sites[0]; (len(s.Resolved) == 1) != resolved || len(s.Resolved)+s.Unsure != 1 {
				t.Errorf("%s: %d resolved, %d unsure", name, len(s.Resolved), s.Unsure)
			}
		}
		check(tc.name, tc.resolved)
		// Any doubt keeps it open.
		for what, change := range map[string]func() func(){
			"list of now incomplete": func() func() {
				c := tc.after.Checks[3]
				tc.after.Checks[3] = chk(model.CheckComposer, model.CheckPartial, model.ReasonMalformed)
				return func() { tc.after.Checks[3] = c }
			},
			"list of before incomplete": func() func() {
				c := tc.before.Checks[3]
				tc.before.Checks[3] = chk(model.CheckComposer, model.CheckPartial, model.ReasonMalformed)
				return func() { tc.before.Checks[3] = c }
			},
			"no version in the entry of now": func() func() {
				u := &tc.after.ComposerAdvisories.Undetermined[0]
				v := u.InstalledVersion
				u.InstalledVersion = nil
				return func() { u.InstalledVersion = v }
			},
			"no version in the entry of before": func() func() {
				if len(tc.before.ComposerAdvisories.Undetermined) == 0 {
					return func() {}
				}
				u := &tc.before.ComposerAdvisories.Undetermined[0]
				v := u.InstalledVersion
				u.InstalledVersion = nil
				return func() { u.InstalledVersion = v }
			},
		} {
			undo := change()
			check(tc.name+", "+what, false)
			undo()
		}
	}
}

// TestPackageGaps: less is checked when more entries of a package cannot be
// compared than before, not when its branch or group changes.
func TestPackageGaps(t *testing.T) {
	main := []string{"dev-main"}
	for _, tc := range []struct {
		name          string
		before, after *model.Inventory
		want          string
	}{
		{"same", packageSite(oldScan, "3.14.1", "dev-main", main, nil), packageSite(newScan, "3.14.1", "dev-main", main, nil), ""},
		{"another branch", packageSite(oldScan, "dev-main", "", main, nil), packageSite(newScan, "dev-next", "", []string{"dev-next"}, nil), ""},
		{"another group", packageSite(oldScan, "", "dev-main", main, nil), packageSite(newScan, "dev-main", "", main, nil), ""},
		{"a second one", packageSite(oldScan, "3.14.1", "dev-main", main, nil), packageSite(newScan, "dev-next", "dev-main", []string{"dev-main", "dev-next"}, nil), "dev-next"},
		{"two, one on another branch", packageSite(oldScan, "dev-main", "dev-next", []string{"dev-main", "dev-next"}, nil), packageSite(newScan, "dev-main", "dev-last", []string{"dev-last", "dev-main"}, nil), ""},
		{"a second one, same branch", packageSite(oldScan, "3.14.1", "dev-main", main, nil), packageSite(newScan, "dev-main", "dev-main", main, nil), "dev-main"},
	} {
		valid(t, tc.before, tc.after)
		s := DiffSites(sites(tc.before)[0], sites(tc.after)[0], false).Sites[0]
		if (s.PartialCauseNew == "") != (tc.want == "") || !strings.Contains(s.PartialCauseNew, tc.want) || tc.want == "dev-next" && strings.Contains(s.PartialCauseNew, "dev-main") {
			t.Errorf("%s: %q, want %q", tc.name, s.PartialCauseNew, tc.want)
		}
	}
}

// updateSite has findings of one plugin in version 1.0 with these fixes.
// extended says whether the file is of format 1.1, with to as the confirmed version.
func updateSite(label string, extended bool, to string, fixes ...string) *model.Inventory {
	i := scanOf(label, newScan)
	i.Plugins = []model.Plugin{pl("shop", "1.0")}
	for n, v := range fixes {
		f := fd("plugin", "shop", "1.0", "wf-shop-"+string(rune('a'+n)), "high", v, "", "Shop")
		if to != "" && v != "" {
			f.UpdateTo = &to
		}
		i.Findings = append(i.Findings, f)
	}
	if extended {
		i.Extend()
	}
	return i
}

// branchFix makes the fix of the last finding one for its branch only.
func branchFix(i *model.Inventory) *model.Inventory {
	i.Findings[len(i.Findings)-1].FixedVersionBranchDependent = true
	return i
}

// TestUpdateTo: a version is named without "at least" only when every site of
// the component has it as the one that clears its findings.
func TestUpdateTo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sites   []*model.Inventory
		summary string // the cell of the component
		blocks  []string
		lacks   []string
	}{
		{"1.1", []*model.Inventory{updateSite("a", true, "1.5", "1.2", "1.5")}, "1.5",
			[]string{"fixed in 1.2", "update to 1.5, which also clears"}, []string{"at least"}},
		{"1.1 with one finding", []*model.Inventory{updateSite("a", true, "1.5", "1.5")}, "1.5", []string{"fixed in 1.5"}, []string{"at least", "update to"}},
		{"1.1, not confirmed", []*model.Inventory{updateSite("a", true, "", "1.2", "1.5")}, "at least 1.5", []string{"update to at least 1.5"}, nil},
		{"1.1, one finding, not confirmed", []*model.Inventory{updateSite("a", true, "", "1.5")}, "at least 1.5", []string{"update to at least 1.5"}, nil},
		{"1.0", []*model.Inventory{updateSite("a", false, "", "1.2", "1.5")}, "at least 1.5", []string{"update to at least 1.5"}, nil},
		{"1.0 with one finding", []*model.Inventory{updateSite("a", false, "", "1.5")}, "at least 1.5", []string{"fixed in 1.5"}, []string{"update to"}},
		{"both formats", []*model.Inventory{updateSite("a", true, "1.5", "1.2", "1.5"), updateSite("b", false, "", "1.2", "1.5")}, "at least 1.5",
			[]string{"update to at least 1.5"}, []string{"which also clears"}},
		{"more findings on one site", []*model.Inventory{updateSite("a", false, "", "1.5"), updateSite("b", false, "", "1.5", "1.2")}, "at least 1.5",
			[]string{"2 sites: a 1.0, b 1.0", "update to at least 1.5"}, nil},
		{"one fix on a branch only", []*model.Inventory{branchFix(updateSite("a", false, "", "1.5", "1.5"))}, "at least 1.5", []string{"update to at least 1.5"}, nil},
		{"another version on another site", []*model.Inventory{updateSite("a", true, "1.5", "1.2", "1.5"), updateSite("b", true, "1.7", "1.2", "1.7")}, "at least 1.7",
			[]string{"update to at least 1.7"}, []string{"which also clears"}},
		{"some without a fix", []*model.Inventory{updateSite("a", true, "1.5", "1.5", "")}, "1.5 (some unfixed)", []string{"fixed in 1.5", "no fix listed"}, []string{"at least"}},
		{"none with a fix", []*model.Inventory{updateSite("a", true, "", "")}, "no fix listed", []string{"no fix listed"}, []string{"at least", "update to"}},
	} {
		valid(t, tc.sites...)
		ss := sites(tc.sites...)
		sum := Summary(ss, testNow)
		if got := updateText(sum.TopComponents[0]); got != tc.summary {
			t.Errorf("%s: summary has %q, want %q", tc.name, got, tc.summary)
		}
		if sure := sum.TopComponents[0].UpdateTo; (sure != nil) != (!strings.Contains(tc.summary, "at least") && tc.summary != "no fix listed") {
			t.Errorf("%s: update_to = %v", tc.name, optStr(sure))
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			if got := flat(rendered(t, sum, f)); !strings.Contains(got, tc.summary) || strings.Contains(got, `"At least" means`) != strings.Contains(tc.summary, "at least") {
				t.Errorf("%s: %s lacks %q or its note: %s", tc.name, f, tc.summary, got)
			}
		}
		empty := []*model.Inventory{}
		for _, i := range tc.sites {
			b := scanOf(*i.Label, oldScan)
			b.Plugins = i.Plugins
			empty = append(empty, b)
		}
		// Also with a filter that hides the other findings, and as new findings.
		for view, v := range map[string]any{"findings": Findings(ss, ""), "diff": DiffFleets(sites(empty...), ss, false, nil)} {
			got := flat(rendered(t, v, FormatText))
			for _, want := range tc.blocks {
				if !strings.Contains(got, want) {
					t.Errorf("%s, %s: lacks %q: %s", tc.name, view, want, got)
				}
			}
			for _, not := range tc.lacks {
				if strings.Contains(got, not) {
					t.Errorf("%s, %s: has %q: %s", tc.name, view, not, got)
				}
			}
		}
	}

	// An update that leaves findings without a fix says so, also when a filter hides
	// them. An accepted one is not counted.
	left := func(label string, fixes ...string) *model.Inventory {
		i := updateSite(label, true, "1.5", append([]string{"1.2", "1.5"}, fixes...)...)
		for n := range i.Findings[2:] {
			i.Findings[2+n].Severity = model.SeverityLow
		}
		return i
	}
	accepted := left("a", "")
	accepted.Findings[2].Accepted = &model.Acceptance{Reason: "Reviewed", Expires: "2027-01-01"}
	for _, c := range []struct {
		name, line, cell string
		ss               []*model.Inventory
	}{
		{"one", "that have a fix; 1 without a fix remains Shop", "| 1.2 | 1.5 (1 unfixed) |", []*model.Inventory{left("a", "")}},
		{"two", "that have a fix; 2 without a fix remain Shop", "| 1.2 | 1.5 (2 unfixed) |", []*model.Inventory{left("a", "", "")}},
		{"sites differ", "that have a fix; some without a fix remain Shop", "| 1.2 | 1.5 |", []*model.Inventory{left("a", ""), left("b")}},
		{"accepted", "that have a fix Shop", "| 1.2 | 1.5 |", []*model.Inventory{accepted}},
	} {
		v := Findings(sites(c.ss...), "high")
		if got := flat(rendered(t, v, FormatText)); !strings.Contains(got, c.line) {
			t.Errorf("%s: lacks %q: %s", c.name, c.line, got)
		}
		if got := strings.ReplaceAll(rendered(t, v, FormatMarkdown), `\`, ""); !strings.Contains(got, c.cell) {
			t.Errorf("%s: lacks %q:\n%s", c.name, c.cell, got)
		}
	}

	// A finding that the filter hides still counts for the version.
	a := updateSite("a", false, "", "1.2", "1.5")
	a.Findings[1].Severity = model.SeverityLow
	if got := flat(rendered(t, Findings(sites(a), "high"), FormatText)); !strings.Contains(got, "update to at least 1.5") {
		t.Errorf("a hidden finding: %s", got)
	}
	// One site of two has another finding, so both blocks say it.
	two := sites(updateSite("a", false, "", "1.5"), updateSite("b", false, "", "1.5", "1.2"))
	if got := flat(rendered(t, Findings(two, ""), FormatText)); strings.Count(got, "update to at least 1.5") != 2 {
		t.Errorf("more findings on one site: %s", got)
	}
	// The table of Markdown has a row for each site, so it needs no common version.
	md := rendered(t, Findings(sites(updateSite("a", true, "1.5", "1.2", "1.5"), updateSite("b", false, "", "1.2")), ""), FormatMarkdown)
	for _, want := range []string{"| Update to |", "| 1.2 | 1.5 |", "| 1.5 | 1.5 |", "| 1.2 | at least 1.2 |"} {
		if !strings.Contains(strings.ReplaceAll(md, `\`, ""), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

// TestUpdateToMalicious: malware gets no version, whatever the file says.
func TestUpdateToMalicious(t *testing.T) {
	i := bedrock("bedrock", newScan)
	for _, f := range []Format{FormatText, FormatMarkdown} {
		got := flat(rendered(t, Findings(sites(i), ""), f))
		if !strings.Contains(got, report.MaliciousAdvice) || strings.Contains(got, "update to at least 5") {
			t.Errorf("%s: %s", f, got)
		}
	}
}

// csvOf returns a view as CSV, by row and column name.
func csvOf(t *testing.T, v any) (header []string, rows []map[string]string) {
	t.Helper()
	all, err := csv.NewReader(strings.NewReader(rendered(t, v, FormatCSV))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all[1:] {
		m := map[string]string{}
		for i, c := range r {
			m[all[0][i]] = c
		}
		rows = append(rows, m)
	}
	return all[0], rows
}

// TestCSVFields11: the fields of format 1.1 are in the CSV, before the
// attribution, and empty for a file of format 1.0.
func TestCSVFields11(t *testing.T) {
	a, old := updateSite("a", true, "1.5", "1.5"), updateSite("b", false, "", "1.5")
	a.AcceptedFile = true
	a.Findings[0].Accepted = &model.Acceptance{Reason: "Reviewed.", Expires: "2027-01-31", AcceptExploited: true}
	pkg := cfd("acme/shop", "1.0", model.ComposerRuntime, "GHSA-shop", "critical", "1.5", "", "Shop")
	a.Findings[0].AlsoReported = []model.OtherReport{also(pkg)}
	a.Findings[0].Severity, a.Findings[0].SeveritySource = "critical", ptr("osv-packagist")
	a.Composer, a.ComposerAdvisories = []model.ComposerPackage{cp("acme/shop", "1.0", model.ComposerRuntime)}, composerMeta(newScan)
	a.Checks[3] = ok(model.CheckComposer)
	a.Extend()
	valid(t, a, old)
	gone := func(label string) *model.Inventory {
		i := scanOf(label, oldScan)
		i.Plugins = []model.Plugin{pl("shop", "1.0")}
		return i
	}
	for name, v := range map[string]any{
		"findings": Findings(sites(a, old), ""),
		"folders":  DiffFleets(sites(gone("a"), gone("b")), sites(a, old), false, nil),
		"files":    Diff(sites(gone("a"))[0], sites(a)[0]),
	} {
		header, rows := csvOf(t, v)
		if got := strings.Join(header[len(header)-4:], " "); got != "update_to severity_source accept_exploited attribution" {
			t.Errorf("%s: the last columns are %s", name, got)
		}
		n := 0
		for _, r := range rows {
			if r["slug"] != "shop" {
				continue
			}
			n++
			got := r["update_to"] + "," + r["severity_source"] + "," + r["accept_exploited"]
			want := "1.5,osv-packagist,true"
			if r["site"] == "b" {
				want = ",,"
			}
			if got != want {
				t.Errorf("%s: %s, want %s", name, got, want)
			}
		}
		if n == 0 {
			t.Errorf("%s: no row", name)
		}
	}
}

// lockSite is a site whose composer.lock names these plugins.
func lockSite(label, at string, extended bool, names ...string) *model.Inventory {
	i := scanOf(label, at)
	i.Plugins = []model.Plugin{pl("akismet", "5.3")}
	i.Composer, i.ComposerAdvisories = []model.ComposerPackage{}, nil
	for _, n := range append([]string{"akismet"}, names...) {
		i.Composer = append(i.Composer, cp("wpackagist-plugin/"+n, "1.0", model.ComposerRuntime))
	}
	i.Checks[3] = ok(model.CheckComposer)
	if extended {
		i.ComposerAdvisories = composerMeta(at)
		i.Extend()
	}
	return i
}

// numberOnly is a copy whose list of packages was left out.
func numberOnly(i *model.Inventory) *model.Inventory {
	i.Composer, i.ComposerAdvisories = nil, nil
	i.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotEnabled)
	return i
}

const notFoundText = "composer.lock names plugins or themes that were not found, so not checked"

// TestMissingSoftwareNamed: the summary and the findings name the site, in every
// format, and no empty list looks like an answer for it.
func TestMissingSoftwareNamed(t *testing.T) {
	a, b, clean := lockSite("acme", newScan, true, "seo", "shop"), lockSite("bakery", newScan, false, "shop"), lockSite("clean", newScan, true)
	valid(t, a, b, clean)
	ss := sites(a, b, clean, numberOnly(lockSite("copy", newScan, true, "shop")))
	sum := Summary(ss, testNow)
	for _, f := range []Format{FormatText, FormatMarkdown} {
		if got := strings.ReplaceAll(flat(rendered(t, sum, f)), `\`, ""); !strings.Contains(got, notFoundText+": acme (2), bakery (1), copy (1).") {
			t.Errorf("summary, %s: %s", f, got)
		}
	}
	_, rows := csvOf(t, sum)
	for _, r := range rows {
		if want := map[string]string{"acme": "2", "bakery": "1", "copy": "1", "clean": "0"}[r["site"]]; r["missing_software"] != want {
			t.Errorf("summary, csv: %s has %q, want %q", r["site"], r["missing_software"], want)
		}
	}
	l := Findings(ss, "")
	for _, f := range []Format{FormatText, FormatMarkdown} {
		got := strings.ReplaceAll(flat(rendered(t, l, f)), `\`, "")
		for _, want := range []string{"(3 of them only partly)", notFoundText + " (wpackagist-plugin/seo, wpackagist-plugin/shop): acme.", notFoundText + " (wpackagist-plugin/shop): bakery.", notFoundText + " (1 plugin or theme): copy."} {
			if !strings.Contains(got, want) {
				t.Errorf("findings, %s: lacks %q: %s", f, want, got)
			}
		}
	}
	for _, failOn := range []bool{true, false} {
		if ms := Messages(l, failOn); !slices.ContainsFunc(ms, func(m Message) bool { return m.Warning && strings.Contains(m.Text, notFoundText) }) {
			t.Errorf("stderr, fail-on %v: %v", failOn, ms)
		}
	}
	// Nothing was compared there, which is said already.
	none := lockSite("none", newScan, false, "shop")
	none.Advisories, none.Findings = nil, nil
	none.Checks[4] = chk(model.CheckAdvisories, model.CheckSkipped, model.ReasonNoDataset)
	for _, v := range []any{Summary(sites(none), testNow), Findings(sites(none), "")} {
		if got := rendered(t, v, FormatText); strings.Contains(flat(got), notFoundText) {
			t.Errorf("not checked at all:\n%s", got)
		}
	}
	packages := lockSite("packages", newScan, true, "shop")
	packages.Advisories = nil
	if hasMissing(packages) {
		t.Error("only packages were checked, which is said already")
	}
	// Unknown is not 0. A plugin that is missing is so whether or not the
	// themes were read.
	noPlugins, noThemes := func(i *model.Inventory) { i.Plugins = nil }, func(i *model.Inventory) { i.Themes = nil }
	for _, tc := range []struct {
		drop  func(*model.Inventory)
		names []string
		want  int
	}{{noPlugins, []string{"shop"}, -1}, {noThemes, nil, -1}, {noThemes, []string{"shop"}, 1}} {
		for _, extended := range []bool{false, true} {
			i := lockSite("unread", newScan, extended, tc.names...)
			tc.drop(i)
			i.MissingSoftware = nil
			if got := missingSoftware(i); (got == nil) != (tc.want < 0) || got != nil && *got != tc.want {
				t.Errorf("a list that was not read, %v: %v, want %d", tc.names, got, tc.want)
			}
		}
	}
	plain := scanOf("plain", newScan)
	if got := Summary(sites(plain), testNow).Sites[0].MissingSoftware; got != nil {
		t.Errorf("without a list of packages: %d", *got)
	}
}

// TestMissingSoftwareDiff: what is new is said and fails a job, what was so
// before is not.
func TestMissingSoftwareDiff(t *testing.T) {
	unread := lockSite("acme", oldScan, true, "shop")
	unread.Composer, unread.ComposerAdvisories, unread.MissingSoftware = nil, nil, nil
	for _, tc := range []struct {
		name          string
		before, after *model.Inventory
		isNew, known  bool
		cause         string
	}{
		{"none", lockSite("acme", oldScan, true), lockSite("acme", newScan, true), false, false, ""},
		{"new", lockSite("acme", oldScan, true), lockSite("acme", newScan, true, "shop"), true, false, "(wpackagist-plugin/shop)"},
		{"as before", lockSite("acme", oldScan, true, "shop"), lockSite("acme", newScan, true, "shop"), false, true, "(wpackagist-plugin/shop)"},
		{"one more", lockSite("acme", oldScan, true, "shop"), lockSite("acme", newScan, true, "seo", "shop"), true, false, "(wpackagist-plugin/seo)"},
		{"another one", lockSite("acme", oldScan, true, "shop"), lockSite("acme", newScan, true, "seo"), true, false, "(wpackagist-plugin/seo)"},
		{"one less", lockSite("acme", oldScan, true, "seo", "shop"), lockSite("acme", newScan, true, "seo"), false, true, "(wpackagist-plugin/seo)"},
		{"found again", lockSite("acme", oldScan, true, "shop"), lockSite("acme", newScan, true), false, false, ""},
		{"1.0 before", lockSite("acme", oldScan, false, "shop"), lockSite("acme", newScan, true, "shop"), false, true, ""},
		{"1.0 before, new", lockSite("acme", oldScan, false), lockSite("acme", newScan, true, "shop"), true, false, ""},
		{"numbers, as before", numberOnly(lockSite("acme", oldScan, true, "shop")), numberOnly(lockSite("acme", newScan, true, "shop")), false, true, "(1 plugin or theme)"},
		{"numbers, one more", numberOnly(lockSite("acme", oldScan, true, "shop")), numberOnly(lockSite("acme", newScan, true, "seo", "shop")), true, false, "(2 plugins or themes)"},
		{"a number before", numberOnly(lockSite("acme", oldScan, true, "shop")), lockSite("acme", newScan, true, "shop"), false, true, ""},
		{"not known before", unread, lockSite("acme", newScan, true, "shop"), true, false, ""},
	} {
		d := DiffFleets(sites(tc.before), sites(tc.after), false, nil)
		s := d.Sites[0]
		if got := slices.Contains(s.ProblemsNew, ProblemMissingSoftware); got != tc.isNew {
			t.Errorf("%s: new = %v", tc.name, got)
		}
		if got := slices.Contains(s.Problems, ProblemMissingSoftware); got != (tc.isNew || tc.known) {
			t.Errorf("%s: a problem = %v", tc.name, got)
		}
		if (d.Totals.CheckedLess == 1) != tc.isNew {
			t.Errorf("%s: %d sites checked less", tc.name, d.Totals.CheckedLess)
		}
		if got := flat(rendered(t, d, FormatText)); !strings.Contains(got, tc.cause) || strings.Contains(got, notFoundText) != (tc.isNew || tc.known) {
			t.Errorf("%s: %s", tc.name, got)
		}
		if got := rendered(t, d.Filter("", true), FormatText); strings.HasPrefix(got, "Nothing new") == tc.isNew || strings.Contains(flat(got), notFoundText) != tc.isNew {
			t.Errorf("%s, --new-only: %s", tc.name, got)
		}
		one := Diff(sites(tc.before)[0], sites(tc.after)[0])
		if got := strings.Contains(strings.Join(one.Notes, "\n"), notFoundText); got != (tc.isNew || tc.known) {
			t.Errorf("%s: two files: %v", tc.name, one.Notes)
		}
	}
	// A site without an old scan: all of it is new.
	d := DiffFleets(nil, sites(lockSite("acme", newScan, true, "shop")), false, nil)
	if !slices.Contains(d.Sites[0].ProblemsNew, ProblemMissingSoftware) || !strings.Contains(flat(rendered(t, d, FormatText)), notFoundText+" (wpackagist-plugin/shop): acme.") {
		t.Errorf("a new site: %v", d.Sites[0].ProblemsNew)
	}
}

// TestMixedFormats: files of both formats in one folder, in every view and
// format, and what 1.0 does not have is null.
func TestMixedFormats(t *testing.T) {
	old, now := updateSite("a", false, "", "1.2", "1.5"), updateSite("b", true, "1.5", "1.2", "1.5")
	ss := sites(old, now)
	before := updateSite("a", false, "", "1.2")
	before.CollectedAt = oldScan
	for name, v := range map[string]any{
		"summary": Summary(ss, testNow), "find": Search(ss, Query{Type: TypeAny, Slug: "*"}), "components": Components(ss, false),
		"findings": Findings(ss, ""), "diff 1.0 to 1.1": Diff(sites(before)[0], sites(now)[0]), "diff 1.1 to 1.0": Diff(sites(now)[0], sites(old)[0]),
		"folders": DiffFleets(sites(before), ss, false, nil),
	} {
		for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
			if rendered(t, v, f) == "" {
				t.Errorf("%s, %s: empty", name, f)
			}
		}
	}
	var l struct {
		Findings []struct {
			Site     string  `json:"site"`
			UpdateTo *string `json:"update_to"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(rendered(t, Findings(ss, ""), FormatJSON)), &l); err != nil || len(l.Findings) != 4 {
		t.Fatalf("%v, %d findings", err, len(l.Findings))
	}
	for _, f := range l.Findings {
		if (f.UpdateTo != nil) != (f.Site == "b") {
			t.Errorf("%s: update_to = %v", f.Site, f.UpdateTo)
		}
	}
	// The same site in both formats: nothing is new only because of the format.
	again := updateSite("a", true, "1.5", "1.2", "1.5")
	if got := rendered(t, DiffFleets(sites(old), sites(again), false, nil), FormatText); got != "No changes (1 site compared).\n" {
		t.Errorf("1.0 to 1.1: %s", got)
	}
}

func TestSummaryRematch(t *testing.T) {
	m := scanOf("again", oldScan)
	m.Extend12()
	m.Rematched, m.MatchedAt, m.MatchedBy = true, newScan, "0.3.1-dev"
	s := Summary(sites(m, scanOf("scan", oldScan)), testNow)
	var data struct {
		Sites []map[string]any `json:"sites"`
	}
	if err := json.Unmarshal([]byte(rendered(t, s, FormatJSON)), &data); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(rendered(t, s, FormatCSV))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for i, site := range data.Sites {
		again := site["name"] == "again"
		var stamp any
		mark, at := "", ""
		if again {
			stamp, mark, at = newScan, "true", newScan
		}
		if when, ok := site["matched_at"]; !ok || when != stamp || site["rematched"] != again || site["collected_at"] != oldScan {
			t.Errorf("JSON: %v", site)
		}
		for field, want := range map[string]string{"rematched": mark, "matched_at": at, "collected_at": oldScan} {
			if col := slices.Index(rows[0], field); col < 0 || rows[i+1][col] != want {
				t.Errorf("CSV: %s, want %q: %v", field, want, rows[i+1])
			}
		}
	}
}
