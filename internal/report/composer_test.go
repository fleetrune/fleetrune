package report

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// composerCases are changes to composerSite that make it invalid. Findings: 0
// the merged plugin, 1 the malicious package, 2 guzzle, 3 phpunit, 4 the
// package installed as a plugin.
func composerCases() []acceptanceCase {
	return []acceptanceCase{
		{"1.0", "", false, func(i *model.Inventory) { i.SchemaVersion = model.SchemaVersion }},
		{"no dataset for the package", "findings[1].component_type", true, func(i *model.Inventory) { i.ComposerAdvisories = nil }},
		{"no dataset for the plugin", "findings[0].component_type", true, func(i *model.Inventory) { i.Advisories = nil }},
		{"package not listed", "findings[2]", true, func(i *model.Inventory) { i.Findings[2].Slug = "acme/other" }},
		{"package version", "findings[2]", true, func(i *model.Inventory) { i.Findings[2].InstalledVersion = "7.4.3" }},
		{"package group differs", "findings[3]", true, func(i *model.Inventory) { i.Findings[3].ComposerGroup = ptr(model.ComposerRuntime) }},
		{"package name", "findings[2].slug", true, func(i *model.Inventory) { i.Findings[2].Slug = "guzzle" }},
		{"package with an entry", "findings[2].entry_id", true, func(i *model.Inventory) { i.Findings[2].EntryID = ptr("a/b.php") }},
		{"no group", "findings[2].composer_group", true, func(i *model.Inventory) { i.Findings[2].ComposerGroup = nil }},
		{"group of a plugin", "findings[0].composer_group", true, func(i *model.Inventory) { i.Findings[0].ComposerGroup = ptr(model.ComposerRuntime) }},
		{"group value", "findings[2].composer_group", false, func(i *model.Inventory) { i.Findings[2].ComposerGroup = ptr("test") }},
		{"other_cves null", "findings[2].other_cves", false, func(i *model.Inventory) { i.Findings[2].OtherCVEs = nil }},
		{"other_cves grammar", "findings[2].other_cves[0]", false, func(i *model.Inventory) { i.Findings[2].OtherCVEs = []string{"GHSA-x"} }},
		{"other_cves without cve", "findings[2].other_cves", true, func(i *model.Inventory) { i.Findings[2].CVE = nil }},
		{"too many other_cves", "findings[2].other_cves", false, func(i *model.Inventory) {
			for len(i.Findings[2].OtherCVEs) <= policy.MaxOtherCVEs {
				i.Findings[2].OtherCVEs = append(i.Findings[2].OtherCVEs, "CVE-2026-10003")
			}
		}},
		{"also_reported null", "findings[2].also_reported", false, func(i *model.Inventory) { i.Findings[2].AlsoReported = nil }},
		{"also_reported on a package", "findings[2].also_reported", true, func(i *model.Inventory) { i.Findings[2].AlsoReported = i.Findings[0].AlsoReported }},
		{"also_reported unknown package", "findings[0].also_reported[0]", true, func(i *model.Inventory) { i.Findings[0].AlsoReported[0].InstalledVersion = "1.0" }},
		{"also_reported type", "findings[0].also_reported[0]", false, func(i *model.Inventory) { i.Findings[0].AlsoReported[0].ComponentType = "plugin" }},
		{"also_reported group", "findings[0].also_reported[0]", false, func(i *model.Inventory) { i.Findings[0].AlsoReported[0].ComposerGroup = nil }},
		{"also_reported link", "findings[0].also_reported[0].reference", false, func(i *model.Inventory) { i.Findings[0].AlsoReported[0].Reference = "javascript:x" }},
		{"too many reports", "findings[0].also_reported", false, func(i *model.Inventory) {
			for len(i.Findings[0].AlsoReported) <= policy.MaxOtherReports {
				i.Findings[0].AlsoReported = append(i.Findings[0].AlsoReported, i.Findings[0].AlsoReported[0])
			}
		}},
		{"installed_as on a plugin", "findings[0].installed_as", true, func(i *model.Inventory) { i.Findings[0].InstalledAs = i.Findings[4].InstalledAs }},
		{"installed_as not installed", "findings[4].installed_as", true, func(i *model.Inventory) { i.Findings[4].InstalledAs.Slug = "jetpack" }},
		{"installed_as a package", "findings[4].installed_as", true, func(i *model.Inventory) {
			i.Findings[4].InstalledAs = &model.ComponentRef{ComponentType: model.ComponentComposer, Slug: "acme/mailer"}
		}},
		{"undetermined plugin under Composer", "composer_advisories.undetermined[0].component_type", false, func(i *model.Inventory) {
			i.ComposerAdvisories.Undetermined[0] = model.ComponentRef{ComponentType: model.ComponentTheme, Slug: "storefront"}
		}},
		{"undetermined package under WordPress", "advisories.undetermined[0].component_type", false, func(i *model.Inventory) {
			i.Advisories.Undetermined = i.ComposerAdvisories.Undetermined
		}},
		{"undetermined package not listed", "composer_advisories.undetermined[0]", true, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].Slug = "acme/none" }},
		{"undetermined package, another version", "composer_advisories.undetermined[0]", true, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].InstalledVersion = ptr("1.0") }},
		{"undetermined package, another group", "composer_advisories.undetermined[0]", true, func(i *model.Inventory) {
			i.ComposerAdvisories.Undetermined[0].ComposerGroup = ptr(model.ComposerDevelopment)
		}},
		{"undetermined package, version grammar", "composer_advisories.undetermined[0].installed_version", false, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].InstalledVersion = ptr("main") }},
		{"undetermined package, group value", "composer_advisories.undetermined[0].composer_group", false, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].ComposerGroup = ptr("test") }},
		{"undetermined package without a version", "composer_advisories.undetermined[0].installed_version", false, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].InstalledVersion = nil }},
		{"undetermined package without a group", "composer_advisories.undetermined[0].composer_group", false, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].ComposerGroup = nil }},
		{"undetermined plugin with a version", "advisories.undetermined[0]", false, func(i *model.Inventory) {
			i.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentPlugin, Slug: "akismet", EntryID: ptr("akismet/akismet.php"), InstalledVersion: ptr("5.3")}}
		}},
		{"installed_as with a group", "findings[4].installed_as", false, func(i *model.Inventory) { i.Findings[4].InstalledAs.ComposerGroup = ptr(model.ComposerRuntime) }},
		{"composer source", "composer_advisories.source", false, func(i *model.Inventory) { i.ComposerAdvisories.Source = "a b" }},
		{"composer undetermined null", "composer_advisories.undetermined", false, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined = nil }},
		{"branch version of a plugin", "findings[0].installed_version", true, func(i *model.Inventory) { i.Findings[0].InstalledVersion = "dev-main" }},
	}
}

func TestValidateComposer(t *testing.T) {
	root := loadSchema(t)
	for _, inv := range []*model.Inventory{composerSite(), composerOnly()} {
		if err := Validate(inv); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range composerCases() {
		inv := composerSite()
		tc.m(inv)
		var ve *ValidationError
		if err := Validate(inv); !errors.As(err, &ve) || ve.Path != tc.path {
			t.Errorf("%s: got %v, want an error at %q", tc.name, err, tc.path)
		}
		b, err := marshalCase(inv)
		if err != nil {
			t.Fatal(err)
		}
		if got := schemaValidate(t, root, b) != nil; got == tc.codeOnly {
			t.Errorf("%s: rejected by the schema = %v, code-only rule = %v", tc.name, got, tc.codeOnly)
		}
	}
	// A package can be affected while it is locked to a branch.
	inv := composerSite()
	inv.ComposerAdvisories.Undetermined = []model.ComponentRef{}
	inv.Findings[2].Slug, inv.Findings[2].InstalledVersion, inv.Findings[2].FixedVersion = "acme/mailer", "dev-main", nil
	if err := Validate(inv); err != nil {
		t.Error(err)
	}
}

// TestUndeterminedShape: the two fields are in composer_advisories and nowhere
// else, in what is written and in what is read.
func TestUndeterminedShape(t *testing.T) {
	inv := composerSite()
	inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentPlugin, Slug: "akismet", EntryID: ptr("akismet/akismet.php")}}
	var doc struct {
		Advisories, Composer_advisories struct{ Undetermined []map[string]any }
		Findings                        []struct{ Installed_as map[string]any }
	}
	b := render(t, inv, FormatJSON, Options{})
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if u := doc.Composer_advisories.Undetermined; len(u) != 1 || len(u[0]) != 5 || u[0]["installed_version"] != "dev-main" || u[0]["composer_group"] != "runtime" {
		t.Errorf("composer_advisories.undetermined = %v", u)
	}
	if u := doc.Advisories.Undetermined; len(u) != 1 || len(u[0]) != 3 {
		t.Errorf("advisories.undetermined = %v", u)
	}
	if a := doc.Findings[4].Installed_as; len(a) != 3 {
		t.Errorf("installed_as = %v", a)
	}
	for name, r := range map[string][2]string{
		"missing version": {`"installed_version": "dev-main",`, ``},
		"null version":    {`"installed_version": "dev-main",`, `"installed_version": null,`},
		"version of a plugin": {`"entry_id": "akismet/akismet.php"
      }`, `"entry_id": "akismet/akismet.php", "installed_version": "5.3"}`},
	} {
		if strings.Count(string(b), r[0]) != 1 {
			t.Fatalf("%s: fixture", name)
		}
		if _, err := Decode(strings.NewReader(strings.Replace(string(b), r[0], r[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestUndeterminedTwoVersions: a package that could not be compared in one
// version was compared in the other, and the reports say which is which.
func TestUndeterminedTwoVersions(t *testing.T) {
	inv := composerSite()
	inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "acme/mailer", Version: "1.0.0", Group: model.ComposerDevelopment})
	for _, f := range []Format{FormatText, FormatMarkdown} {
		s := strings.ReplaceAll(strings.Join(strings.Fields(string(render(t, inv, f, Options{Width: 200}))), " "), "\\", "")
		if !strings.Contains(s, "composer acme/mailer dev-main.") || strings.Count(s, "could not be checked") != 1 {
			t.Errorf("%s:\n%s", f, s)
		}
	}
	other := inv.ComposerAdvisories.Undetermined[0]
	other.InstalledVersion, other.ComposerGroup = ptr("1.0.0"), ptr(model.ComposerDevelopment)
	inv.ComposerAdvisories.Undetermined = append(inv.ComposerAdvisories.Undetermined, other)
	if s := string(render(t, inv, FormatText, Options{Width: 200})); !strings.Contains(s, "composer acme/mailer 1.0.0 (development), composer acme/mailer dev-main.") {
		t.Error(s)
	}
	inv.ComposerAdvisories.Undetermined = inv.ComposerAdvisories.Undetermined[:1]
	dev := &inv.ComposerAdvisories.Undetermined[0]
	dev.InstalledVersion, dev.ComposerGroup = ptr("1.0.0"), ptr(model.ComposerDevelopment)
	if s := string(render(t, inv, FormatText, Options{Width: 200})); !strings.Contains(s, "composer acme/mailer 1.0.0 (development).") {
		t.Error(s)
	}
}

// TestComposerReports pins what the human formats must say; the golden files
// show how.
func TestComposerReports(t *testing.T) {
	flat := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	for _, f := range []Format{FormatText, FormatMarkdown} {
		both := flat(render(t, composerSite(), f, Options{Width: 200}))
		only := flat(render(t, composerOnly(), f, Options{Width: 200}))
		old := flat(render(t, completeWithFindings(), f, Options{Width: 200}))
		for what, s := range map[string]string{
			"one vulnerability, one finding": "5 possible known vulnerabilities in 5 components: 2 critical, 1 high, 1 medium, 1 low",
			"the other report":               "GHSA-aaaa-0001-aaaa",
			"removal advice":                 "remove it",
			"same software":                  "Probably the same software as plugin woocommerce, which is installed too",
			"development marked":             "development)",
			"development counts":             "Development packages",
			"branch not compared":            "dev-main",
			"core package in the list":       "see WordPress core",
			"second attribution":             "Attribution required by the Composer advisory data source: Contains data from an example",
			"first attribution":              "Attribution required by the advisory data source: Contains vulnerability data",
			"core is not covered":            "WordPress core is never checked as a package",
			"how to update":                  "Update Composer packages with Composer",
		} {
			if !strings.Contains(both, s) {
				t.Errorf("%s: %s: %q is missing in:\n%s", f, what, s, both)
			}
		}
		for what, s := range map[string]string{
			"what was not checked": "so only Composer packages were checked",
			"stale":                "The Composer advisory data was older than the allowed age",
		} {
			if !strings.Contains(only, s) {
				t.Errorf("%s, Composer data only: %s: %q is missing in:\n%s", f, what, s, only)
			}
		}
		for _, s := range []string{"Composer advisory", "Development packages", "with Composer"} {
			if strings.Contains(old, s) {
				t.Errorf("%s: a report without Composer data says %q", f, s)
			}
		}
	}
}

func TestPackageReviewWithFinding(t *testing.T) {
	inv := composerSite()
	r := &inv.ComposerAdvisories.Undetermined[0]
	r.CheckedByHand = true
	p := model.ComposerPackage{Name: r.Slug, Version: *r.InstalledVersion}
	note := packageNote(inv, p, []model.Finding{{Severity: model.SeverityHigh}})
	if !strings.Contains(note, "checked by hand") || !strings.Contains(note, "1 advisory") {
		t.Fatal(note)
	}
}
