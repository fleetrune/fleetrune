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
		{"undetermined plugin under Composer", "composer_advisories.undetermined[0].component_type", true, func(i *model.Inventory) {
			i.ComposerAdvisories.Undetermined[0] = model.ComponentRef{ComponentType: model.ComponentTheme, Slug: "storefront"}
		}},
		{"undetermined package under WordPress", "advisories.undetermined[0].component_type", true, func(i *model.Inventory) {
			i.Advisories.Undetermined = i.ComposerAdvisories.Undetermined
		}},
		{"undetermined package not listed", "composer_advisories.undetermined[0]", true, func(i *model.Inventory) { i.ComposerAdvisories.Undetermined[0].Slug = "acme/none" }},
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
		b, err := json.Marshal(inv)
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
