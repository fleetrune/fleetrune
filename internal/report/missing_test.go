package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// A plugin that composer.lock names and that has no folder was compared with
// nothing. The report says so, also when the packages are too many to list.
func TestMissingSoftwareInReport(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{0, ""},
		{1, "composer.lock names 1 plugin or theme that is not among the plugins and themes found: wpackagist-plugin/gone-0 1.0. It was not checked as a plugin or theme."},
		{7, "composer.lock names 7 plugins or themes that are not among the plugins and themes found: wpackagist-plugin/gone-0 1.0, wpackagist-plugin/gone-1 1.0, wpackagist-plugin/gone-2 1.0, wpackagist-plugin/gone-3 1.0, wpackagist-plugin/gone-4 1.0, 2 more. They were not checked as plugins or themes."},
	} {
		for _, others := range []int{0, maxListedComposer + 1} {
			inv := completeNoDataset()
			inv.Composer = []model.ComposerPackage{}
			for i := range others {
				inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("acme/p%05d", i), Version: "1.0", Group: model.ComposerRuntime})
			}
			for i := range tc.n {
				inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("wpackagist-plugin/gone-%d", i), Version: "1.0", Group: model.ComposerRuntime})
			}
			for _, f := range []Format{FormatText, FormatMarkdown} {
				var b bytes.Buffer
				if err := Render(&b, inv, f, Options{}); err != nil {
					t.Fatal(err)
				}
				got := strings.ReplaceAll(strings.Join(strings.Fields(b.String()), " "), "\\", "")
				if tc.want == "" && strings.Contains(got, "composer.lock names") || !strings.Contains(got, tc.want) {
					t.Errorf("%s, %d missing, %d others:\n%s", f, tc.n, others, b.String())
				}
			}
		}
	}
}

// A copy whose list of packages was left out still has the number, and its report
// says it.
func TestMissingSoftwareWithoutNames(t *testing.T) {
	for n, want := range map[int]string{0: "", 1: "composer.lock names 1 plugin or theme that is not among the plugins and themes found. It was not checked as a plugin or theme. Its name was left out of this copy.",
		3: "composer.lock names 3 plugins or themes that are not among the plugins and themes found. They were not checked as plugins or themes. Their names were left out of this copy."} {
		inv := completeNoDataset()
		inv.Extend()
		inv.Composer, inv.ComposerAdvisories, inv.MissingSoftware = nil, nil, &n
		for i := range inv.Checks {
			if c := &inv.Checks[i]; c.ID == model.CheckComposer {
				c.Status, c.Reason = model.CheckSkipped, model.Str(model.ReasonNotEnabled)
			}
		}
		if err := Validate(inv); err != nil {
			t.Fatal(err)
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			var b bytes.Buffer
			if err := Render(&b, inv, f, Options{}); err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(strings.Join(strings.Fields(b.String()), " "), "\\", "")
			if want == "" && strings.Contains(got, "composer.lock names") || !strings.Contains(got, want) {
				t.Errorf("%s, %d missing:\n%s", f, n, b.String())
			}
		}
	}
}

// The JSON has the number, so that a reader without our text report knows that
// something was not compared with the data about plugins and themes.
func TestMissingSoftwareCount(t *testing.T) {
	root := loadSchema(t)
	for _, tc := range []struct {
		name, path string // "" = valid
		codeOnly   bool
		m          func(*model.Inventory)
	}{
		{"as counted", "", false, func(*model.Inventory) {}},
		{"without the packages", "", false, func(i *model.Inventory) { withoutPackages(i) }},
		{"not known without the packages", "", false, func(i *model.Inventory) { withoutPackages(i); i.MissingSoftware = nil }},
		{"no plugin list", "", false, func(i *model.Inventory) { i.Plugins, i.Findings, i.MissingSoftware = nil, i.Findings[1:4], nil }},
		{"too few", "missing_software", true, func(i *model.Inventory) { i.MissingSoftware = ptr(0) }},
		{"too many", "missing_software", true, func(i *model.Inventory) { i.MissingSoftware = ptr(2) }},
		{"not said", "missing_software", true, func(i *model.Inventory) { i.MissingSoftware = nil }},
		{"said without a theme list", "missing_software", true, func(i *model.Inventory) { i.Themes = nil }},
		{"said without a plugin list", "missing_software", true, func(i *model.Inventory) { i.Plugins = nil }},
		{"negative", "missing_software", false, func(i *model.Inventory) { withoutPackages(i); i.MissingSoftware = ptr(-1) }},
		{"over the limit", "missing_software", false, func(i *model.Inventory) { withoutPackages(i); i.MissingSoftware = ptr(5001) }},
	} {
		inv := exploitedSite()
		if inv.MissingSoftware == nil || *inv.MissingSoftware != 1 {
			t.Fatalf("missing_software = %v", inv.MissingSoftware)
		}
		tc.m(inv)
		err := Validate(inv)
		var ve *ValidationError
		if tc.path == "" && err != nil || tc.path != "" && (!errors.As(err, &ve) || ve.Path != tc.path) {
			t.Errorf("%s: got %v, want an error at %q", tc.name, err, tc.path)
		}
		b, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		if got := schemaValidate(t, root, b) != nil; got != (tc.path != "" && !tc.codeOnly) {
			t.Errorf("%s: rejected by the schema = %v", tc.name, got)
		}
	}
	// Only a list that was read is compared, and only runtime packages count.
	for name, tc := range map[string]struct {
		m    func(*model.Inventory)
		want *int
	}{
		"no plugins":  {func(i *model.Inventory) { i.Plugins = nil }, nil},
		"no themes":   {func(i *model.Inventory) { i.Themes = nil }, nil},
		"no packages": {func(i *model.Inventory) { i.Composer = nil }, nil},
		"a theme of that name": {func(i *model.Inventory) {
			i.Composer = append(i.Composer, model.ComposerPackage{Name: "wpackagist-plugin/storefront", Version: "1.0", Group: model.ComposerRuntime})
			i.Themes = append(i.Themes, theme("storefront", "4.1.0"))
		}, ptr(2)},
		"development": {func(i *model.Inventory) { i.Composer[len(i.Composer)-1].Group = model.ComposerDevelopment }, ptr(0)},
	} {
		inv := exploitedSite()
		inv.MissingSoftware = nil
		tc.m(inv)
		inv.Extend()
		if got := inv.MissingSoftware; (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: counted %v", name, got)
		}
	}
	old := completeWithFindings()
	old.MissingSoftware = ptr(0)
	var ve *ValidationError
	if err := Validate(old); !errors.As(err, &ve) || ve.Path != "missing_software" {
		t.Errorf("in format 1.0: %v", err)
	}
}

// withoutPackages leaves out of exploitedSite what --remove-composer does.
func withoutPackages(i *model.Inventory) {
	i.Composer, i.ComposerAdvisories = nil, nil
	i.Findings = []model.Finding{i.Findings[0], i.Findings[5]}
	i.Findings[0].AlsoReported = []model.OtherReport{}
}
