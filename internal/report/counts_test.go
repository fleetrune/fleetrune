package report

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

var (
	// plainCount finds a number of four or more digits without separators.
	plainCount = regexp.MustCompile(`\b[0-9]{4,}\b`)
	isoDate    = regexp.MustCompile(`\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b`)
)

// TestCountsHaveSeparators: every count in the text and Markdown reports has
// thousands separators; JSON keeps plain numbers.
func TestCountsHaveSeparators(t *testing.T) {
	inv := baseInventory()
	inv.Advisories = advisoryMeta()
	// A name or ID without a run of four digits, so only counts can match.
	id := func(prefix string, i int) string { return fmt.Sprintf("%s-%d-%d", prefix, i/100, i%100) }
	for i := 0; i < 1021; i++ {
		slug := id("p", i)
		inv.Plugins = append(inv.Plugins, model.Plugin{Slug: slug, EntryID: slug + ".php", Kind: model.PluginMustUse, OriginHint: model.OriginUnknown})
		inv.Advisories.Undetermined = append(inv.Advisories.Undetermined, model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: slug, EntryID: ptr(slug + ".php")})
	}
	for i := 0; i < 1003; i++ {
		inv.Themes = append(inv.Themes, theme(id("t", i), "1.0"))
		inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "v/" + id("r", i), Version: "1.0", Group: model.ComposerRuntime})
	}
	for i := 0; i < 1004; i++ {
		inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "v/" + id("d", i), Version: "1.0", Group: model.ComposerDevelopment})
	}
	inv.Checks[3] = model.Check{ID: model.CheckComposer, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	inv.Checks[4] = model.Check{ID: model.CheckAdvisories, Status: model.CheckPartial, Reason: ptr(model.ReasonUndetermined), Skipped: []model.SkippedCount{}}
	inv.Status = model.StatusPartial
	for sev, n := range map[string]int{model.SeverityCritical: 1101, model.SeverityHigh: 1202, model.SeverityMedium: 1303, model.SeverityLow: 1404, model.SeverityUnknown: 1505} {
		for i := 0; i < n; i++ {
			fixed := "6.7.2"
			if sev == model.SeverityLow {
				fixed = ""
			}
			inv.Findings = append(inv.Findings, finding(model.ComponentCore, "wordpress", "6.7.1", id(sev, i), sev, fixed, "T"))
		}
	}

	for f, wants := range map[Format][]string{
		FormatText: {
			"1,101 critical, 1,202 high, 1,303 medium, 1,404 low (1,404 without a fix), plus 1,505 informational notices",
			"WordPress core 6.7.1 1,101 1,202 1,303 1,404 1,404",
			"1,098 critical, 1,202 high, 1,303 medium, 1,404 low, 1,505 informational; use --all-findings",
			"and 1,001 more (see --format=json)", "Could not be checked (1,021):",
			"PLUGINS (1,021)", "THEMES (1,003)", "COMPOSER (2,007)", "1,003 runtime, 1,004 development",
		},
		FormatMarkdown: {
			"5,010 in 1 component (1,101 critical, 1,202 high, 1,303 medium, 1,404 low)",
			"| WordPress core | 6.7.1 | 1,101 | 1,202 | 1,303 | 1,404 | 1,404 |",
			"1,021 (1,021 must-use)", "(1,021):", "1,003 runtime, 1,004 development",
		},
	} {
		out := string(render(t, inv, f, Options{}))
		flat := squash(out)
		for _, want := range wants {
			if !strings.Contains(flat, want) {
				t.Errorf("%s lacks %q", f, want)
			}
		}
		if m := plainCount.FindAllString(isoDate.ReplaceAllString(out, ""), -1); len(m) > 0 {
			t.Errorf("%s has counts without separators: %q", f, m[:min(len(m), 12)])
		}
	}
	if js := string(render(t, inv, FormatJSON, Options{})); !strings.Contains(js, `"records": 31842`) {
		t.Error("JSON: the record count is not a plain number")
	}
}

func TestManualChecksOnly(t *testing.T) {
	inv := baseInventory()
	inv.Advisories = advisoryMeta()
	inv.Findings = []model.Finding{}
	for _, id := range []string{"demo/a.php", "demo/b.php"} {
		p := plugin("demo", "1")
		p.EntryID, p.Version = id, nil
		inv.Plugins = append(inv.Plugins, p)
		inv.Advisories.Undetermined = append(inv.Advisories.Undetermined, model.ComponentRef{
			ComponentType: model.ComponentPlugin, Slug: "demo", EntryID: ptr(id),
			Details: []model.UncheckedAdvisory{{AdvisoryID: "test", Severity: model.SeverityCritical}},
		})
	}
	for _, s := range []string{renderText(inv, Options{}), renderMarkdown(inv, Options{})} {
		if strings.Count(s, "Check by hand") != 1 || !strings.Contains(s, "1 unconfirmed advisory") || !strings.Contains(s, "unconfirmed, critical") {
			t.Errorf("work list with no findings: %.400s", s)
		}
	}
}

func TestManualChecksKeepReviewedBranch(t *testing.T) {
	branch := model.ComponentRef{
		ComponentType: model.ComponentComposer, Slug: "demo/tool",
		InstalledVersion: ptr("dev-main"), CheckedByHand: true,
		Details: []model.UncheckedAdvisory{{AdvisoryID: "test", Severity: model.SeverityHigh}},
	}
	other := branch
	other.InstalledVersion, other.CheckedByHand = ptr("unknown"), false
	names := NamesIn(baseInventory())
	checks := names.ManualChecks([]model.ComponentRef{branch, other, other}, "", "")
	if len(checks) != 2 || !checks[0].CheckedByHand || checks[1].CheckedByHand {
		t.Errorf("items to check by hand: %+v", checks)
	}
}
