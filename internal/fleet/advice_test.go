package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// advisedSite is updateSite of format 1.2: each finding with a fix has the advice.
func advisedSite(label string, a model.UpdateAdvice, fixes ...string) *model.Inventory {
	i := updateSite(label, true, "", fixes...)
	i.SchemaVersion = model.SchemaVersionAdvice
	for n := range i.Findings {
		if i.Findings[n].FixedVersion != nil {
			i.Findings[n].UpdateAdvice = &a
		}
	}
	return i
}

// TestUpdateAdvice: what an inventory of format 1.2 adds to update_to, the views
// say as the report of the site does, when every site of the component says it.
func TestUpdateAdvice(t *testing.T) {
	advice := func(version, instead, state string) model.UpdateAdvice {
		a := model.UpdateAdvice{Version: version, State: state}
		if instead != "" {
			a.InsteadOf = &instead
		}
		return a
	}
	clean := advice("1.7", "1.5", model.AdviceClean)
	for _, tc := range []struct {
		name    string
		sites   []*model.Inventory
		summary string // the cell of the component
		note    string
		line    string // below a finding of the component that all sites have
	}{
		{"a later version is clean", []*model.Inventory{advisedSite("a", clean, "1.2", "1.5")}, "1.7, not 1.5", report.NotMeaning,
			"update to 1.7, which also clears its other findings that have a fix; not to 1.5, which has a known vulnerability itself"},
		{"one without a fix covers it", []*model.Inventory{advisedSite("a", advice("1.7", "1.5", model.AdviceUnfixed), "1.2", "1.5")}, "at least 1.7, not 1.5",
			report.CoveredMeaning, "update to at least 1.7, not 1.5; a later version can be needed"},
		{"not known of every advisory", []*model.Inventory{advisedSite("a", advice("1.5", "", model.AdviceUncertain), "1.2", "1.5")}, "at least 1.5",
			report.AtLeastMeaning, "update to at least 1.5; a later version can be needed"},
		{"none is clean", []*model.Inventory{advisedSite("a", advice("1.5", "", model.AdviceNoneKnown), "1.2", "1.5")}, "later than 1.5", report.LaterMeaning,
			"update to a version later than 1.5: the data lists it, and every later fix that it names, as affected by a known vulnerability"},
		{"one finding", []*model.Inventory{advisedSite("a", advice("1.5", "", model.AdviceNoneKnown), "1.5")}, "later than 1.5", report.LaterMeaning,
			"update to a version later than 1.5"},
		{"two sites say the same", []*model.Inventory{advisedSite("a", clean, "1.5"), advisedSite("b", clean, "1.5")}, "1.7, not 1.5", report.NotMeaning,
			"update to 1.7, which also clears its other findings that have a fix; not to 1.5"},
		{"another answer on another site", []*model.Inventory{advisedSite("a", clean, "1.5"), updateSite("b", true, "1.5", "1.5")}, "at least 1.7",
			report.AtLeastMeaning, "update to at least 1.7; a later version can be needed"},
		{"a site of format 1.0", []*model.Inventory{advisedSite("a", clean, "1.5"), updateSite("b", false, "", "1.5")}, "at least 1.7",
			report.AtLeastMeaning, "update to at least 1.7; a later version can be needed"},
	} {
		valid(t, tc.sites...)
		ss := sites(tc.sites...)
		sum := Summary(ss, testNow)
		if got := updateText(sum.TopComponents[0]); got != tc.summary {
			t.Errorf("%s: summary has %q, want %q", tc.name, got, tc.summary)
		}
		if sure := sum.TopComponents[0].UpdateTo; (sure != nil) != (tc.summary == "1.7, not 1.5") || sure != nil && *sure != "1.7" {
			t.Errorf("%s: update_to = %v", tc.name, optStr(sure))
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			if got := flat(strings.ReplaceAll(rendered(t, sum, f), `\`, "")); !strings.Contains(got, tc.summary) || !strings.Contains(got, tc.note) {
				t.Errorf("%s: %s lacks %q or %q: %s", tc.name, f, tc.summary, tc.note, got)
			}
		}
		if got := flat(rendered(t, Findings(ss, ""), FormatText)); !strings.Contains(got, tc.line) {
			t.Errorf("%s: findings lack %q: %s", tc.name, tc.line, got)
		}
	}
}
