package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestCoverageTotals(t *testing.T) {
	a, b, c, d := scanOf("first", newScan), scanOf("second", newScan), scanOf("third", newScan), scanOf("fourth", newScan)
	for _, v := range []*model.Inventory{a, b, c, d} {
		v.Plugins = []model.Plugin{pl("forms", "1.0")}
	}
	a.Themes = []model.Theme{th("forms", "1.0")}
	a.PluginCoverage = &model.PluginCoverage{Plugins: []string{"forms"}, Themes: []string{"forms"}, NotListed: &model.Slugs{Plugins: []string{"forms"}, Themes: []string{}}}
	b.PluginCoverage = &model.PluginCoverage{Plugins: []string{}, Themes: []string{}}
	b.Plugins = append(b.Plugins, pl("forms", ""))
	b.Plugins[1].EntryID = "forms/other.php"
	b.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "plugin", Slug: "forms"}}
	c.PluginCoverage = &model.PluginCoverage{Plugins: []string{}, Themes: []string{}}
	l := Coverage(sites(a, b, c, d))
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(rendered(t, l, f)), " ")
		for _, want := range []string{"plugin forms", "theme forms", "1 checked", "1 to check by hand", "1 with no advisory record", "1 without saved coverage", "not found in the release data"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %s: %s", want, out)
			}
		}
		if strings.Count(out, "plugin forms") != 1 || strings.Contains(out, "absence not confirmed") {
			t.Error(out)
		}
	}
	detail := l
	detail.BySite = true
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(rendered(t, detail, f)), " ")
		if strings.Contains(out, "absence not confirmed") || !strings.Contains(out, "may be premium or removed") || !strings.Contains(out, "may be listed") {
			t.Error(out)
		}
	}
	golden(t, "coverage.md", l, FormatMarkdown, opts)
	golden(t, "coverage.txt", l, FormatText, opts)
}
