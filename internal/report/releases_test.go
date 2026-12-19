package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestReleaseReportLimit(t *testing.T) {
	inv := baseInventory()
	inv.Extend12()
	inv.ReleaseData = &model.ReleaseMeta{File: "releases.json", GeneratedAt: inv.CollectedAt,
		Plugins: model.DirectoryCoverage{Records: 23, Results: 23}, Themes: model.DirectoryCoverage{Records: 1, Results: 1}}
	inv.WordPress.Release = &model.Release{Latest: inv.WordPress.Version, State: model.ReleaseCurrent}
	for i := range 23 {
		p := plugin(fmt.Sprintf("test-%d", i), "1")
		p.Release = &model.Release{Latest: model.Str("2"), State: model.ReleaseAvailable}
		inv.Plugins = append(inv.Plugins, p)
	}
	if err := Validate(inv); err != nil {
		t.Fatal(err)
	}
	b, err := MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemaValidate(t, loadSchema(t), b); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{renderMarkdown(inv, Options{}), renderText(inv, Options{})} {
		if strings.Count(s, "1 → 2") != 20 || !strings.Contains(s, "3 more") {
			t.Error(s)
		}
	}
}

func TestReleaseCoverageAcrossFiles(t *testing.T) {
	var c ReleaseCoverage
	full := model.DirectoryCoverage{Records: 1, Results: 1}
	c.Add(&model.Inventory{ReleaseData: &model.ReleaseMeta{Plugins: full, Themes: model.DirectoryCoverage{Records: 9999, Results: 10000}}})
	c.Add(&model.Inventory{ReleaseData: &model.ReleaseMeta{Plugins: model.DirectoryCoverage{Records: 83409, Results: 83524}, Themes: full}})
	if !strings.Contains(c.Text(), "Lowest coverage: 99.9% of the plugin directory, over 99.9% of the theme directory.") {
		t.Error(c.Text())
	}
}
