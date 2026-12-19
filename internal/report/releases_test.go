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
	inv.WordPress.Release = &model.CoreRelease{Latest: *inv.WordPress.Version, BranchLatest: inv.WordPress.Version, State: model.ReleaseCurrent}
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
		if !strings.Contains(s, "newest 6.7 release") || strings.Count(s, "1 → 2") != 20 || !strings.Contains(s, "3 more") {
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

func TestReleaseMissingFileCount(t *testing.T) {
	c := ReleaseCoverage{Total: 83, NoData: 83}
	if !strings.Contains(c.Text(), "83 components without a release file") {
		t.Error(c.Text())
	}
}

func TestReleaseMetadata(t *testing.T) {
	inv := baseInventory()
	inv.Extend12()
	full := model.DirectoryCoverage{Records: 1, Results: 1}
	inv.ReleaseData = &model.ReleaseMeta{File: "releases.json", GeneratedAt: inv.CollectedAt, Plugins: full, Themes: full}
	inv.WordPress.Release = &model.CoreRelease{Latest: "6.7.2", BranchLatest: model.Str("6.7.2"), State: model.ReleaseAvailable}
	if err := Validate(inv); err != nil {
		t.Fatal(err)
	}
	if err := schemaValidate(t, loadSchema(t), render(t, inv, FormatJSON, Options{})); err != nil {
		t.Fatal(err)
	}
	inv.WordPress.Release.BranchLatest = model.Str("6.7.3")
	if Validate(inv) == nil {
		t.Error("accepted a branch release newer than latest")
	}
	inv.WordPress.Release.BranchLatest = nil
	inv.ReleaseData.GeneratedAt = "2026-12-15T10:00:00.1Z"
	if Validate(inv) == nil {
		t.Error("accepted a generation time with fractional seconds")
	}
}
