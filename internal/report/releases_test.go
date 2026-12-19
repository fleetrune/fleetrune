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
	inv.ScannerVersion = "0.3.1-dev" // 1.2 needs a writer on the 0.3.1 line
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
	inv.ScannerVersion = "0.3.1-dev" // 1.2 needs a writer on the 0.3.1 line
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

// The writer floor of 1.2 and the release data rules hold together. A
// rematch keeps release data from its collector, which must write 1.2 too.
func TestReleaseWriterFloor(t *testing.T) {
	root := loadSchema(t)
	full := model.DirectoryCoverage{Records: 1, Results: 1}
	for _, c := range []struct {
		scanner, matcher string
		field            string // "" for valid
	}{
		{"0.3.1-dev", "", ""},
		{"0.3.0", "", "scanner_version"},
		{"0.3.1-dev", "0.3.2-dev", ""},
		{"0.2.0", "0.3.2-dev", "release_data"},
		{"0.3.1-dev", "0.3.0", "matched_by"},
	} {
		inv := advisedSite()
		inv.ScannerVersion = c.scanner
		inv.ReleaseData = &model.ReleaseMeta{File: "releases.json", GeneratedAt: inv.CollectedAt, Plugins: full, Themes: full}
		inv.WordPress.Release = &model.CoreRelease{Latest: "6.7.2", State: model.ReleaseAvailable}
		folders := inv.PluginFolders()
		own := func(reason string) *model.Release {
			if reason == "" {
				return &model.Release{State: model.ReleaseNotListed}
			}
			return &model.Release{State: model.ReleaseOwnSource, Reason: &reason}
		}
		for i := range inv.Plugins {
			p := &inv.Plugins[i]
			p.Release = own(p.ReleaseReason(folders))
			if note := p.ReleaseNote(folders); note != "" {
				p.Release.Note = &note
			}
		}
		for i := range inv.Themes {
			inv.Themes[i].Release = own(inv.Themes[i].ReleaseReason(false, false))
		}
		for i := range inv.Composer {
			inv.Composer[i].Release = &model.Release{State: model.ReleaseOwnSource, Reason: model.Str(model.ReleaseComposer)}
		}
		if c.matcher != "" {
			inv.Rematched, inv.MatchedBy, inv.MatchedAt = true, c.matcher, inv.CollectedAt
		}
		err := Validate(inv)
		if c.field == "" && err != nil || c.field != "" && (err == nil || !strings.Contains(err.Error(), pick(c.field == "release_data", "scanner_version", c.field))) {
			t.Errorf("%+v: %v", c, err)
		}
		doc, merr := MarshalJSON(inv)
		if merr != nil {
			t.Fatal(merr)
		}
		if err := schemaValidate(t, root, doc); (err != nil) != (c.field != "") {
			t.Errorf("schema %+v: %v", c, err)
		}
	}
}
