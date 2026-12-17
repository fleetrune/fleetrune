package brief

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
)

var now = time.Date(2026, 12, 15, 15, 4, 5, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

// testFleet loads the synthetic fleet of testdata/inventories.
func testFleet(t testing.TB) []fleet.Site {
	t.Helper()
	files, _ := filepath.Glob("../../testdata/inventories/*.json")
	sites, errs := fleet.Load(files)
	if len(sites) != 8 || len(errs) > 0 {
		t.Fatalf("%d sites, %v", len(sites), errs)
	}
	return sites
}

func build(sites ...fleet.Site) *Brief {
	b, _ := Build(Input{Sites: sites, Now: now, Program: "1.2.3"})
	return b
}

// site makes a complete scan of today with current data and these findings.
func site(name string, fs ...model.Finding) fleet.Site {
	inv := &model.Inventory{SchemaVersion: model.SchemaVersion, ScannerVersion: "1.2.3", CollectedAt: "2026-12-15T09:00:00Z", Label: ptr(name),
		Status: model.StatusComplete, WordPress: model.WordPress{Layout: model.LayoutStandard, Version: ptr("6.7.1")},
		Plugins: []model.Plugin{plugin("akismet", "5.3"), plugin("private-"+name, "1.0")}, Themes: []model.Theme{{Slug: "astra"}}, Composer: []model.ComposerPackage{},
		Advisories:     &model.AdvisoryMeta{Source: "wordfence", FetchedAt: "2026-12-14T09:00:00Z", Attribution: "Credit.", Undetermined: []model.ComponentRef{}},
		KnownExploited: &model.ExploitedMeta{Source: "cisa-kev", FetchedAt: "2026-12-14T10:00:00Z", ReleasedAt: "2026-12-13T10:00:00Z", Entries: 1},
		Findings:       append([]model.Finding{}, fs...)}
	inv.ComposerAdvisories = &model.AdvisoryMeta{Source: "osv-packagist", FetchedAt: "2026-12-14T09:00:00Z", Attribution: "Credit 2.", Undetermined: []model.ComponentRef{}}
	for _, f := range fs {
		if has := func(p model.Plugin) bool { return p.Slug == f.Slug }; f.ComponentType == model.ComponentPlugin && !slices.ContainsFunc(inv.Plugins, has) {
			inv.Plugins = append(inv.Plugins, plugin(f.Slug, f.InstalledVersion))
		}
	}
	inv.Extend()
	for _, id := range checkIDs {
		inv.Checks = append(inv.Checks, model.Check{ID: id, Status: model.CheckOK, Skipped: []model.SkippedCount{}})
	}
	return fleet.Site{Path: "/home/" + name + ".json", Name: name, Inv: inv}
}

func plugin(slug, version string) model.Plugin {
	return model.Plugin{Slug: slug, EntryID: slug + "/" + slug + ".php", Kind: model.PluginStandard, Version: &version, OriginHint: model.OriginUnknown}
}

func finding(slug, version, id, severity, fixed string, change ...func(*model.Finding)) model.Finding {
	f := model.Finding{ComponentType: model.ComponentPlugin, Slug: slug, EntryID: ptr(slug + "/" + slug + ".php"), InstalledVersion: version, AdvisoryID: id,
		Title: "A title", Severity: severity, CVE: ptr("CVE-2026-1234"), Source: "wordfence", Reference: "https://example.test/advisories/" + id,
		Confidence: model.ConfidenceSlugAndVersion}
	if fixed != "" {
		f.FixedVersion = ptr(fixed)
	}
	for _, c := range change {
		c(&f)
	}
	return f
}

// synthetic makes a fleet of n sites like those of an agency: plugins from a
// common pool, in versions that differ from site to site.
func synthetic(n int) []fleet.Site {
	severities := []string{"critical", "high", "high", "medium", "medium", "medium", "medium", "low"}
	var sites []fleet.Site
	for i := range n {
		var fs []model.Finding
		for p := range 120 {
			// Popular plugins are on most sites, others on a few.
			if (i*7+p*13)%(4+p) >= 4 || (i+p)%3 == 0 {
				continue
			}
			version := fmt.Sprintf("%d.%d.%d", 1+p%9, p%5, (i/5+p)%4)
			for a := range 1 + p%3 {
				f := finding(fmt.Sprintf("example-plugin-%d", p), version, fmt.Sprintf("00000000-0000-4000-8000-%012d", p*10+a), severities[(p+a)%8], fmt.Sprintf("%d.%d.%d", 1+p%9, p%5, 4+a))
				f.CVE, f.CVSS, f.UpdateTo = ptr(fmt.Sprintf("CVE-2026-%d", 10000+p*10+a)), ptr(float64(40+p%60)/10), ptr(fmt.Sprintf("%d.%d.%d", 1+p%9, p%5, 4+p%3))
				fs = append(fs, f)
			}
		}
		s := site(fmt.Sprintf("client-%d", i), fs...)
		s.Inv.Composer, s.Inv.ComposerAdvisories = nil, nil
		s.Inv.Checks[3] = model.Check{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: ptr(model.ReasonNotEnabled), Skipped: []model.SkippedCount{}}
		if i%25 == 24 {
			s.Inv.Status = model.StatusPartial
			s.Inv.Checks[1] = model.Check{ID: model.CheckPlugins, Status: model.CheckPartial, Reason: ptr(model.ReasonUnreadable), Skipped: []model.SkippedCount{{Reason: model.ReasonUnreadable, Count: 1}}}
		}
		sites = append(sites, s)
	}
	return sites
}
