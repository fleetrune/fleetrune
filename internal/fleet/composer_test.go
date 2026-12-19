package fleet

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

const composerAttribution = "Contains data from an example advisory database (synthetic test attribution)."

func composerMeta(fetched string) *model.AdvisoryMeta {
	m := meta(fetched)
	m.Source, m.Records, m.Attribution = "osv-packagist", 7376, composerAttribution
	return m
}

func cp(name, version, group string) model.ComposerPackage {
	return model.ComposerPackage{Name: name, Version: version, Group: group}
}

func cfd(name, installed, group, id, sev, fixed, cve, title string) model.Finding {
	f := fd(model.ComponentComposer, name, installed, id, sev, fixed, cve, title)
	f.Source, f.ComposerGroup = "osv-packagist", ptr(group)
	return f
}

func also(f model.Finding) model.OtherReport {
	return model.OtherReport{ComponentType: f.ComponentType, Slug: f.Slug, ComposerGroup: f.ComposerGroup, InstalledVersion: f.InstalledVersion,
		AdvisoryID: f.AdvisoryID, Severity: f.Severity, FixedVersion: f.FixedVersion, Source: f.Source, Reference: f.Reference}
}

func twigHigh(version, group string) model.Finding {
	return cfd("twig/twig", version, group, "GHSA-aaaa-0001-aaaa", "high", "3.14.1", "CVE-2026-20001", "Sandbox bypass in an example function")
}

func wooPackage(version string) model.Finding {
	return cfd("woocommerce/woocommerce", version, model.ComposerRuntime, "GHSA-aaaa-0002-aaaa", "high", "8.2.1", "CVE-2023-52222", "SQL injection by shop managers")
}

// bedrock is a site with both datasets: one vulnerability of WooCommerce is in
// both, Twig is vulnerable, one package is malware, one could not be compared.
func bedrock(label, at string) *model.Inventory {
	i := inv(label, at, "6.7.1")
	i.WordPress.Layout = model.LayoutBedrock
	i.Plugins = []model.Plugin{pl("woocommerce", "8.2.0")}
	i.Composer = []model.ComposerPackage{
		cp("acme/branch", "dev-main", model.ComposerRuntime), cp("evil/pack", "5.0.2", model.ComposerDevelopment),
		cp("roots/wordpress", "6.7.1", model.ComposerRuntime), cp("twig/twig", "3.14.0", model.ComposerRuntime),
		cp("woocommerce/woocommerce", "8.2.0", model.ComposerRuntime),
	}
	i.Advisories, i.ComposerAdvisories = meta("2026-12-14T09:30:00Z"), composerMeta("2026-12-13T09:30:00Z")
	i.ComposerAdvisories.Undetermined = []model.ComponentRef{{ComponentType: TypeComposer, Slug: "acme/branch", InstalledVersion: ptr("dev-main"), ComposerGroup: ptr(model.ComposerRuntime)}}
	woo := wooHigh("8.2.0")
	woo.AlsoReported = []model.OtherReport{also(wooPackage("8.2.0"))}
	evil := cfd("evil/pack", "5.0.2", model.ComposerDevelopment, "MAL-2026-0001", "critical", "", "", "Malicious code in evil/pack")
	evil.Malicious = true
	i.Findings = []model.Finding{woo, evil, twigHigh("3.14.0", model.ComposerRuntime)}
	i.Checks[3] = ok(model.CheckComposer)
	i.Checks[4] = chk(model.CheckAdvisories, model.CheckPartial, model.ReasonUndetermined)
	i.Status = model.StatusPartial
	extend(i)
	return i
}

// packagesOnly is a site scanned with the Composer dataset alone.
func packagesOnly(label, at string) *model.Inventory {
	i := bedrock(label, at)
	i.Advisories = nil
	i.Composer[0].Version = "1.0.0"
	i.ComposerAdvisories.Undetermined = []model.ComponentRef{}
	i.Composer[3].Version = "3.13.0"
	i.Findings = []model.Finding{twigHigh("3.13.0", model.ComposerRuntime), wooPackage("8.2.0")}
	i.Checks[4].Reason = ptr(model.ReasonNoDataset)
	extend(i)
	return i
}

func composerFleet(t *testing.T) []Site {
	t.Helper()
	fx := fleetFixtures()
	var sites []Site
	for _, s := range []struct {
		name string
		inv  *model.Inventory
	}{
		{"acme-shop", fx["acme-shop.json"]}, {"bedrock", bedrock("bedrock", "2026-12-15T09:00:00Z")},
		{"dental", fx["dental.json"]}, {"packages", packagesOnly("packages", "2026-12-15T09:00:00Z")},
	} {
		if err := report.Validate(s.inv); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		sites = append(sites, Site{Name: s.name, Path: s.name + ".json", Inv: s.inv})
	}
	return sites
}

func TestComposerViewsGolden(t *testing.T) {
	sites := composerFleet(t)
	q, err := ParseQuery("any", "*w*o*", "")
	if err != nil {
		t.Fatal(err)
	}
	after := bedrock("bedrock", "2026-12-15T12:00:00Z")
	after.Composer[3].Version = "3.14.1"
	after.Findings = after.Findings[:2]
	for name, v := range map[string]any{
		"composer-summary":  Summary(sites, testNow),
		"composer-find":     Search(sites, q),
		"composer-findings": Findings(sites, ""),
		"composer-diff":     Diff(sites[1], Site{Name: "bedrock", Inv: after}),
	} {
		for _, f := range formats {
			golden(t, name+"."+f.ext, v, f.f, f.o)
		}
	}
}

func TestSummaryComposer(t *testing.T) {
	s := Summary(composerFleet(t), testNow)
	if tt := s.Totals; tt.NoDataset != 1 || tt.ComposerChecked != 2 || tt.ComposerOnly != 1 || tt.SitesWithFindings != 3 {
		t.Errorf("totals %+v", tt)
	}
	if len(s.Attribution) != 2 {
		t.Errorf("attribution %q", s.Attribution)
	}
	// A clean Composer check says nothing about the plugins: such a site sorts
	// with the unchecked ones, before the clean ones.
	clean := packagesOnly("z", "2026-12-15T09:00:00Z")
	clean.Findings = []model.Finding{}
	if g := exposureGroup(Summary([]Site{{Name: "z", Inv: clean}}, testNow).Sites[0]); g != 1 {
		t.Errorf("a site with only its packages checked is in group %d", g)
	}
}

// A site without a composer.lock had no packages to check, so the summary must
// not count it as one where they were checked.
func TestSummaryComposerNoList(t *testing.T) {
	inv := packagesOnly("shop", "2026-12-15T09:00:00Z")
	inv.Composer, inv.Findings = nil, []model.Finding{}
	s := Summary(append(composerFleet(t), Site{Name: "shop", Inv: inv}), testNow)
	if tt := s.Totals; tt.ComposerChecked != 2 || tt.ComposerOnly != 1 {
		t.Errorf("totals %+v", tt)
	}
	if got := composerText(s); !strings.Contains(got, "No list of Composer packages on: shop.") {
		t.Errorf("text %q", got)
	}
}

// TestSummaryNoComposerLock: where no site has a composer.lock, one sentence
// says so instead of naming every site. When a composer.lock was there and could
// not be used, the site is named.
func TestSummaryNoComposerLock(t *testing.T) {
	fleet := func(reasons ...string) string {
		var sites []Site
		for i, reason := range reasons {
			inv := packagesOnly("shop", "2026-12-15T09:00:00Z")
			inv.Composer, inv.Findings = nil, []model.Finding{}
			inv.Checks = []model.Check{{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: &reason}}
			sites = append(sites, Site{Name: "shop" + string(rune('a'+i)), Inv: inv})
		}
		summary := Summary(sites, testNow)
		slices.Reverse(summary.Sites)
		return composerText(summary)
	}
	if got := fleet(model.ReasonMalformed, model.ReasonOptionalNotFound, model.ReasonMalformed); !strings.Contains(got, "No list of Composer packages on: shopa, shopc.") {
		t.Error(got)
	}
	const none = "No Composer packages were checked: no site has a composer.lock."
	if got := fleet(model.ReasonNotFound, model.ReasonNotFound); !strings.Contains(got, none) || strings.Contains(got, "shopa") {
		t.Errorf("no composer.lock: %q", got)
	}
	if got := fleet(model.ReasonNotFound, model.ReasonMalformed); !strings.Contains(got, "No list of Composer packages on: shopa, shopb.") || strings.Contains(got, none) {
		t.Errorf("one that could not be read: %q", got)
	}
}

func TestFindComposer(t *testing.T) {
	sites := composerFleet(t)
	find := func(typ, slug, version string) map[string]Hit {
		q, err := ParseQuery(typ, slug, version)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Hit{}
		for _, h := range Find(sites, q) {
			out[h.Site+" "+h.ComponentType] = h
		}
		return out
	}
	n := func(h Hit) int {
		if h.Findings == nil {
			return -1
		}
		return *h.Findings
	}
	// The vulnerability both datasets know shows on the plugin and on the
	// package, whichever the question is about.
	if h := find("plugin", "woocommerce", ""); n(h["bedrock plugin"]) != 1 || n(h["packages plugin"]) != -1 {
		t.Errorf("plugin: %+v", h)
	}
	if h := find("", "woocommerce/woocommerce", ""); n(h["bedrock composer"]) != 1 || n(h["packages composer"]) != 1 {
		t.Errorf("package: %+v", h)
	}
	if h := find("", "twig/twig", "<3.14.1"); n(h["bedrock composer"]) != 1 || h["bedrock composer"].Worst != "high" || len(h) != 2 {
		t.Errorf("twig: %+v", h)
	}
	if h := find("", "acme/branch", "")["bedrock composer"]; !h.Undetermined || h.Findings != nil {
		t.Errorf("a branch version: %+v", h)
	}
	if h := find("", "roots/wordpress", "")["bedrock composer"]; h.Findings != nil {
		t.Errorf("WordPress core as a package was not checked: %+v", h)
	}
}

// TestDiffComposer: only what both scans checked is compared, and a
// vulnerability stays the same one when the datasets that report it change.
func TestDiffComposer(t *testing.T) {
	both := Site{Name: "a", Inv: bedrock("a", "2026-12-15T09:00:00Z")}
	packages := Site{Name: "a", Inv: packagesOnly("a", "2026-12-14T09:00:00Z")}
	plugins := bedrock("a", "2026-12-14T09:00:00Z")
	plugins.ComposerAdvisories = nil
	plugins.Findings = []model.Finding{wooHigh("8.2.0")}
	wordpress := Site{Name: "a", Inv: plugins}
	split := bedrock("a", "2026-12-14T09:00:00Z")
	split.Findings = []model.Finding{wooHigh("8.2.0"), split.Findings[1], twigHigh("3.14.0", model.ComposerRuntime), wooPackage("8.2.0")}
	none := bedrock("a", "2026-12-14T09:00:00Z")
	none.Advisories, none.ComposerAdvisories, none.Findings = nil, nil, nil

	ids := func(fs []model.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.AdvisoryID)
		}
		return strings.Join(out, " ")
	}
	for _, tc := range []struct {
		name          string
		before, after Site
		compared      bool
		resolved, new string
		note          string
	}{
		{"same", both, both, true, "", "", ""},
		{"packages only, then both", packages, both, true, "", "MAL-2026-0001", "Only findings about Composer packages were compared"},
		{"both, then packages only", both, packages, true, "MAL-2026-0001", "", "Only findings about Composer packages were compared"},
		{"plugins only, then both", wordpress, both, true, "", "", "Composer packages were not compared: only one"},
		{"both, then plugins only", both, wordpress, true, "", "", "Composer packages were not compared: only one"},
		{"nothing in common", packages, wordpress, false, "", "", "at least one scan ran without"},
		{"two reports, then one", Site{Name: "a", Inv: split}, both, true, "", "", ""},
		{"one report, then two", both, Site{Name: "a", Inv: split}, true, "", "", ""},
		{"no data", Site{Name: "a", Inv: none}, both, false, "", "", "at least one scan ran without"},
	} {
		d := Diff(tc.before, tc.after)
		if d.FindingsCompared != tc.compared || ids(d.Resolved) != tc.resolved || ids(d.New) != tc.new {
			t.Errorf("%s: compared %v, resolved %q, new %q", tc.name, d.FindingsCompared, ids(d.Resolved), ids(d.New))
		}
		if notes := strings.Join(d.Notes, " "); !strings.Contains(notes, tc.note) || tc.note == "" && strings.Contains(notes, "were not compared") {
			t.Errorf("%s: notes %q", tc.name, notes)
		}
	}
}

// TestNoNullLists: a finding from a 1.0 inventory has no lists for the newer
// fields; the views show them as empty.
func TestNoNullLists(t *testing.T) {
	pair := loadFleet(t, "gallery-before.json", "gallery-after.json")
	for _, v := range []any{Findings(loadFleet(t), ""), Diff(pair[0], pair[1])} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(`"other_cves":null`)) || bytes.Contains(b, []byte(`"also_reported":null`)) {
			t.Errorf("null list in %T", v)
		}
	}
}
