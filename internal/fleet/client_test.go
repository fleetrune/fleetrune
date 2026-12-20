package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestClientChangesNeedProof(t *testing.T) {
	before := siteWithAll("shop", "2026-11-15T00:00:00Z")
	after := siteWithAll("shop", "2026-12-15T00:00:00Z")
	after.Advisories.FetchedAt = after.CollectedAt
	after.Advisories.Attribution = "Second *source*"
	before.Advisories.Attribution = "First source"
	after.Findings = []model.Finding{}
	show := func() string {
		t.Helper()
		d := DiffSites(Site{Inv: before}, Site{Inv: after}, false)
		b, err := (ClientHeader{}).Monthly(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	out := show()
	if strings.Contains(out, "required by the advisory data source") {
		t.Fatalf("internal wording in client report: %s", out)
	}
	for _, want := range []string{"First source", `Second \*source\*`, "no confirmed fix", "No fixes were confirmed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}
	after.Findings = nil
	after.Advisories = nil
	after.ComposerAdvisories = nil
	if out := show(); strings.Contains(out, "No open findings") || !strings.Contains(out, "no results for known vulnerabilities") {
		t.Fatal(out)
	}
}

func TestClientMissingVersions(t *testing.T) {
	v := inv("shop", "2026-12-15T00:00:00Z", "6.7.1")
	p := pl("forms", "")
	p.Kind = model.PluginMustUse
	v.Plugins = []model.Plugin{p}
	v.Advisories = meta(v.CollectedAt)
	v.Findings = []model.Finding{}
	out := string((ClientHeader{}).Report(Site{Name: "shop", Inv: v}))
	if !strings.Contains(out, "version was unknown") {
		t.Fatal(out)
	}
}

func TestClientFailedPlugins(t *testing.T) {
	v := siteWithAll("shop", "2026-12-15T00:00:00Z")
	v.Status = model.StatusPartial
	v.Plugins = nil
	v.Checks[1] = chk(model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
	v.Findings = []model.Finding{}
	out := string((ClientHeader{}).Report(Site{Name: "shop", Inv: v}))
	if !strings.Contains(out, "plugins could not be checked") || strings.Contains(out, "WordPress, plugins and themes") {
		t.Fatal(out)
	}
}

func TestClientDifferentDecisions(t *testing.T) {
	v := siteWithAll("shop", "2026-12-15T00:00:00Z")
	a := fd("plugin", "foo", "1.0", "A", "high", "", "", "Form")
	b := a
	b.EntryID = ptr("foo/second.php")
	b.InstalledVersion = "1.1"
	p := pl("foo", "1.1")
	p.EntryID = *b.EntryID
	v.Plugins = append(v.Plugins, p)
	a.Accepted = &model.Acceptance{Reason: "Blocked.", Expires: "2027-01-01"}
	b.Accepted = &model.Acceptance{Reason: "Patched.", Expires: "2027-01-02"}
	v.Findings = []model.Finding{a, b}
	out := string((ClientHeader{}).Report(Site{Name: "shop", Inv: v}))
	for _, want := range []string{"Blocked.", "Patched.", "2027-01-01", "2027-01-02"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s: %s", want, out)
		}
	}
}

func TestClientMissingLaterScan(t *testing.T) {
	v := siteWithAll("shop", "2026-11-15T00:00:00Z")
	out, err := (ClientHeader{}).Monthly(DiffFleets(sites(v), nil, false, nil))
	if err != nil || !strings.Contains(string(out), "2026-11-15") || !strings.Contains(string(out), "no later scan") {
		t.Fatalf("%s: %v", out, err)
	}
}

func TestClientMainFiles(t *testing.T) {
	b, a := twoMainFiles(oldScan, "2.0.0"), twoMainFiles(newScan, "2.0.1")
	h := ClientHeader{}
	monthly := func(before, after *model.Inventory) string {
		t.Helper()
		out, err := h.Monthly(DiffFleets(sites(before), sites(after), false, nil))
		if err != nil {
			t.Fatal(err)
		}
		_, changes, _ := strings.Cut(string(out), "### Updates made")
		changes, _, _ = strings.Cut(changes, "\n### ")
		return changes
	}
	for name, out := range map[string]string{
		"updated": monthly(b, a),
		"added":   monthly(inv("acme", oldScan, "6.6.1"), a),
		"removed": monthly(b, inv("acme", newScan, "6.6.1")),
	} {
		if strings.Count(out, "| tools (plugin) |") != 1 {
			t.Errorf("%s: %s", name, out)
		}
	}
	a.Plugins[1].Version = ptr("2.0.2")
	if out := monthly(b, a); !strings.Contains(out, "2.0.1") || !strings.Contains(out, "2.0.2") || strings.Count(out, "| tools (plugin) |") != 1 {
		t.Error(out)
	}
	b.ReleaseData = &model.ReleaseMeta{GeneratedAt: oldScan}
	b.WordPress.Release = &model.CoreRelease{Latest: "6.6.1", State: model.ReleaseCurrent}
	for i := range b.Plugins {
		b.Plugins[i].Release = &model.Release{State: model.ReleaseAvailable, Latest: ptr("2.1"), Note: ptr(model.ReleaseMainUnknown)}
	}
	for name, out := range map[string][]byte{
		"report": h.Report(sites(b)[0]), "client": h.Reports(sites(b)),
		"updates": h.Updates(sites(b), false), "all": h.Updates(sites(b), true),
	} {
		if strings.Count(string(out), "several files") != 1 || strings.Count(string(out), "CVE-2026-90010") > 1 {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func TestClientSeparateInstallations(t *testing.T) {
	v := twinSite(oldScan, "1.0", "1.0")
	out := string((ClientHeader{}).Report(sites(v)[0]))
	if strings.Count(out, "| foo (single-file plugin) |") != 1 || strings.Count(out, "| foo (always-on plugin) |") != 1 {
		t.Error(out)
	}
}

func TestClientMainFileVersions(t *testing.T) {
	v := twoMainFiles(oldScan, "2.0.0")
	v.Plugins[1].Version = ptr("1.9")
	v.Findings[1].InstalledVersion = "1.9"
	v.ReleaseData = &model.ReleaseMeta{GeneratedAt: oldScan}
	v.WordPress.Release = &model.CoreRelease{Latest: "6.6.1", State: model.ReleaseCurrent}
	for i := range v.Plugins {
		v.Plugins[i].Release = &model.Release{State: model.ReleaseNotListed}
	}
	out := string((ClientHeader{}).Report(sites(v)[0]))
	if strings.Count(out, "| tools (plugin) |") != 1 || !strings.Contains(out, "2.0.0") || !strings.Contains(out, "1.9") || !strings.Contains(out, "1 item needed an update") {
		t.Error(out)
	}
}

func TestClientSummary(t *testing.T) {
	v := siteWithAll("shop", newScan)
	v.Findings[3] = twigHigh("3.14.0", model.ComposerDevelopment)
	v.ComposerAdvisories.Source = "osv-packagist"
	v.Advisories.Source = "private-feed"
	v.Advisories.Attribution = "Required credit"
	out := string((ClientHeader{}).Reports(sites(v)))
	top, _, _ := strings.Cut(out, "## shop")
	for _, want := range []string{"4 open", "Data date", "Updates available are unknown"} {
		if !strings.Contains(top, want) {
			t.Errorf("no %s: %s", want, top)
		}
	}
	for _, bad := range []string{"osv-packagist", "private-feed", "(composer", "0 fixed"} {
		if strings.Contains(out, bad) {
			t.Errorf("found %s", bad)
		}
	}
	if !strings.Contains(out, "development package") || !strings.Contains(out, "Required credit") {
		t.Error(out)
	}
	if updates := string((ClientHeader{}).Updates(sites(v), false)); !strings.Contains(updates, "4 open") || strings.Count(updates, "Required credit") != 1 {
		t.Error(updates)
	}
}

func TestClientSummaryWithoutReleases(t *testing.T) {
	v := siteWithAll("shop", newScan)
	v.Findings = []model.Finding{}
	out := string((ClientHeader{}).Report(sites(v)[0]))
	if strings.Contains(out, "No open findings or updates") || !strings.Contains(out, "0 open") {
		t.Error(out)
	}
}

func TestClientAdvisoryLinks(t *testing.T) {
	f := fd("plugin", "forms", "1.0", "local-1", "high", "", "CVE-2026-90001", "Forms [notice]")
	f.Confidence = model.ConfidenceLow
	f.Reference = "https://example.org/notice"
	v := scanOf("shop", newScan, f)
	out := string((ClientHeader{}).Report(sites(v)[0]))
	for _, want := range []string{"[Forms \\[notice\\]](<https://example.org/notice>)", "match is uncertain", "agency will check"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s: %s", want, out)
		}
	}
	for _, bad := range []string{"local-1", "CVE-", "share a name"} {
		if strings.Contains(out, bad) {
			t.Errorf("found %s: %s", bad, out)
		}
	}
	f.Reference = ""
	if out := strings.Join(new(clientReport).clientFinding(f, nil), " "); strings.Contains(out, "local-1") || !strings.Contains(out, "Forms") {
		t.Error(out)
	}
	f.Title = f.AdvisoryID
	f.Reference = "https://example.com/notice"
	if out := strings.Join(new(clientReport).clientFinding(f, nil), " "); !strings.Contains(out, "[advisory](<https://example.com/notice>)") {
		t.Error(out)
	}
}

func TestClientSourceLinks(t *testing.T) {
	f := fd("plugin", "forms", "1.0", "local-1", "high", "", "CVE-2026-90001", "Forms [notice]")
	f.Reference = "https://example.org/private-feed/1"
	v := scanOf("shop", newScan, f)
	v.Advisories.Source = "private-feed"
	out := string((ClientHeader{}).Report(sites(v)[0]))
	body, credit, _ := strings.Cut(out, "## Sources and licences")
	if strings.Contains(body, v.Advisories.Source) || !strings.Contains(body, "[Forms \\[notice\\]][notice-1]") ||
		!strings.Contains(credit, "[notice-1]: <"+f.Reference+">") {
		t.Error(out)
	}
	v.Findings[0].Reference += ">\n[second]: <https://example.org"
	if out := string((ClientHeader{}).Report(sites(v)[0])); strings.Contains(out, "[second]") || strings.Contains(out, "[notice-1]") {
		t.Error(out)
	}
}
