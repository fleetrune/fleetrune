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
