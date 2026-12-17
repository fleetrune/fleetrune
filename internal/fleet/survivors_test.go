package fleet

import (
	"slices"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestFindThemeNotCompared: a theme that could not be compared has no count of
// findings in find, like a plugin or a package.
func TestFindThemeNotCompared(t *testing.T) {
	in := siteWithAll("acme", newScan)
	in.Findings = []model.Finding{}
	in.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "theme", Slug: "astra"}, {ComponentType: "plugin", Slug: "foo"}}
	in.ComposerAdvisories.Undetermined = []model.ComponentRef{{ComponentType: TypeComposer, Slug: "twig/twig"}}
	for _, h := range Search(sites(in), Query{Type: TypeAny, Slug: "*"}).Hits {
		want := slices.Contains([]string{"astra", "foo", "twig/twig"}, h.Slug)
		if h.Undetermined != want || (h.Findings == nil) != want {
			t.Errorf("%s: undetermined %v, findings %v", h.Slug, h.Undetermined, h.Findings)
		}
	}
	// Nor has anything when the whole check failed.
	in.Status, in.Checks[4] = model.StatusPartial, chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
	for _, h := range Search(sites(in), Query{Type: TypeAny, Slug: "*"}).Hits {
		if h.Findings != nil {
			t.Errorf("failed check: %s has %d findings", h.Slug, *h.Findings)
		}
	}
}

// TestComposerUncheckedOnePackage: one package that was not checked is enough
// to name the site, none is not.
func TestComposerUncheckedOnePackage(t *testing.T) {
	for n, want := range []bool{false, true, true} {
		in := scanOf("acme", newScan)
		in.Composer = []model.ComposerPackage{cp("acme/a", "1.0.0", model.ComposerRuntime), cp("acme/b", "1.0.0", model.ComposerRuntime)}[:n]
		if l := Findings(sites(in), ""); slices.Contains(l.ComposerUnchecked, "acme") != want {
			t.Errorf("%d packages: named %v", n, l.ComposerUnchecked)
		}
	}
}

// TestDiffPackageNameCase: Composer names are compared without case, so a
// finding is not resolved and new because composer.lock is written otherwise.
func TestDiffPackageNameCase(t *testing.T) {
	b, a := siteWithAll("acme", oldScan), siteWithAll("acme", newScan)
	a.Composer[1].Name, a.Findings[3].Slug = "Twig/Twig", "Twig/Twig"
	if d := Diff(sites(b)[0], sites(a)[0]); len(d.Resolved)+len(d.New)+len(d.Unconfirmed) != 0 {
		t.Errorf("%d resolved, %d new, %d unconfirmed", len(d.Resolved), len(d.New), len(d.Unconfirmed))
	}
}

// TestDiffPackagesOfOneScan: packages that only one scan listed were not
// added or removed.
func TestDiffPackagesOfOneScan(t *testing.T) {
	with, without := siteWithAll("acme", oldScan), siteWithAll("acme", oldScan)
	without.Composer = nil
	for _, d := range []DiffResult{Diff(sites(with)[0], sites(without)[0]), Diff(sites(without)[0], sites(with)[0])} {
		if len(d.Added)+len(d.Removed) != 0 || !slices.Contains(d.Notes, "Composer packages were not compared: only one of the scans includes them.") {
			t.Errorf("%d added, %d removed, notes %q", len(d.Added), len(d.Removed), d.Notes)
		}
	}
}

// TestDiffOwnReportWins: when a finding of the old scan is also in another
// one as a merged report, the new scan is compared with the finding itself.
func TestDiffOwnReportWins(t *testing.T) {
	merged := func() *model.Inventory {
		in := siteWithAll("acme", oldScan)
		plugin := fd("plugin", "foo", "1.0", "wf-foo", "low", "1.1", "", "Foo")
		plugin.AlsoReported = []model.OtherReport{also(twigHigh("3.14.0", model.ComposerRuntime))}
		in.Findings = []model.Finding{plugin, twigHigh("3.14.0", model.ComposerRuntime)}
		return in
	}
	b, a := merged(), merged()
	a.Findings = a.Findings[1:]
	d := DiffSites(sites(b)[0], sites(a)[0], false)
	if d.Totals.Raised != 0 {
		t.Errorf("%d raised: the finding was compared with the one it is merged into", d.Totals.Raised)
	}
}

// TestFindingsFailedCheck: an inventory whose advisory check failed is not
// checked, for packages too, even when it names the datasets.
func TestFindingsFailedCheck(t *testing.T) {
	in := siteWithAll("acme", newScan)
	in.Findings = []model.Finding{}
	in.Status, in.Checks[4] = model.StatusPartial, chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
	l := Findings(sites(in), "")
	if !slices.Equal(l.NotChecked, []string{"acme"}) || !slices.Equal(l.ComposerNotChecked, []string{"acme"}) || len(l.PartlyChecked) != 0 {
		t.Errorf("not checked %v, packages %v, partly %v", l.NotChecked, l.ComposerNotChecked, l.PartlyChecked)
	}
}
