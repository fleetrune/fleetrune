package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// twinSite has the plugin foo.php in the normal folder, the must-use one or
// both, each with a finding of one advisory. "" means not there.
func twinSite(at, normal, must string) *model.Inventory {
	i := inv("acme", at, "6.6.1")
	i.Plugins, i.Advisories = nil, meta(at)
	for _, p := range []struct{ kind, version string }{{model.PluginStandard, normal}, {model.PluginMustUse, must}} {
		if p.version == "" {
			continue
		}
		i.Plugins = append(i.Plugins, model.Plugin{Slug: "foo", EntryID: "foo.php", Version: &p.version, Kind: p.kind, OriginHint: model.OriginUnknown})
		f := fd("plugin", "foo", p.version, "wf-foo", "high", "", "", "Foo")
		f.EntryID = ptr("foo.php")
		if n := len(i.Findings); n == 0 || i.Findings[n-1].InstalledVersion != p.version {
			i.Findings = append(i.Findings, f)
		}
	}
	i.Extend()
	return i
}

func link(i *model.Inventory) *model.Inventory {
	i.Status, i.Checks[1] = model.StatusPartial, chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
	return i
}

// TestTwinMoved: a plugin that moves to the must-use folder is the same one,
// unless the list does not show whether the old one is still there.
func TestTwinMoved(t *testing.T) {
	b, a := twinSite(oldScan, "1.0", ""), twinSite(newScan, "", "3.0")
	if d := Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a}); len(d.New)+len(d.Resolved)+len(d.Unconfirmed) != 0 {
		t.Errorf("moved: %d new, %d resolved, %d unconfirmed", len(d.New), len(d.Resolved), len(d.Unconfirmed))
	}
	for name, sites := range map[string][2]*model.Inventory{
		"link now":    {twinSite(oldScan, "1.0", ""), link(twinSite(newScan, "", "3.0"))},
		"link before": {link(twinSite(oldScan, "1.0", "")), twinSite(newScan, "", "3.0")},
	} {
		d := Diff(Site{Name: "acme", Inv: sites[0]}, Site{Name: "acme", Inv: sites[1]})
		if len(d.New) != 1 || len(d.Resolved)+len(d.Unconfirmed) != 1 || (len(d.Unconfirmed) == 1) != (name == "link now") {
			t.Errorf("%s: %d new, %d resolved, %d unconfirmed", name, len(d.New), len(d.Resolved), len(d.Unconfirmed))
		}
	}
}

// TestTwinMovedUndetermined: a plugin that moved and has a version now that
// nobody can compare is not resolved. It is the same plugin, not its twin.
func TestTwinMovedUndetermined(t *testing.T) {
	b, a := twinSite(oldScan, "1.0", ""), twinSite(newScan, "", "trunk")
	a.Findings = []model.Finding{}
	a.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentPlugin, Slug: "foo", EntryID: ptr("foo.php"), InstalledVersion: ptr("trunk")}}
	a.Status, a.Checks[len(a.Checks)-1] = model.StatusPartial, chk(model.CheckAdvisories, model.CheckPartial, model.ReasonUndetermined)
	if d := Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a}); len(d.Resolved) != 0 || len(d.Unconfirmed) != 1 {
		t.Errorf("%d resolved, %d unconfirmed", len(d.Resolved), len(d.Unconfirmed))
	}
}

// TestTwinAcceptance: one finding for two plugins counts again when it was
// accepted for one of them only, and is newly accepted when one was open.
func TestTwinAcceptance(t *testing.T) {
	yes := &model.Acceptance{Reason: "x", Expires: "2027-01-01"}
	for _, first := range []int{0, 1} {
		b, a := twinSite(oldScan, "1.0", "3.0"), twinSite(newScan, "3.0", "3.0")
		b.Findings[first].Accepted = yes
		d := Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a})
		if len(d.Withdrawn) != 1 || len(d.New)+len(d.Accepted) != 0 {
			t.Errorf("%d: %d withdrawn, %d new, %d accepted", first, len(d.Withdrawn), len(d.New), len(d.Accepted))
		}
		a.Findings[0].Accepted = yes
		if d = Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a}); len(d.Accepted) != 1 || len(d.Withdrawn)+len(d.New) != 0 {
			t.Errorf("%d, accepted now: %d accepted, %d withdrawn, %d new", first, len(d.Accepted), len(d.Withdrawn), len(d.New))
		}
	}
}

// TestTwinNotRepeated: the same main file in the two plugin folders is two
// plugins, so its findings do not repeat each other.
func TestTwinNotRepeated(t *testing.T) {
	f := func(entry, version string) model.Finding {
		x := fd("plugin", "foo", version, "wf-foo", "high", "", "", "Foo")
		x.EntryID = &entry
		return x
	}
	for _, tc := range []struct {
		fs   []model.Finding
		want int
	}{
		{[]model.Finding{f("foo/foo.php", "1.0"), f("foo/foo.php", "3.0")}, 0},
		{[]model.Finding{f("foo/a.php", "1.0"), f("foo/b.php", "1.0")}, 1},
		{[]model.Finding{f("foo/a.php", "1.0"), f("foo/a.php", "3.0"), f("foo/b.php", "1.0")}, 1},
	} {
		var plugins []model.Plugin
		for _, f := range tc.fs {
			kind := model.PluginStandard
			if f.InstalledVersion == "3.0" {
				kind = model.PluginMustUse
			}
			plugins = append(plugins, model.Plugin{Kind: kind, Slug: f.Slug, EntryID: *f.EntryID, Version: &f.InstalledVersion})
		}
		if n := repeated(report.NamesOf(plugins), tc.fs); n != tc.want {
			t.Errorf("%d findings: %d repeated, want %d", len(tc.fs), n, tc.want)
		}
	}
}

func TestActivationTwins(t *testing.T) {
	in := twinSite(oldScan, "1", "1")
	in.Plugins[0].Active, in.Plugins[1].Active = new(false), new(true)
	for _, active := range []bool{false, true} {
		l := Activation{Active: &active}.SelectFindings(sites(in), "", "", true)
		if len(l.BySite) != 1 || len(l.BySite[0].Components) != 1 || l.LeftOut != 1 {
			t.Fatalf("%v: %+v", active, l)
		}
		line := l.BySite[0].Components[0].Line()
		if strings.Contains(line, "must-use") != active || strings.Contains(line, "Delete it if not needed") == active {
			t.Errorf("%v: %s", active, line)
		}
	}
	if len(in.Plugins) != 2 {
		t.Fatal("changed the original inventory")
	}
}
