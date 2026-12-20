package fleet

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

func TestReleaseGroups(t *testing.T) {
	makeSite := func(name, latest string) Site {
		r := &model.Release{State: model.ReleaseAvailable, Latest: model.Str(latest)}
		p := model.Plugin{Slug: "demo", Version: model.Str("1"), Release: r}
		return Site{Name: name, Inv: &model.Inventory{ReleaseData: &model.ReleaseMeta{}, WordPress: model.WordPress{Version: model.Str("1"), Release: &model.CoreRelease{State: r.State, Latest: latest}}, Plugins: []model.Plugin{p, p}}}
	}
	list := Updates([]Site{makeSite("b", "3"), makeSite("a", "3"), makeSite("c", "2"), {Name: "d", Inv: &model.Inventory{}}})
	if list.Coverage.Total != 10 || list.Coverage.Known != 9 || list.Coverage.NoData != 1 || len(list.Components) != 5 {
		t.Fatal(list)
	}
	row := list.Components[1]
	if row.Slug != "demo" || *row.Latest != "3" || row.Versions[0].Count != 2 || !slices.Equal(row.SitesBehind, []string{"a", "b"}) {
		t.Fatal(row)
	}
}

func TestReleaseCSVBehindByVersion(t *testing.T) {
	var sites []Site
	for _, v := range []string{"1", "2"} {
		state := model.ReleaseAvailable
		if v == "2" {
			state = model.ReleaseCurrent
		}
		sites = append(sites, Site{Name: "site" + v, Inv: &model.Inventory{
			ReleaseData: &model.ReleaseMeta{},
			WordPress:   model.WordPress{Version: &v, Release: &model.CoreRelease{State: state, Latest: "2"}},
		}})
	}
	data, err := renderCSV(Updates(sites), report.Options{})
	if err != nil || !strings.Contains(string(data), ",1,1,site1,site1,") || !strings.Contains(string(data), ",2,1,site2,,") {
		t.Fatalf("%v: %s", err, data)
	}
}

func TestReleaseCoreGroups(t *testing.T) {
	var sites []Site
	for _, v := range []string{"6.7.1", "6.7.2", "6.8"} {
		branch := "6.7.2"
		if v == "6.8" {
			branch = "6.8.1"
		}
		sites = append(sites, Site{Name: "site" + v, Inv: &model.Inventory{
			ReleaseData: &model.ReleaseMeta{}, WordPress: model.WordPress{Version: &v, Release: &model.CoreRelease{Latest: "7.0", BranchLatest: &branch, State: model.ReleaseAvailable}},
		}})
	}
	summary := Summary(sites, time.Time{})
	data, err := renderCSV(summary, report.Options{})
	if err != nil || !strings.Contains(string(data), "updates,core_behind,core_newer_major") || strings.Count(string(data), ",1,2,1\r\n") != 3 {
		t.Errorf("%v: %s", err, data)
	}
	list := Updates(sites)
	if len(list.Components) != 3 || !strings.Contains(list.overview(), "2 behind on their own branch") || !strings.Contains(list.overview(), "1 current on their branch") {
		t.Error(list.overview(), list.Components)
	}
	for _, format := range []Format{FormatText, FormatMarkdown, FormatJSON} {
		var out strings.Builder
		if err := Render(&out, list, format, report.Options{Width: 180}); err != nil {
			t.Fatal(err)
		}
		want := []string{"6.7.2", "6.8.1", "behind on own branch", "current on branch, newer major available"}
		if format == FormatJSON {
			want = []string{`"branch_latest": "6.8.1"`, `"branch_status": "behind"`, `"branch_status": "newer_major"`, `"core_behind": 2`, `"core_newer_major": 1`}
		}
		for _, s := range want {
			if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), s) {
				t.Errorf("%s: missing %q in %s", format, s, out.String())
			}
		}
	}
	data, err = renderCSV(list, report.Options{})
	if err != nil || !strings.Contains(string(data), "branch_latest,branch_status") || !strings.Contains(string(data), "6.7.2,behind") || !strings.Contains(string(data), "6.7.2,newer_major") {
		t.Errorf("%v: %s", err, data)
	}
}

// Spellings of one release share a row, as in the other fleet views. A
// different tag that only ties in release order gets its own.
func TestReleaseSpellings(t *testing.T) {
	makeSite := func(name, version, state string) Site {
		p := model.Plugin{Slug: "demo", EntryID: "demo/demo.php", Kind: model.PluginStandard, Version: model.Str(version),
			Release: &model.Release{State: state, Latest: model.Str("2.0")}}
		return Site{Name: name, Inv: &model.Inventory{ReleaseData: &model.ReleaseMeta{}, Plugins: []model.Plugin{p}}}
	}
	list := Updates([]Site{
		makeSite("a", "v1.5", model.ReleaseAvailable), makeSite("b", "1.5", model.ReleaseAvailable),
		makeSite("c", "2.0.0", model.ReleaseNotComparable), makeSite("d", "1.5.0", model.ReleaseAvailable),
	})
	var compared ComponentRelease
	for _, c := range list.Components {
		if c.Slug == "demo" && c.Coverage == "compared" {
			compared = c
		}
	}
	if len(compared.Versions) != 2 || compared.Versions[0].Count != 2 || deref(compared.Versions[0].Version) != "1.5" || len(compared.Versions[0].Spellings) != 2 {
		t.Fatalf("%+v", compared.Versions)
	}
	data, err := renderCSV(list, report.Options{})
	if err != nil || !strings.Contains(string(data), ",note,also_written\r\n") || !strings.Contains(string(data), ",1.5,2,a; b,a; b,") || !strings.Contains(string(data), ",v1.5\r\n") {
		t.Fatalf("%v: %s", err, data)
	}
	var out strings.Builder
	if err := Render(&out, list, FormatText, report.Options{Width: 200}); err != nil || !strings.Contains(out.String(), "1.5 (also written v1.5)") {
		t.Fatalf("%v: %s", err, out.String())
	}
}

func TestReleaseJSONFields(t *testing.T) {
	list := Updates([]Site{{Name: "demo", Inv: &model.Inventory{}}})
	out := rendered(t, list, FormatJSON)
	for _, key := range []string{"branch_latest", "branch_status", "note"} {
		if !strings.Contains(out, `"`+key+`": null`) {
			t.Errorf("missing null %s in %s", key, out)
		}
	}
	golden(t, "updates.json", list, FormatJSON, opts)
}

func TestUpdatesSeveralEntries(t *testing.T) {
	p := model.Plugin{Slug: "sample", Version: model.Str("1.0"), Release: &model.Release{
		Latest: model.Str("2.0"), State: model.ReleaseAvailable, Note: model.Str(model.ReleaseMainUnknown),
	}}
	q := p
	p.EntryID, q.EntryID = "sample/a.php", "sample/b.php"
	q.Version = model.Str("1.2")
	list := Updates([]Site{{Name: "one", Inv: &model.Inventory{Plugins: []model.Plugin{p, q}}}})
	out := rendered(t, list, FormatText)
	for _, want := range []string{"1 update on 1 site", "1.0 (1)", "1.2 (1)", "main file unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s: %s", want, out)
		}
	}
}

func TestInstalledCountsFit(t *testing.T) {
	c := ComponentRelease{ComponentType: "plugin", Slug: "long-name-for-a-plugin", Latest: model.Str("7.0.0"), SitesBehind: []string{strings.Repeat("site, ", 12)}}
	for _, v := range []string{"6.7.0", "6.7.1", "6.7.2", "6.7.3"} {
		c.Versions = append(c.Versions, VersionCount{Version: &v, Count: 2})
	}
	out := rendered(t, ReleaseList{Components: []ComponentRelease{c}}, FormatText)
	for _, v := range c.Versions {
		if !strings.Contains(out, *v.Version+" (2)") {
			t.Fatal(out)
		}
	}
	for line := range strings.SplitSeq(out, "\n") {
		if len(line) > 100 {
			t.Error(line)
		}
	}
}

func TestReleaseWording(t *testing.T) {
	l := ReleaseList{Coverage: report.ReleaseCoverage{Total: 20, NotListed: 2, OwnSource: 18}}
	for _, want := range []string{"2 missing from the WordPress.org list", "18 items could not be checked"} {
		if !strings.Contains(l.rest(), want) {
			t.Error(l.rest())
		}
	}
	for state, want := range map[string]string{model.ReleaseOwnSource: "could not be checked", model.ReleaseNotListed: "missing from the WordPress.org list"} {
		if got := (ComponentRelease{Coverage: state}).listedText(); got != want {
			t.Error(got)
		}
	}
}
