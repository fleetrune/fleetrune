package fleet

import (
	"slices"
	"strings"
	"testing"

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
