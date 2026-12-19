package report

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestCoverage(t *testing.T) {
	for _, f := range []Format{FormatText, FormatMarkdown} {
		for _, tc := range []struct {
			inv  *model.Inventory
			want []string
		}{
			{baseInventory(), []string{"Inventory: complete", "Versions: 1 of 1", "Vulnerability data: not used"}},
			{partialSeveral(), []string{"Inventory: partial", "themes", "Versions: 2 of 4", "stale", "15 days"}},
			{largeSite(), []string{"352 of 358", "3 more", "Composer: not used"}},
			{exploitedSite(), []string{"core/plugins/themes", "Composer: used", "exploited list: used"}},
		} {
			out := strings.Join(strings.Fields(string(render(t, tc.inv, f, Options{}))), " ")
			for _, s := range tc.want {
				if !strings.Contains(out, s) {
					t.Errorf("%s: missing %q", f, s)
				}
			}
		}
		if out := string(render(t, emptySite(), f, Options{})); strings.Contains(strings.ToLower(out), "coverage") {
			t.Errorf("%s: extra coverage", f)
		}
	}
}

func TestWorkList(t *testing.T) {
	inv := emptySite()
	for _, name := range []string{"tools/a.php", "tools/b.php"} {
		p := plugin("tools", "1.0")
		p.EntryID, p.OriginHint = name, model.OriginCustomUpdateSource
		inv.Plugins = append(inv.Plugins, p)
		for _, sev := range []string{"critical", "high"} {
			f := finding("plugin", "tools", "1.0", "a-"+sev, sev, "2.0", "Example")
			f.EntryID, f.Confidence = ptr(name), model.ConfidenceLow
			inv.Findings = append(inv.Findings, f)
		}
	}
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(string(render(t, inv, format, Options{Width: 240}))), " ")
		if strings.Count(out, "Update tools (plugin) 1.0 → at least 2.0") != 1 || !strings.Contains(out, "2 advisories, highest critical") || !strings.Contains(out, "check the plugin's origin first") || strings.Index(out, "Update tools") > strings.Index(out, "tools/a.php") || !strings.Contains(out, "tools/b.php") {
			t.Errorf("%s: missing work or detail: %s", format, out)
		}
	}
}

func TestCoverageTotals(t *testing.T) {
	// All components have versions and the data is current. The check
	// still left a comparison open.
	inv := emptySite()
	inv.Status = model.StatusPartial
	inv.Checks[4].Status = model.CheckPartial
	inv.Checks[4].Reason = ptr(model.ReasonUnknownVersion)
	var totals CoverageTotals
	totals.Add(inv)
	totals.Add(emptySite())
	if got := totals.String(); !strings.Contains(got, "1 site with gaps") {
		t.Errorf("missing partial check: %s", got)
	}
}

func TestCoverageCheckStatus(t *testing.T) {
	inv := emptySite()
	for _, tc := range []struct{ status, wrong string }{
		{model.CheckStale, "current"},
		{model.CheckFailed, ": used"},
	} {
		inv.Checks[4].Status = tc.status
		if got := strings.Join(coverageLines(inv), " "); got == "" || strings.Contains(got, tc.wrong) {
			t.Errorf("%s: %s", tc.status, got)
		}
	}
}

func TestWorkListSharedSlug(t *testing.T) {
	inv := emptySite()
	folder := plugin("tools", "1.0")
	single := folder
	single.EntryID = "tools.php"
	must := single
	must.Kind = model.PluginMustUse
	inv.Plugins = []model.Plugin{folder, single, must}
	// The matcher writes one finding for the two identical entry IDs
	// at the same version. Both copies need attention.
	for _, p := range []model.Plugin{folder, single} {
		f := finding("plugin", "tools", "1.0", "a", "high", "2.0", "Example")
		f.EntryID = ptr(p.EntryID)
		inv.Findings = append(inv.Findings, f)
	}
	var work WorkList
	work.AddSite("", inv, inv.Findings)
	lines := work.Lines()
	got := strings.Join(lines, "\n")
	if len(lines) != 3 || !strings.Contains(got, "tools (plugin, tools.php)") || !strings.Contains(got, "tools (must-use plugin)") || !strings.Contains(got, "tools (plugin)") {
		t.Errorf("want the folder and both single files: %s", got)
	}
}
