package report

import (
	"strconv"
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
		if got := strings.Join((Options{}).coverageLines(inv), " "); got == "" || strings.Contains(got, tc.wrong) {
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
	if len(lines) != 3 || !strings.Contains(got, "tools (plugin, tools.php)") || !strings.Contains(got, "tools (must-use plugin)") || !strings.Contains(got, "tools (plugin, tools/tools.php)") {
		t.Errorf("want the folder and both single files: %s", got)
	}
}

func TestMissingSoftwareWithoutList(t *testing.T) {
	inv := emptySite()
	inv.Extend()
	inv.MissingSoftware = ptr(2)
	if got := strings.Join(CoverageGaps(inv), ", "); !strings.Contains(got, "2 plugins or themes named in composer.lock") {
		t.Errorf("missing count: %s", got)
	}
}

func TestWorkListUrgency(t *testing.T) {
	inv := emptySite()
	inv.Findings = []model.Finding{
		finding("plugin", "z", "1", "a", "medium", "", "Example"),
		finding("plugin", "a", "1", "b", "critical", "2", "Example"),
		finding("plugin", "b", "1", "c", "critical", "", "Example"),
		finding("plugin", "c", "1", "d", "low", "2", "Example"),
	}
	inv.Findings[3].KnownExploited = &model.Exploited{}
	inv.Findings[3].Confidence = model.ConfidenceLow
	var work WorkList
	work.AddSite("", inv, inv.Findings)
	lines := work.Lines()
	for i, prefix := range []string{"Update c ", "Review b ", "Update a ", "Review z "} {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Errorf("want %s at %d: %v", prefix, i, lines)
		}
	}
	if !strings.Contains(lines[0], "highest low, exploited — check") {
		t.Errorf("origin note: %s", lines[0])
	}
}

func TestWorkListHighestUnfixed(t *testing.T) {
	inv := emptySite()
	inv.Findings = []model.Finding{
		finding("plugin", "multi", "1", "a", "critical", "", "Example"),
		finding("plugin", "multi", "1", "b", "high", "1.1", "Example"),
		finding("plugin", "multi", "1", "c", "low", "1.5", "Example"),
	}
	for i, want := range []string{"no fix listed", "at least 1.1", "at least 1.5"} {
		var work WorkList
		work.AddSite("", inv, inv.Findings[:i+1])
		got := work.Lines()[0]
		if !strings.HasPrefix(got, "Review multi (plugin) 1") || !strings.Contains(got, want) ||
			i < 2 && strings.Contains(got, "1.5") || i > 0 && !strings.Contains(got, "highest critical has no fix") {
			t.Errorf("%d: %s", i, got)
		}
	}
}

func TestWorkListVersions(t *testing.T) {
	inv := emptySite()
	for _, v := range []string{"1", "2"} {
		p := plugin("tools", v)
		p.EntryID = "tools/main" + v + ".php"
		inv.Plugins = append(inv.Plugins, p)
		f := finding("plugin", "tools", v, "a", "high", "3", "Example")
		f.EntryID = ptr(p.EntryID)
		inv.Findings = append(inv.Findings, f)
	}
	for _, different := range []bool{false, true} {
		if different {
			inv.Findings[1].FixedVersion = ptr("4")
		}
		var work WorkList
		work.AddSite("", inv, inv.Findings)
		got := work.Lines()
		if len(got) != 1 || strings.Contains(got[0], ") (") || strings.Contains(got[0], "→ at least 3") == different ||
			different && !strings.Contains(got[0], "check each entry") {
			t.Errorf("different targets %t: %v", different, got)
		}
	}
	inv.Findings[0].Severity = "critical"
	inv.Findings[0].FixedVersion = nil
	var work WorkList
	work.AddSite("", inv, inv.Findings)
	if got := work.Lines()[0]; !strings.Contains(got, "highest critical has no fix") || !strings.Contains(got, "check each entry") {
		t.Errorf("different fixes: %s", got)
	}
}

func TestMustUseName(t *testing.T) {
	inv := emptySite()
	p := plugin("tools", "1")
	p.Kind = model.PluginMustUse
	inv.Plugins = []model.Plugin{p}
	inv.Findings = []model.Finding{finding("plugin", "tools", "1", "a", "high", "2", "Example")}
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := string(render(t, inv, format, Options{Width: 240}))
		if strings.Count(out, "tools (must-use plugin)") < 3 {
			t.Errorf("%s: name differs between work list, table and finding", format)
		}
	}
}

func TestOptionalLockReason(t *testing.T) {
	inv := emptySite()
	inv.ScannerVersion = "0.3.1-dev" // 1.2 needs a writer on the 0.3.1 line
	inv.Checks[3].Reason = ptr("optional_not_found")
	for _, version := range []string{"1.0", "1.1", "1.2"} {
		switch version {
		case "1.1":
			inv.Extend()
		case "1.2":
			inv.Extend12()
		}
		if err := Validate(inv); (err == nil) != (version == "1.2") {
			t.Errorf("%s: %v", version, err)
		}
	}
	inv.Checks[3].Status = model.CheckFailed
	inv.Status = model.StatusPartial
	if Validate(inv) == nil {
		t.Error("optional absence on a failed check")
	}
	inv.Checks[3].Status = model.CheckSkipped
	inv.Status = model.StatusComplete
	inv.Composer = []model.ComposerPackage{}
	inv.MissingSoftware = ptr(0)
	if Validate(inv) == nil {
		t.Error("optional absence with a package list")
	}
}

func TestCoverageGapDetails(t *testing.T) {
	inv := partialSeveral()
	inv.Checks[4].Reason = ptr(model.ReasonUndetermined)
	got := strings.Join(CoverageGaps(inv), "\n")
	if strings.Contains(got, "advisories partial (undetermined)") ||
		!strings.Contains(got, "hello-dolly (plugin, hello-dolly/hello-dolly.php): version could not be compared") ||
		!strings.Contains(got, "1 symbolic link") {
		t.Errorf("want the entry and skipped count, without a second alert for the same check: %s", got)
	}
}

func TestWorkListSpellings(t *testing.T) {
	inv := emptySite()
	for i, v := range []string{"1.2", "v1.2"} {
		p := plugin("tools", v)
		p.EntryID = "tools/main" + strconv.Itoa(i) + ".php"
		inv.Plugins = append(inv.Plugins, p)
		f := finding("plugin", "tools", v, "a", "high", []string{"1.3", "v1.3"}[i], "Example")
		f.EntryID = ptr(p.EntryID)
		inv.Findings = append(inv.Findings, f)
	}
	var work WorkList
	work.AddSite("", inv, inv.Findings)
	got := work.Lines()
	if len(got) != 1 || !strings.HasPrefix(got[0], "Update tools (plugin) 1.2 → at least 1.3:") || strings.Contains(got[0], "check each entry") {
		t.Errorf("one release in two spellings: %v", got)
	}
	// 1.2 and 1.2.0 can be different tags of a plugin.
	inv.Plugins[1].Version, inv.Findings[1].InstalledVersion, inv.Findings[1].FixedVersion = ptr("1.2.0"), "1.2.0", ptr("1.3.0")
	work = WorkList{}
	work.AddSite("", inv, inv.Findings)
	if got = work.Lines(); len(got) != 1 || !strings.Contains(got[0], "multiple versions") || !strings.Contains(got[0], "check each entry") {
		t.Errorf("two tags: %v", got)
	}
}

func TestSharedAdvisories(t *testing.T) {
	var fs []model.Finding
	for i, file := range []string{"tools/a.php", "tools/b.php", "tools/c.php"} {
		for _, id := range []string{"first", "second"} {
			version := "1.0"
			if i == 2 {
				version = "1.1"
			}
			fs = append(fs, model.Finding{ComponentType: "plugin", Slug: "tools", EntryID: &file, InstalledVersion: version, AdvisoryID: id})
		}
	}
	names := NamesOf(nil)
	rows := names.rows(fs)
	if len(rows) != 4 || !strings.Contains(names.Finding(rows[0]), "2 plugin files") || strings.Contains(names.Finding(rows[2]), "plugin files") {
		t.Errorf("got %d rows, first %s", len(rows), names.Finding(rows[0]))
	}
}

func TestCoverageStatusAndGaps(t *testing.T) {
	var totals CoverageTotals
	for _, reason := range []string{model.ReasonNotFound, model.ReasonOptionalNotFound} {
		inv := emptySite()
		inv.Checks[3].Status, inv.Checks[3].Reason = model.CheckSkipped, &reason
		totals.Add(inv)
	}
	if s := totals.String(); !strings.Contains(s, "2 of 2 scans complete") || !strings.Contains(s, "1 site with gaps") {
		t.Error(s)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := squash(string(render(t, baseInventory(), f, Options{})))
		if !strings.Contains(out, "Vulnerability data: not used.") || strings.Contains(out, "not used —") {
			t.Error(out)
		}
		out = squash(string(render(t, partialSeveral(), f, Options{})))
		if !strings.Contains(out, "3 checks are partial and 2 checks failed") {
			t.Errorf("%s: %.400s", f, out)
		}
	}
}

func TestFailedAdvisoryCheck(t *testing.T) {
	inv := baseInventory()
	inv.Status = model.StatusPartial
	inv.Checks[4].Status, inv.Checks[4].Reason = model.CheckFailed, ptr(model.ReasonDeadline)
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := squash(string(render(t, inv, f, Options{})))
		if !strings.Contains(out, "Vulnerability check failed") || strings.Contains(out, "no advisory dataset") || strings.Contains(out, "check not run") {
			t.Errorf("%s: %.650s", f, out)
		}
	}
}
