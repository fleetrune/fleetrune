package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// twoMainFiles is a scan of a plugin folder with two main files, each with the
// finding of one advisory while the version is below 2.0.1.
func twoMainFiles(at, version string) *model.Inventory {
	in := inv("acme", at, "6.6.1")
	in.Advisories = meta(at)
	in.Findings = []model.Finding{}
	for _, entry := range []string{"tools/tools-cli.php", "tools/tools.php"} {
		p := pl("tools", version)
		p.EntryID = entry
		in.Plugins = append(in.Plugins, p)
		if version == "2.0.0" {
			f := fd("plugin", "tools", version, "wf-tools", "high", "2.0.1", "CVE-2026-90010", "Tools <= 2.0.0 - Missing Authorization")
			f.EntryID = ptr(entry)
			in.Findings = append(in.Findings, f)
		}
	}
	return in
}

// TestDiffTellsMainFilesApart: a plugin with two main files has two rows in a
// scan, one per file. The diff tells them apart the same way, so that no two
// rows look alike and every count is of rows that differ.
func TestDiffTellsMainFilesApart(t *testing.T) {
	b, a := twoMainFiles(oldScan, "2.0.0"), twoMainFiles(newScan, "2.0.1")
	two := Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a})
	dirs := DiffFleets(sites(b), sites(a), false, nil)
	// A downgrade brings the findings back as new ones.
	rb, ra := twoMainFiles(oldScan, "2.0.1"), twoMainFiles(newScan, "2.0.0")
	for name, out := range map[string]string{
		"text":            rendered(t, two, FormatText),
		"markdown":        rendered(t, two, FormatMarkdown),
		"fleet text":      rendered(t, dirs, FormatText),
		"fleet markdown":  rendered(t, dirs, FormatMarkdown),
		"reverse text":    rendered(t, Diff(Site{Name: "acme", Inv: rb}, Site{Name: "acme", Inv: ra}), FormatText),
		"reverse fleet":   rendered(t, DiffFleets(sites(rb), sites(ra), false, nil), FormatText),
		"reverse fleetmd": rendered(t, DiffFleets(sites(rb), sites(ra), false, nil), FormatMarkdown),
	} {
		var rows []string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "tools") && !strings.Contains(l, "Tools <=") && !strings.Contains(l, "example.test") {
				rows = append(rows, strings.Join(strings.Fields(l), " "))
			}
		}
		seen := map[string]bool{}
		for _, r := range rows {
			if seen[r] {
				t.Errorf("%s: row twice: %q\n%s", name, r, out)
			}
			seen[r] = true
		}
		for _, entry := range []string{"tools/tools-cli.php", "tools/tools.php"} {
			if !strings.Contains(out, entry) {
				t.Errorf("%s: %s not named\n%s", name, entry, out)
			}
		}
	}
	// The fleet view joins the same change on several sites, never the
	// changes of two files.
	if got := rendered(t, dirs, FormatText); !strings.Contains(got, "2 resolved") || strings.Count(got, "CVE-2026-90010") != 2 {
		t.Errorf("fleet: want 2 resolved in 2 rows\n%s", got)
	}
}

// TestDiffOneMainFileOfTwo: when only one of two main files changed, its row
// still says which, as scan does when two plugins share a slug.
func TestDiffOneMainFileOfTwo(t *testing.T) {
	b, a := twoMainFiles(oldScan, "2.0.0"), twoMainFiles(newScan, "2.0.0")
	a.Plugins[1].Version = ptr("2.0.1")
	a.Findings = a.Findings[:1]
	out := rendered(t, Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a}), FormatText)
	if !strings.Contains(out, "tools/tools.php") || strings.Contains(out, "tools/tools-cli.php") {
		t.Errorf("want only tools/tools.php named\n%s", out)
	}
	// A plugin whose slug is not shared keeps its short row.
	b, a = scanOf("acme", oldScan, cf7Crit("5.3.1")), scanOf("acme", newScan)
	a.Plugins = []model.Plugin{pl("contact-form-7", "5.3.2")}
	if out := rendered(t, Diff(Site{Name: "acme", Inv: b}, Site{Name: "acme", Inv: a}), FormatText); strings.Contains(out, "contact-form-7/contact-form-7.php") {
		t.Errorf("entry named without need\n%s", out)
	}
}

// TestFindingsMarkdownTellsMainFilesApart: the Markdown table of fleet
// findings has a row per finding, so it names the file where two rows would
// look the same. The text view joins them in one block and names both files.
func TestFindingsMarkdownTellsMainFilesApart(t *testing.T) {
	out := rendered(t, Findings(sites(twoMainFiles(oldScan, "2.0.0")), ""), FormatMarkdown)
	for _, entry := range []string{"tools (plugin, tools/tools-cli.php)", "tools (plugin, tools/tools.php)"} {
		if !strings.Contains(out, entry) {
			t.Errorf("%s not named\n%s", entry, out)
		}
	}
	solo := rendered(t, Findings(sites(scanOf("acme", oldScan, cf7Crit("5.3.1"))), ""), FormatMarkdown)
	if strings.Contains(solo, "contact-form-7.php") {
		t.Errorf("entry named without need\n%s", solo)
	}
}

func TestWorkListBySite(t *testing.T) {
	a, b := twoMainFiles(oldScan, "2.0.0"), twoMainFiles(oldScan, "2.0.0")
	b.Label = ptr("shop")
	b.Findings[1].Confidence = model.ConfidenceLow
	all := sites(a, b)
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(rendered(t, Findings(all, ""), format)), " ")
		if strings.Count(out, "Update tools (plugin)") != 2 || strings.Count(out, "1 advisory, highest high") != 2 || !strings.Contains(out, "check the plugin's origin first") {
			t.Errorf("%s: %s", format, out)
		}
		if filtered := rendered(t, Findings(all, "critical"), format); strings.Contains(filtered, "Update tools") {
			t.Errorf("%s: hidden finding shown", format)
		}
		if summary := rendered(t, Summary(all, testNow), format); strings.Contains(summary, "Coverage:") {
			t.Errorf("%s: unexpected coverage", format)
		}
		gap := twoMainFiles(oldScan, "2.0.0")
		gap.Plugins = append(gap.Plugins, pl("extra", ""))
		if summary := rendered(t, Summary(sites(gap, b), testNow), format); !strings.Contains(summary, "Coverage: 2 of 2") {
			t.Errorf("%s: missing coverage", format)
		}
	}
}

func TestMustUseFindings(t *testing.T) {
	i := twoMainFiles(oldScan, "2.0.0")
	i.Plugins = i.Plugins[:1]
	i.Findings = i.Findings[:1]
	i.Plugins[0].Kind = model.PluginMustUse
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := rendered(t, Findings(sites(i), ""), format)
		if strings.Count(out, "tools (must-use plugin)") < 2 {
			t.Errorf("%s: work list and finding should name the must-use plugin", format)
		}
	}
}

func TestFilteredWorkList(t *testing.T) {
	i := twoMainFiles(oldScan, "2.0.0")
	i.Findings = i.Findings[:1]
	top := i.Findings[0]
	top.Severity, top.FixedVersion, top.AdvisoryID = "critical", nil, "no-fix"
	i.Findings = append(i.Findings, top)
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := rendered(t, Findings(sites(i), "critical"), format)
		if !strings.Contains(out, "Review tools (plugin, tools/tools-cli.php)") || strings.Contains(out, "2.0.1") {
			t.Errorf("%s: wrong entry or hidden target: %s", format, out)
		}
	}
}
