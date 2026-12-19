package fleet

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

var (
	// plainCount finds a number of four or more digits without separators.
	plainCount = regexp.MustCompile(`\b[0-9]{4,}\b`)
	isoDate    = regexp.MustCompile(`\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b`)
)

// TestCountsHaveSeparators: every count in the text and Markdown fleet views
// has thousands separators; JSON and CSV keep plain digits.
func TestCountsHaveSeparators(t *testing.T) {
	names := make([]string, 1234)
	for i := range names {
		names[i] = fmt.Sprintf("s-%d-%d", i/100, i%100)
	}
	sev := report.SeverityCounts{Critical: 1001, High: 1002, Medium: 1003, Low: 1004, Unknown: 1005}
	summary := FleetSummary{
		Sites: []SiteSummary{{Name: "acme", File: "acme.json", WordPress: ptr("6.7.1"), Plugins: ptr(1006), Themes: ptr(1007), Findings: &sev,
			Status: model.StatusPartial, WithoutFix: ptr(1008), IncompleteChecks: []string{}, CollectedAt: "2026-12-15T09:00:00Z", DatasetFetchedAt: ptr("2026-12-14T09:00:00Z")}},
		Totals:       Totals{Sites: 1234, Partial: 1235, NoDataset: 1236, SitesWithFindings: 1237, Plugins: 1238, Themes: 1239, Findings: sev, WithoutFix: 1240, SitesWithUrgent: 1241, Repeated: 1242},
		CoreVersions: []VersionCount{{Version: ptr("6.7.1"), Count: 1241, Sites: names}},
		Attribution:  []string{},
	}
	comps := ComponentMatrix{SiteCount: 1234}
	find := FindResult{NotChecked: []NotChecked{}, Attribution: []string{}}
	diff := DiffResult{Site: "acme", BeforeAt: "2026-12-14T09:00:00Z", AfterAt: "2026-12-15T09:00:00Z", FindingsCompared: true}
	list := FindingList{}
	for i, n := range names {
		summary.TopComponents = append(summary.TopComponents, ComponentExposure{ComponentType: "plugin", Slug: n, Sites: names, Findings: 1242, Worst: "high", FixedIn: ptr("2.0")})
		comps.Components = append(comps.Components, ComponentUsage{ComponentType: "plugin", Slug: n, Sites: 1243,
			Versions: []VersionCount{{Version: ptr("2.0"), Count: 1244}, {Version: ptr("1.0"), Count: 1}}})
		find.Hits = append(find.Hits, Hit{Site: n, ComponentType: "plugin", Slug: "forms", Version: ptr("1.0"), Findings: ptr(1245), Worst: "high"})
		find.NotChecked = append(find.NotChecked, NotChecked{Site: n, List: "themes"})
		f := fd("plugin", "forms", "1.0", fmt.Sprintf("a-%d-%d", i/100, i%100), "high", "2.0", "", "T")
		diff.New, diff.Resolved = append(diff.New, f), append(diff.Resolved, f)
		list.Findings = append(list.Findings, FleetFinding{Site: n, Finding: f})
	}

	for name, tc := range map[string]struct {
		view     any
		text, md []string
	}{
		"summary": {summary,
			[]string{"1,234 sites: 1,001 critical and 1,002 high findings on 1,241 sites. 4,010 possible known vulnerabilities in all on 1,237 sites, 1,240 without a fix. 1,242 repeats from other plugin entry files are excluded", "Partial scans: 1,235. Sites not checked for vulnerabilities: 1,236.",
				"1,006 1,007 1,001 1,002 1,003 1,004 partial", "TOTAL 1,238 1,239 1,001 1,002 1,003 1,004",
				"plugin s-0-0 1,234 high 1,242 at least 2.0", "1,219 more;", "6.7.1 1,241"},
			[]string{"**Sites:** 1,234", "**With possible known vulnerabilities:** 1,237", "**Partial scans:** 1,235", "**Not checked for vulnerabilities:** 1,236",
				"4,010 (1,001 critical, 1,002 high, 1,003 medium, 1,004 low; 1,240 without a fix)",
				"| 1,006 | 1,007 | 1,001 | 1,002 | 1,003 | 1,004 | 1,005 |", "| **1,238** | **1,239** | **1,001** | **1,002** | **1,003** | **1,004** | **1,005** | 1,235 partial |",
				"| 1,234 | High | 1,242 |", "| 6.7.1 | 1,241 |"}},
		"find": {find,
			[]string{"1,234 matches on 1,234 sites", "1,245 (high)", "1,234 sites could not answer"},
			[]string{"1,234 matches on 1,234 sites", "1,245 (high)", "1,234 sites could not answer"}},
		"components": {comps,
			[]string{"1,234 with version drift", "1,243 2.0 (1,244), 1.0 (1)"},
			[]string{"1,234 components listed; 1,234 with version drift", "| 1,243 | 2.0 (1,244), 1.0 (1) |"}},
		"diff":     {diff, []string{"1,234 resolved, 1,234 new."}, []string{"1,234 resolved, 1,234 new."}},
		"findings": {list, []string{"1,234 possible known vulnerabilities on 1,234 sites: 1,234 high."}, nil},
	} {
		for f, wants := range map[Format][]string{FormatText: tc.text, FormatMarkdown: tc.md} {
			var b bytes.Buffer
			if err := Render(&b, tc.view, f, report.Options{Now: testNow, Width: 160}); err != nil {
				t.Fatal(err)
			}
			flat := strings.Join(strings.Fields(b.String()), " ")
			for _, want := range wants {
				if !strings.Contains(flat, want) {
					t.Errorf("%s %s lacks %q", name, f, want)
				}
			}
			if m := plainCount.FindAllString(isoDate.ReplaceAllString(b.String(), ""), -1); len(m) > 0 {
				t.Errorf("%s %s has counts without separators: %q", name, f, m[:min(len(m), 12)])
			}
		}
	}
	summary.TopComponents = nil // 1,234 times 1,234 site names are over the JSON limit
	for f, want := range map[Format]string{FormatJSON: `"critical": 1001`, FormatCSV: ",1006,1007,1001,1002,1003,1004,1005,"} {
		var b bytes.Buffer
		if err := Render(&b, summary, f, report.Options{Now: testNow}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), want) {
			t.Errorf("summary %s lacks the plain numbers %q", f, want)
		}
	}
}
