package fleet

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

func text(t *testing.T, v any, width int) string {
	t.Helper()
	var b strings.Builder
	if err := Render(&b, v, FormatText, report.Options{Now: testNow, Width: width}); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if textfmt.Width(l) > width {
			t.Errorf("wider than %d: %q", width, l)
		}
	}
	return b.String()
}

func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// manySites is a fleet whose sites all have the same findings, one of them
// known to be exploited and one accepted until expires.
func manySites(n int, expires string) []Site {
	var out []Site
	for i := range n {
		name := fmt.Sprintf("workshop-%03d.client-site.example", i)
		in := inv(name, "2026-12-15T09:00:00Z", "6.6.1")
		for _, e := range []string{"twin/a.php", "twin/b.php"} {
			p := pl("twin", "1.0")
			p.EntryID = e
			in.Plugins = append(in.Plugins, p)
		}
		a, b := fd("plugin", "twin", "1.0", "a-twin", "critical", "1.1", "", "Twin"), fd("plugin", "twin", "1.0", "a-twin", "critical", "1.1", "", "Twin")
		a.EntryID, b.EntryID = ptr("twin/a.php"), ptr("twin/b.php")
		core := fd("core", "wordpress", "6.6.1", "a-core", "medium", "6.6.2", "CVE-2026-1000", "Core")
		core.Accepted = &model.Acceptance{Reason: "Reviewed.", Expires: expires}
		withList(in)
		a.KnownExploited = &model.Exploited{CVE: "CVE-2026-1", DateAdded: "2026-12-01"}
		in.Findings = []model.Finding{a, b, core}
		in.Advisories = &model.AdvisoryMeta{Source: "wordfence", FetchedAt: "2026-12-15T05:00:00Z", Attribution: "x", Undetermined: []model.ComponentRef{}}
		out = append(out, Site{Path: name + ".json", Name: name, Inv: in})
	}
	return out
}

// TestSummaryManySites: with hundreds of sites the summary names ten of them in
// a sentence and counts the rest, shows the vulnerable components before the
// long table, and gives a site with a long domain name one line at 100 columns.
func TestSummaryManySites(t *testing.T) {
	s := Summary(manySites(300, "2027-06-30"), testNow)
	out := text(t, s, 100)
	if n := strings.Count(out, "\n"); n > 340 {
		t.Errorf("%d lines for 300 sites", n)
	}
	f := flat(out)
	for _, want := range []string{
		"300 sites: 300 critical findings on 300 sites. 300 possible known vulnerabilities in all on 300 sites, 0 without a fix. 300 repeats from other plugin entry files are excluded",
		"300 findings are known to be exploited by attackers. Deal with them first:", "workshop-009.client-site.example and 290 more.",
	} {
		if !strings.Contains(f, want) {
			t.Errorf("lacks %q:\n%.1500s", want, f)
		}
	}
	top, table := strings.Index(out, "TOP VULNERABLE COMPONENTS"), strings.Index(out, "\nSITES\n")
	if top < 0 || table < top {
		t.Errorf("the components (%d) must come before the table (%d)", top, table)
	}
	for i := range 300 {
		if !strings.Contains(out[table:], fmt.Sprintf("\n  workshop-%03d.client-site.example  6.6.1", i)) {
			t.Fatalf("site %d is not on one line:\n%.3000s", i, out[table:])
		}
	}
	if s.Totals.Repeated != 300 || s.Totals.SitesWithUrgent != 300 {
		t.Errorf("totals = %+v", s.Totals)
	}
}

// TestSummaryHeadlineIsHonest: "no critical or high" is only about what was
// checked, and partial and unchecked sites are counted in every case.
func TestSummaryHeadlineIsHonest(t *testing.T) {
	none := inv("a", "2026-12-15T09:00:00Z", "6.6.1")
	none.Advisories, none.Findings = nil, nil
	low := manySites(1, "2027-06-30")[0]
	low.Inv.Findings = []model.Finding{fd("plugin", "twin", "1.0", "a", "low", "1.1", "", "T")}
	low.Inv.Status = model.StatusPartial
	for want, sites := range map[string][]Site{
		"1 site: none was checked for vulnerabilities. Partial scans: 0. Sites not checked for vulnerabilities: 1.":                                                                                           {{Name: "a", Inv: none}},
		"2 sites: no critical or high findings on the sites that were checked. 1 possible known vulnerability in all on 1 site, 0 without a fix. Partial scans: 1. Sites not checked for vulnerabilities: 1.": {{Name: "a", Inv: none}, low},
	} {
		if f := flat(text(t, Summary(sites, testNow), 100)); !strings.Contains(f, want) {
			t.Errorf("lacks %q:\n%s", want, f)
		}
	}
}

// TestSummaryExpiring: acceptances that end within 30 days are named, once for
// all sites, from the first day of the notice to the last day they count.
func TestSummaryExpiring(t *testing.T) {
	day := func(s string) time.Time {
		d, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return d.Add(12 * time.Hour)
	}
	for now, want := range map[string]int{"2026-12-10": 0, "2026-12-11": 1, "2027-01-10": 1, "2027-01-11": 0} {
		s := Summary(AsOf(manySites(3, "2027-01-10"), day(now)), day(now))
		if len(s.Expiring) != want {
			t.Errorf("%s: %+v", now, s.Expiring)
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			var b strings.Builder
			if err := Render(&b, s, f, report.Options{Now: day(now)}); err != nil {
				t.Fatal(err)
			}
			msg := strings.ReplaceAll(flat(b.String()), "\\", "")
			if got := strings.Contains(msg, "1 acceptance expires within 30 days: WordPress core CVE-2026-1000 on 2027-01-10 (3 sites)."); got != (want == 1) {
				t.Errorf("%s %s: notice shown = %v:\n%.900s", now, f, got, msg)
			}
		}
	}
}

// TestFindingsNameFilesOnce: a plugin with two main files is one site in the
// list, its files are named once, and the headline counts each advisory once per site.
func TestFindingsNameFilesOnce(t *testing.T) {
	sites := manySites(30, "2027-06-30")
	for i := range sites {
		sites[i].Inv.Findings[0].KnownExploited = nil // both files in one block
	}
	out := text(t, Findings(sites, ""), 100)
	if n := strings.Count(out, "twin/a.php"); n != 1 {
		t.Errorf("a file name is there %d times:\n%s", n, out)
	}
	f := flat(out)
	for _, want := range []string{"30 possible known vulnerabilities on 30 sites: 30 critical.", "in several files of the plugin: twin/a.php"} {
		if !strings.Contains(f, want) {
			t.Errorf("lacks %q:\n%s", want, f)
		}
	}
	// Other files on one site are said to be on one site.
	sites[4].Inv.Findings[1].EntryID = ptr("twin/other.php")
	f = flat(text(t, Findings(sites, ""), 100))
	for _, want := range []string{"in several files of the plugin on workshop-000.client-site.example, workshop-001.client-site.example", "and 19 more: twin/a.php, twin/b.php", "in several files of the plugin on workshop-004.client-site.example: twin/a.php, twin/other.php"} {
		if !strings.Contains(f, want) {
			t.Errorf("lacks %q:\n%s", want, f)
		}
	}
}

// TestFindingsExploitedOnly: the list of only what is known to be exploited
// says what it leaves out, and never looks clear without the list of those.
func TestFindingsExploitedOnly(t *testing.T) {
	sites := manySites(2, "2027-06-30")
	l := Findings(sites, MinExploited)
	// One file matches the filter on each site. Neither advisory is hidden.
	if len(l.Findings) != 2 || l.LeftOut != 0 || l.MinSeverity != "exploited" {
		t.Errorf("%d findings, %d left out, %q", len(l.Findings), l.LeftOut, l.MinSeverity)
	}
	for _, s := range sites {
		s.Inv.KnownExploited = nil
		for i := range s.Inv.Findings {
			s.Inv.Findings[i].KnownExploited = nil
		}
	}
	// Both files on each site share one advisory in every count.
	if got := Findings(sites, MinExploited).LeftOut; got != 2 {
		t.Errorf("%d findings left out, want 2", got)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		for min, wants := range map[string][]string{
			MinExploited: {"known to be exploited on the sites that were checked", "2 other open findings are not shown because of --min-severity=exploited.",
				"No site was compared with the list of known exploited vulnerabilities, so this says nothing about them."},
			model.SeverityCritical: nil,
		} {
			var b strings.Builder
			if err := Render(&b, Findings(sites, min), f, opts); err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(flat(b.String()), "\\", "")
			for _, want := range wants {
				if !strings.Contains(got, want) {
					t.Errorf("%s %s lacks %q:\n%s", f, min, want, got)
				}
			}
			if wants == nil && strings.Contains(got, "not shown") {
				t.Errorf("%s %s says something is not shown:\n%s", f, min, got)
			}
		}
	}
}

// TestFindNoMatch: no match says how much was searched and what to try, and
// does not hide that a list is missing or that the version filter did it.
func TestFindNoMatch(t *testing.T) {
	sites := loadFleet(t)
	for _, tc := range []struct {
		typ, slug, version string
		sites              []Site
		want, not          string
	}{
		{"", "no-such-plugin", "", sites, "No match in 6 inventories. Use the plugin's folder name, or try '*no-such-plugin*'. Themes and Composer packages are searched with --type=any.", "0 sites"},
		{"", "no-such-*", "", sites, "Check the spelling of the plugin's folder name.", "'*"},
		{"theme", "nope", "", sites, "Use the theme's folder name, or try '*nope*'.", "--type=any"},
		{"", "vendor/none", "", sites, "No match in 1 inventory. Use the package's full name, vendor/package", ""},
		{"", "contact-form-7", "<1.0", sites, "No match in 6 inventories. 3 sites have it in another version.", "Use the"},
		{"", "vendor/none", "", sites[:1], "No match, but no inventory has the list that was asked for, so this says nothing.", "inventories"},
	} {
		q, err := ParseQuery(tc.typ, tc.slug, tc.version)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			var b strings.Builder
			if err := Render(&b, Search(tc.sites, q), f, opts); err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(flat(b.String()), "\\", "")
			if !strings.Contains(got, tc.want) || tc.not != "" && strings.Contains(got, tc.not) {
				t.Errorf("%s %s %s:\n%s", f, tc.slug, tc.version, got)
			}
		}
	}
}

// TestVersionBranch: 5.x matched nothing without a word; it is refused, with
// the comparison that answers the question.
func TestVersionBranch(t *testing.T) {
	for in, want := range map[string]string{
		"5.x": "--version='<6'", "=5.*": "--version='<6'", "6.4.x": "--version='<6.5'", "v8.X": "--version='<9'", "<5.x.1": "--version='<6'",
		"*": "leave --version out", "x": "leave --version out", "secret-5.x": "such as --version='<8.2.1'",
	} {
		if _, err := ParseConstraint(in); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	for _, in := range []string{"5.0", "1.0-x86", "5.x-dev"} {
		if _, err := ParseConstraint(in); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
}
