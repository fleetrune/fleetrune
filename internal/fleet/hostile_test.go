package fleet

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/fleetrune/fleetrune/internal/model"
)

// hostileFile is a file name an attacker who can drop inventory files (or a
// careless rsync) could produce. File names are not validated like labels,
// so it carries terminal escapes, bidi overrides, a zero-width character,
// markdown and CSV formula syntax.
const hostileFile = "=evil\x1b[2J\x1b]0;pwn\x07\u202eabc\u200b|<b>x<i>[l](https:e.test)@team www.e.test.json"

// hostileLabel is the worst a valid label can carry: markup, autolink and
// mention triggers, a CSV formula start. Control and format characters are
// rejected by Validate, so they only arrive through file names.
const hostileLabel = "=cmd| <b>bold</b> [x](javascript:alert(1)) *em* _u_ `code` @team https://evil.test www.evil.test"

// TestHostileNamesEveryView feeds hostile site names (from a file name and
// from a label) into every fleet view and format, and checks that no
// control or format character and no live markup reaches the output.
func TestHostileNamesEveryView(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file names with control characters are not allowed on Windows")
	}
	dir := t.TempDir()
	acme, err := os.ReadFile(filepath.Join(invDir, "acme-shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	dental, err := os.ReadFile(filepath.Join(invDir, "dental.json")) // no label
	if err != nil {
		t.Fatal(err)
	}
	labelled := bytes.Replace(acme, []byte(`"label": "acme-shop"`), []byte(`"label": "`+hostileLabel+`"`), 1)
	if bytes.Equal(labelled, acme) {
		t.Fatal("label not replaced")
	}
	paths := []string{
		writeFile(t, dir, hostileFile, dental),
		writeFile(t, dir, "labelled.json", labelled),
		writeFile(t, dir, "plain.json", acme),
	}
	sites, errs := Load(paths)
	if len(errs) != 0 || len(sites) != 3 {
		t.Fatalf("load: %v", errs)
	}
	for _, s := range sites {
		checkClean(t, "Site.Name", s.Name)
	}
	// Make the hostile-file site show up in finding and diff views too.
	sites[0].Inv.Advisories = sites[1].Inv.Advisories
	sites[0].Inv.Findings = append([]model.Finding{}, sites[2].Inv.Findings...)
	for i := range sites[0].Inv.Findings {
		sites[0].Inv.Findings[i].InstalledVersion = "5.3.1"
	}
	q, err := ParseQuery("any", "*", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sites {
		s.Inv.WPCLI = &model.WPCLIMeta{File: "list.json", ExportedAt: s.Inv.CollectedAt}
		s.Inv.PluginCoverage = &model.PluginCoverage{Plugins: []string{"private"}, Themes: []string{}}
	}
	detail := Coverage(sites)
	detail.BySite = true
	views := map[string]any{
		"coverage":      Coverage(sites),
		"coverage-site": detail,
		"summary":       Summary(sites, testNow),
		"find":          Search(sites, q),
		"components":    Components(sites, false),
		"findings":      Findings(sites, ""),
		"diff":          Diff(sites[1], sites[0]),
		"diff2":         Diff(sites[0], sites[1]),
		"fleetdiff":     DiffFleets(sites[1:2], sites[:1], false, []string{"x.json"}),
		"fleetdiff2":    DiffSites(sites[0], sites[1], true),
		"fleetdiff3":    DiffFleets(sites, sites[1:], false, nil).Filter(model.SeverityHigh, true),
	}
	for name, v := range views {
		for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV} {
			var buf bytes.Buffer
			if err := Render(&buf, v, f, opts); err != nil {
				t.Fatalf("%s/%s: %v", name, f, err)
			}
			out := buf.String()
			where := name + "/" + string(f)
			checkClean(t, where, strings.ReplaceAll(out, "\r\n", "\n"))
			if !strings.Contains(out, "evil") && !(f == FormatCSV && strings.HasPrefix(name, "diff")) && !(f != FormatCSV && name == "components") {
				// The diff CSV and the component tables have no site column.
				t.Errorf("%s: the hostile site is missing from the output", where)
			}
			switch f {
			case FormatMarkdown:
				for _, live := range []string{"<b>", "](javascript", "](https", "| <b", " @team", "https://evil", "www.evil", "www.e.test"} {
					if liveIn(out, live) {
						t.Errorf("%s: live markup %q in output:\n%s", where, live, out)
					}
				}
			case FormatCSV:
				for _, line := range strings.Split(out, "\r\n") {
					if strings.HasPrefix(line, "=") {
						t.Errorf("%s: formula cell at line start: %q", where, line)
					}
				}
			}
		}
	}
}

// liveIn reports whether pat occurs in s without a backslash escape
// before its first character.
func liveIn(s, pat string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], pat)
		if j < 0 {
			return false
		}
		if k := i + j; k == 0 || s[k-1] != '\\' {
			return true
		}
		i += j + 1
	}
}

// checkClean fails when s contains a control character other than newline
// or a Unicode format (Cf) character such as a bidi override.
func checkClean(t *testing.T, where, s string) {
	t.Helper()
	for _, r := range s {
		if (r < 0x20 && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.Is(unicode.Cf, r) {
			t.Errorf("%s: unsafe character %U in %q", where, r, s)
			return
		}
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"acme":                   "acme",
		"a\x1b[2Jb":              "a[2Jb",
		"\u202eevil\u200b":       "evil",
		"  two   words \n":       "two words",
		"\x00\x01":               "(unnamed)",
		strings.Repeat("x", 300): strings.Repeat("x", 100),
		"Bäckerei Müller":        "Bäckerei Müller",
	} {
		if got := SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseQueryDefaultType(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"", "woocommerce"}:     model.ComponentPlugin,
		{"", "woo*"}:            model.ComponentPlugin,
		{"", "roots/wordpress"}: TypeComposer,
		{"any", "akismet"}:      TypeAny,
		{"theme", "astra"}:      model.ComponentTheme,
	} {
		q, err := ParseQuery(in[0], in[1], "")
		if err != nil || q.Type != want {
			t.Errorf("ParseQuery(%q, %q) = %q, %v; want %q", in[0], in[1], q.Type, err, want)
		}
	}
}

func TestParseConstraintStrict(t *testing.T) {
	for _, ok := range []string{"8.2", "=8.2", "==8.2", "<8.2.1", ">=6.0", "!=1.0", " 8.2 "} {
		if _, err := ParseConstraint(ok); err != nil {
			t.Errorf("ParseConstraint(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"abc", "<", "=>8", "8.2 or 9", "~8.2", "^1.0", "<<1", "8..2", "-1"} {
		if _, err := ParseConstraint(bad); err == nil {
			t.Errorf("ParseConstraint(%q) accepted", bad)
		}
	}
}

func TestDiffWarnings(t *testing.T) {
	sites := loadFleet(t, "gallery-before.json", "gallery-after.json")
	d := Diff(sites[1], sites[0]) // swapped: before is newer
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "newer") {
		t.Errorf("swapped order: warnings = %q", d.Warnings)
	}
	other := loadFleet(t, "acme-shop.json")
	d = Diff(sites[0], other[0])
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "different labels") {
		t.Errorf("label mismatch: warnings = %q", d.Warnings)
	}
	d = Diff(sites[0], sites[1])
	if len(d.Warnings) != 0 {
		t.Errorf("normal diff: warnings = %q", d.Warnings)
	}
}

func TestAttributionDeduplicated(t *testing.T) {
	sites := loadFleet(t, "acme-shop.json", "bakery.json", "dental.json", "florist.json")
	s := Summary(sites, testNow)
	if len(s.Attribution) != 1 {
		t.Errorf("summary attribution = %q, want one deduplicated text", s.Attribution)
	}
	sites[1].Inv.Advisories.Attribution = "Other source attribution."
	if got := Summary(sites, testNow).Attribution; len(got) != 2 {
		t.Errorf("two sources: attribution = %q", got)
	}
	// No finding shown, no attribution.
	if got := Findings(sites, "critical").Attribution; len(got) != 1 {
		t.Errorf("critical filter: attribution = %q, want only acme-shop's source", got)
	}
	clean := loadFleet(t, "florist.json", "dental.json")
	if got := Summary(clean, testNow).Attribution; len(got) != 0 {
		t.Errorf("no findings: attribution = %q", got)
	}
}

// TestAttributionTravelsWithAdvisoryContent: the data licence allows a copy
// only with its notice, so every format of every view that shows advisory
// titles, CVE numbers or links carries the full text of every source it
// shows on stdout. In CSV it is the last column, once per text, on the first
// row that uses it.
func TestAttributionTravelsWithAdvisoryContent(t *testing.T) {
	const first = "Vulnerability data: Wordfence Intelligence. Copyright 2012-2026 Defiant Inc. " +
		"License: Defiant hereby grants you a perpetual, worldwide copyright licence, \"as is\"; see https://example.test/terms?a=1.\n\nCVE data: Copyright 1999-2026 The MITRE Corporation."
	const second = "=Other source, (c) Example. Keep this notice."
	sites := loadFleet(t, "acme-shop.json", "bakery.json", "events.json", "florist.json")
	pair := loadFleet(t, "gallery-before.json", "gallery-after.json")
	for _, s := range append(slices.Clone(sites), pair...) {
		if s.Inv.Advisories != nil {
			s.Inv.Advisories.Attribution = first
		}
	}
	sites[1].Inv.Advisories.Attribution = second
	// This pair both resolves and adds a finding: here from two sources.
	pair[1].Inv.Advisories.Attribution = second
	q, err := ParseQuery("any", "*", "")
	if err != nil {
		t.Fatal(err)
	}
	squash := func(s string) string { return strings.Join(strings.Fields(strings.ReplaceAll(s, "\\", "")), " ") }
	for _, s := range sites {
		s.Inv.WPCLI = &model.WPCLIMeta{File: "list.json", ExportedAt: s.Inv.CollectedAt}
		s.Inv.PluginCoverage = &model.PluginCoverage{Plugins: []string{"private"}, Themes: []string{}}
	}
	views := map[string]any{
		"coverage": Coverage(sites),
		"summary":  Summary(sites, testNow), "find": Search(sites, q), "components": Components(sites, false),
		"findings": Findings(sites, ""), "findings-high": Findings(sites, model.SeverityHigh), "diff": Diff(pair[0], pair[1]),
		"fleetdiff": DiffSites(pair[0], pair[1], false), "fleetdiff-new": DiffSites(pair[0], pair[1], false).Filter("", true), "fleetdiff-fleet": DiffFleets(sites[:1], sites, false, nil),
	}
	checked := 0
	for name, v := range views {
		for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
			var buf bytes.Buffer
			if err := Render(&buf, v, f, opts); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			if f == FormatJSON {
				out = strings.ReplaceAll(strings.ReplaceAll(out, `\n`, " "), `\u0026`, "&")
			}
			if !strings.Contains(out, "CVE-") {
				if strings.HasPrefix(name, "findings") || name == "diff" {
					t.Errorf("%s %s: shows no advisory content; the test needs some", name, f)
				}
				continue
			}
			checked++
			if f == FormatCSV {
				checkCSVAttribution(t, name, buf.Bytes(), squash(first), "'"+second)
				continue
			}
			for _, want := range []string{first, second} {
				if !strings.Contains(squash(out), squash(want)) {
					t.Errorf("%s %s: full attribution %.40q missing from stdout:\n%s", name, f, want, out)
				}
			}
		}
	}
	if checked < 12 {
		t.Errorf("only %d view and format pairs show advisory content", checked)
	}
	// Filtered to one source, only that source's text is there.
	var buf bytes.Buffer
	if err := Render(&buf, Findings(sites[:1], ""), FormatCSV, opts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Other source") {
		t.Error("attribution of a source that is not shown")
	}
}

func checkCSVAttribution(t *testing.T, name string, out []byte, want ...string) {
	t.Helper()
	recs, err := csv.NewReader(bytes.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	last := len(recs[0]) - 1
	if recs[0][last] != "attribution" {
		t.Fatalf("%s: last CSV column is %q, want attribution", name, recs[0][last])
	}
	seen := map[string]int{}
	for i, r := range recs[1:] {
		a := strings.Join(strings.Fields(r[last]), " ")
		if a == "" {
			continue
		}
		seen[a]++
		if strings.HasPrefix(name, "findings") && len(seen) == 1 && i != 0 {
			t.Errorf("%s: first attribution is on data row %d, want 1", name, i+1)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("%s: %d distinct attributions in CSV, want %d", name, len(seen), len(want))
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Errorf("%s: attribution %.40q on %d rows, want exactly 1", name, w, seen[w])
		}
	}
}

func TestInformationalNotCounted(t *testing.T) {
	sites := loadFleet(t, "bakery.json")
	sites[0].Inv.Findings = sites[0].Inv.Findings[1:] // only the informational notice
	s := Summary(sites, testNow)
	if s.Totals.SitesWithFindings != 0 || len(s.TopComponents) != 0 {
		t.Errorf("informational counted: %+v, top %v", s.Totals, s.TopComponents)
	}
	if s.Totals.Findings.Unknown != 1 {
		t.Errorf("informational lost from totals: %+v", s.Totals.Findings)
	}
}

func TestGroupedAttribution(t *testing.T) {
	a, b, c := siteWithAll("one", newScan), siteWithAll("two", newScan), siteWithAll("three", newScan)
	a.Client, b.Client, c.Client = "north", "south", "west"
	for _, v := range []*model.Inventory{a, b, c} {
		v.Advisories.Attribution = "First notice"
		v.ComposerAdvisories.Attribution = "Second notice"
	}
	c.Advisories.Attribution = "Other notice"
	for _, sub := range []string{"findings", "summary"} {
		view := ByClient(sites(a, b, c), nil, func(_ string, group []Site) any {
			if sub == "summary" {
				return Summary(group, testNow)
			}
			return Findings(group, "")
		})
		for _, f := range []Format{FormatMarkdown, FormatText, FormatCSV} {
			if sub == "summary" && f == FormatCSV {
				continue
			}
			out := rendered(t, view, f)
			for _, notice := range []string{"First notice", "Second notice", "Other notice"} {
				if strings.Count(out, notice) != 1 || f != FormatCSV && strings.Index(out, notice) < strings.LastIndex(out, "Client ID: west") {
					t.Errorf("%s %s: want one %q after the groups", sub, f, notice)
				}
			}
		}
		if out := rendered(t, view, FormatJSON); strings.Count(out, "First notice") != 2 || strings.Count(out, "Second notice") != 3 {
			t.Error("each JSON view needs its own notices")
		}
	}
}
