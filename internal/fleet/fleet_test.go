package fleet

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

var update = flag.Bool("update", false, "rewrite fixture and golden files")

var invDir = filepath.Join("..", "..", "testdata", "inventories")

var testNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// TestFixtures keeps testdata/inventories in sync with fleetFixtures and
// proves every committed file passes report.Decode.
func TestFixtures(t *testing.T) {
	fx := fleetFixtures()
	names := make([]string, 0, len(fx))
	for n := range fx {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		var buf bytes.Buffer
		if err := report.Render(&buf, fx[n], report.FormatJSON, report.Options{}); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		p := filepath.Join(invDir, n)
		if *update {
			if err := os.MkdirAll(invDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v (run go test -update)", n, err)
		}
		if !bytes.Equal(got, buf.Bytes()) {
			t.Errorf("%s is out of date (run go test -update)", n)
		}
		if _, err := report.Decode(bytes.NewReader(got)); err != nil {
			t.Errorf("%s: Decode: %v", n, err)
		}
	}
}

func loadFleet(t *testing.T, files ...string) []Site {
	t.Helper()
	if len(files) == 0 {
		files = fleetFiles
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, filepath.Join(invDir, f))
	}
	sites, errs := Load(paths)
	if len(errs) > 0 {
		t.Fatalf("load errors: %v", errs)
	}
	return sites
}

var opts = report.Options{Now: testNow}

func golden(t *testing.T, name string, v any, f Format, o report.Options) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, v, f, o); err != nil {
		t.Fatalf("Render %s: %v", name, err)
	}
	got := buf.Bytes()
	p := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden %s (run go test -update)", p)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden (run go test -update)\n%s", p, got)
	}
	return got
}

var formats = []struct {
	ext string
	f   Format
	o   report.Options
}{
	{"txt", FormatText, opts},
	{"color.txt", FormatText, report.Options{Now: testNow, Color: true}},
	{"md", FormatMarkdown, opts},
	{"csv", FormatCSV, opts},
	{"json", FormatJSON, opts},
}

func TestViewsGolden(t *testing.T) {
	sites := loadFleet(t)
	q1, err := ParseQuery("plugin", "contact-form-7", "<5.3.2")
	if err != nil {
		t.Fatal(err)
	}
	q2, _ := ParseQuery("plugin", "legacy-*", ">=1.0")
	q3, _ := ParseQuery("any", "*wordpress*", "")
	pair := loadFleet(t, "gallery-before.json", "gallery-after.json")
	views := map[string]any{
		"summary":          Summary(sites, testNow),
		"find-cf7":         Search(sites, q1),
		"find-glob":        Search(sites, q2),
		"find-any":         Search(sites, q3),
		"components":       Components(sites, false),
		"components-drift": Components(sites, true),
		"findings":         Findings(sites, ""),
		"findings-high":    Findings(sites, model.SeverityHigh),
		"diff":             Diff(pair[0], pair[1]),
		"empty-summary":    Summary(nil, testNow),
	}
	for name, v := range views {
		for _, f := range formats {
			out := golden(t, name+"."+f.ext, v, f.f, f.o)
			if f.f != FormatText || !f.o.Color {
				if bytes.IndexByte(out, 0x1b) >= 0 {
					t.Errorf("%s.%s: escape byte", name, f.ext)
				}
			}
			if f.f == FormatText && !f.o.Color {
				for _, l := range strings.Split(string(out), "\n") {
					if w := textfmt.Width(l); w > report.DefaultWidth {
						t.Errorf("%s: line wider than %d: %q", name, report.DefaultWidth, l)
					}
				}
			}
		}
	}
}

func TestSummaryOrderAndTotals(t *testing.T) {
	s := Summary(loadFleet(t), testNow)
	var names []string
	for _, r := range s.Sites {
		names = append(names, r.Name)
	}
	// Worst first: critical counts, then high, …; not-checked sites before
	// clean ones.
	want := []string{"acme-shop", "clinic", "events", "Bäckerei Müller", "dental", "florist"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", names, want)
	}
	if s.Totals.Sites != 6 || s.Totals.Partial != 1 || s.Totals.NoDataset != 1 || s.Totals.SitesWithFindings != 4 {
		t.Errorf("totals = %+v", s.Totals)
	}
	if s.Totals.Findings.Critical != 2 || s.Totals.Findings.High != 3 {
		t.Errorf("finding totals = %+v", s.Totals.Findings)
	}
	top := s.TopComponents[0]
	if top.Slug != "contact-form-7" || len(top.Sites) != 2 || top.Worst != model.SeverityCritical || *top.FixedIn != "5.3.2" {
		t.Errorf("top component = %+v", top)
	}
	if v := s.CoreVersions[0]; *v.Version != "6.7.1" || v.Count != 3 {
		t.Errorf("core versions = %+v", s.CoreVersions)
	}
}

func TestFind(t *testing.T) {
	sites := loadFleet(t)
	q, _ := ParseQuery("plugin", "contact-form-7", "<5.3.2")
	hits := Find(sites, q)
	if len(hits) != 2 || hits[0].Site != "acme-shop" || hits[1].Site != "clinic" || *hits[0].Findings != 1 {
		t.Errorf("hits = %+v", hits)
	}
	q, _ = ParseQuery("plugin", "LEGACY-*", "<2")
	hits = Find(sites, q)
	if len(hits) != 1 || !hits[0].VersionUnknown {
		t.Errorf("unknown version must be included and flagged: %+v", hits)
	}
	q, _ = ParseQuery("theme", "storefront", "")
	r := Search(sites, q)
	if len(r.Hits) != 3 || len(r.NotChecked) != 1 || r.NotChecked[0].Site != "clinic" {
		t.Errorf("theme search = %+v", r)
	}
	q, _ = ParseQuery("composer", "roave/*", "")
	if hits := Find(sites, q); len(hits) != 1 || hits[0].Findings != nil {
		t.Errorf("composer hits = %+v", hits)
	}
	q, _ = ParseQuery("core", "", ">=6.7")
	if hits := Find(sites, q); len(hits) != 3 {
		t.Errorf("core hits = %+v", hits)
	}
	for _, bad := range [][3]string{{"plugins", "x", ""}, {"plugin", "", ""}, {"plugin", "a b", ""}, {"plugin", "x", "<<1"}, {"plugin", "x", "<abc"}, {"plugin", "x\x1b", ""}} {
		if _, err := ParseQuery(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("ParseQuery%v accepted", bad)
		} else if strings.ContainsRune(err.Error(), 0x1b) {
			t.Errorf("error echoes input: %v", err)
		}
	}
}

func TestComponentsDrift(t *testing.T) {
	m := Components(loadFleet(t), true)
	for _, c := range m.Components {
		if !c.Drift() {
			t.Errorf("%s listed without drift", c.Slug)
		}
	}
	all := Components(loadFleet(t), false)
	if all.Components[0].Slug != "akismet" || all.Components[0].Sites != 6 {
		t.Errorf("first component = %+v", all.Components[0])
	}
	v := all.Components[0].Versions
	if len(v) != 2 || *v[0].Version != "5.3" || v[0].Count != 5 {
		t.Errorf("akismet versions = %+v", v)
	}
}

func TestFindingsFilter(t *testing.T) {
	l := Findings(loadFleet(t), model.SeverityHigh)
	for _, f := range l.Findings {
		if model.SeverityRank(f.Severity) < model.SeverityRank(model.SeverityHigh) {
			t.Errorf("finding below threshold: %+v", f)
		}
	}
	if len(l.Findings) != 5 || l.Findings[0].Severity != model.SeverityCritical {
		t.Errorf("findings = %d, first %s", len(l.Findings), l.Findings[0].Severity)
	}
	if len(l.NotChecked) != 1 || l.NotChecked[0] != "dental" {
		t.Errorf("not checked = %v", l.NotChecked)
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Error("bad severity accepted")
	}
}

func TestDiff(t *testing.T) {
	p := loadFleet(t, "gallery-before.json", "gallery-after.json")
	d := Diff(p[0], p[1])
	if d.Core == nil || *d.Core.Old != "6.6.2" || *d.Core.New != "6.7.1" || d.Core.Direction != "upgrade" {
		t.Errorf("core = %+v", d.Core)
	}
	if len(d.Added) != 1 || d.Added[0].Slug != "redirection" || len(d.Removed) != 1 || d.Removed[0].Slug != "old-slider" {
		t.Errorf("added %+v removed %+v", d.Added, d.Removed)
	}
	var updated []string
	for _, c := range d.Updated {
		updated = append(updated, c.Slug+":"+c.Direction)
	}
	if strings.Join(updated, ",") != "akismet:upgrade,contact-form-7:upgrade,storefront:downgrade" {
		t.Errorf("updated = %v", updated)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].Slug != "contact-form-7" || len(d.New) != 1 || d.New[0].Slug != "redirection" {
		t.Errorf("resolved %+v new %+v", d.Resolved, d.New)
	}
	if len(d.Notes) != 1 {
		t.Errorf("notes = %v", d.Notes)
	}
	// Against a site without a dataset, findings are not compared.
	other := loadFleet(t, "dental.json")
	if x := Diff(p[0], other[0]); x.FindingsCompared || len(x.Notes) < 2 {
		t.Errorf("diff against no-dataset scan: %+v", x.Notes)
	}
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	good, err := os.ReadFile(filepath.Join(invDir, "acme-shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	schemaBad := bytes.Replace(good, []byte(`"status": "complete"`), []byte(`"status": "finished"`), 1)
	unknownKey := bytes.Replace(good, []byte(`"status":`), []byte(`"secret": "hunter2", "status":`), 1)
	paths := []string{
		writeFile(t, dir, "ok.json", good),
		writeFile(t, dir, "broken.json", []byte(`{"schema_version": "1.0",`)),
		writeFile(t, dir, "big.json", bytes.Repeat([]byte(" "), policy.MaxOutputBytes+1)),
		writeFile(t, dir, "invalid.json", schemaBad),
		writeFile(t, dir, "unknown.json", unknownKey),
		filepath.Join(dir, "missing.json"),
		dir,
		writeFile(t, dir, "ok2.json", good),
	}
	sites, errs := Load(paths)
	if len(sites) != 2 {
		t.Fatalf("loaded %d sites, want 2", len(sites))
	}
	if sites[0].Name != "acme-shop" || sites[1].Name != "acme-shop (2)" {
		t.Errorf("names = %q, %q", sites[0].Name, sites[1].Name)
	}
	want := map[string]error{
		"broken.json": report.ErrInvalidJSON, "big.json": report.ErrTooLarge,
		"missing.json": ErrNotFound, filepath.Base(dir): ErrNotRegular,
	}
	if len(errs) != 6 {
		t.Fatalf("errors = %v", errs)
	}
	for _, e := range errs {
		msg := e.Error()
		if strings.Contains(msg, "hunter2") || strings.Contains(msg, "no such file") || strings.Contains(msg, "is a directory") {
			t.Errorf("error leaks content or OS text: %q", msg)
		}
		if w, ok := want[filepath.Base(e.Path)]; ok && !errors.Is(e.Err, w) {
			t.Errorf("%s: %v, want %v", e.Path, e.Err, w)
		}
		var ve *report.ValidationError
		if b := filepath.Base(e.Path); (b == "invalid.json" || b == "unknown.json") && !errors.As(e.Err, &ve) {
			t.Errorf("%s: want validation error, got %v", b, e.Err)
		}
	}
}

func TestLoadNamesAndLimit(t *testing.T) {
	dir := t.TempDir()
	d, _ := os.ReadFile(filepath.Join(invDir, "dental.json"))
	a := writeFile(t, dir, "dental.json", d)
	sub := filepath.Join(dir, "x")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	b := writeFile(t, sub, "dental.json", d)
	c := writeFile(t, dir, "dental (2).inventory.json", d)
	sites, errs := Load([]string{a, b, c})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	got := []string{sites[0].Name, sites[1].Name, sites[2].Name}
	if strings.Join(got, "|") != "dental|dental (2)|dental (2).inventory" {
		t.Errorf("names = %v", got)
	}
	many := make([]string, MaxFiles+3)
	for i := range many {
		many[i] = filepath.Join(dir, "nope.json")
	}
	_, errs = Load(many)
	if !errors.Is(errs[0].Err, ErrTooManyFiles) || len(errs) != MaxFiles+1 {
		t.Errorf("limit not enforced: %d errors, first %v", len(errs), errs[0])
	}
}

func TestCSVInjection(t *testing.T) {
	sites := loadFleet(t, "acme-shop.json")
	sites[0].Name = "=HYPERLINK(\"http://x\")"
	sites[0].Inv.Findings[0].Title = "+cmd|' /C calc'!A0"
	var buf bytes.Buffer
	if err := Render(&buf, Findings(sites, ""), FormatCSV, opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "\r\n") {
		t.Error("want CRLF line endings (RFC 4180)")
	}
	r := csv.NewReader(&buf)
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		for _, cell := range rec {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(strings.TrimLeft(cell, " ")[0])) {
				t.Errorf("formula cell not defused: %q", cell)
			}
		}
	}
	for in, want := range map[string]string{"=1+1": "'=1+1", "-2": "'-2", "@x": "'@x", " =x": "' =x", "a=b": "a=b", "": "", "\uff1d1": "'\uff1d1", "\uff0b1": "'\uff0b1", " \uff0d1": "' \uff0d1", "\u3000=1": "'\u3000=1", "\uff20x": "'\uff20x", "\uff21": "\uff21", "\xff": "\ufffd", "\tx": " x", "\r=x": "' =x"} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderErrors(t *testing.T) {
	for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
		if err := Render(&bytes.Buffer{}, 42, f, opts); err == nil {
			t.Errorf("%s: unsupported view accepted", f)
		}
	}
	if err := Render(&bytes.Buffer{}, Summary(nil, testNow), Format("xml"), opts); err == nil {
		t.Error("unknown format accepted")
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("ParseFormat accepted yaml")
	}
	var buf bytes.Buffer
	if err := Render(&buf, []Hit{}, FormatJSON, opts); err != nil || !strings.Contains(buf.String(), `"hits": []`) {
		t.Errorf("[]Hit render: %v %s", err, buf.String())
	}
}

func TestCompareDisplay(t *testing.T) {
	ordered := []string{"1.0-dev", "1.0alpha1", "1.0-beta", "1.0-RC1", "1.0", "1.0-pl1", "1.0.1", "1.2", "1.10", "2", "10.0"}
	for i := range ordered {
		for j := range ordered {
			got := CompareDisplay(ordered[i], ordered[j])
			want := cmp.Compare(i, j)
			if got != want {
				t.Errorf("CompareDisplay(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0"}, {"6", "6.0.0.0"}, {"v6.9", "6.9.0"}, {"6.9-RC1", "6.9.0-rc1"}, {"01.2", "1.2"}} {
		if CompareDisplay(same[0], same[1]) != 0 {
			t.Errorf("%s and %s are one release", same[0], same[1])
		}
	}
	if CompareDisplay("01.2", "1.2") != 0 || CompareDisplay("99999999999999999999", "1") != 1 {
		t.Error("numeric comparison")
	}
	c, _ := ParseConstraint("!=1.0")
	if c.Match("plugin", "1.0") || !c.Match("plugin", "1.1") {
		t.Error("!= constraint")
	}
	c, _ = ParseConstraint("2.0")
	if c.Op != "=" || !c.Match("plugin", "2.0") {
		t.Error("bare version means =")
	}
	// 2.0 of a plugin can be older than 2.0.0, that of WordPress cannot.
	for _, x := range []struct {
		filter, typ, v string
		want           bool
	}{
		{"6.9.0", "core", "6.9", true}, {"<6.9.0", "core", "6.9", false}, {">=6.9.0", "core", "6.9", true}, {"<6.9.0", "core", "6.9-RC1", true}, {"!=6.9", "core", "6.9.0", false},
		{"2.0.0", "plugin", "2.0", true}, {"<2.0.0", "plugin", "2.0", true}, {"<2.0.0", "theme", "2.0", true}, {">=2.0.0", "plugin", "2.0", true}, {"!=2.0.0", "plugin", "2.0", false},
		{"<2.0.0", "composer", "2.0", false}, {"2.0.0", "composer", "v2.0", true}, {">2.0.0", "plugin", "2.0", false},
		{"<2.0.0", "plugin", "v2.0.0", false}, {"<2.0.0", "plugin", "v2.0", true}, {"<2.0.0", "plugin", "v3.4.1", false}, {"<v2.0.0", "theme", "2.0.0", false},
	} {
		c, err := ParseConstraint(x.filter)
		if err != nil || c.Match(x.typ, x.v) != x.want {
			t.Errorf("%s %s matches %s: %v, %v", x.typ, x.v, x.filter, !x.want, err)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, tc := range []struct {
		p, s string
		ok   bool
	}{
		{"woo*", "woocommerce", true}, {"*commerce", "woocommerce", true}, {"*", "x", true},
		{"w*c*e", "woocommerce", true}, {"roots/*", "roots/wordpress", true}, {"a*b", "ab", true},
		{"a*b*a", "aba", true}, {"a*b*a", "ab", false}, {"a*a", "a", false}, {"WOO*", "woocommerce", true}, {"woo", "woocommerce", false},
	} {
		if globMatch(tc.p, tc.s) != tc.ok {
			t.Errorf("globMatch(%q, %q) != %v", tc.p, tc.s, tc.ok)
		}
	}
}

func FuzzCompareDisplay(f *testing.F) {
	f.Add("1.0", "1.0.1")
	f.Add("1.0-beta", "1.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareDisplay(a, b) != -CompareDisplay(b, a) {
			t.Fatalf("not antisymmetric for %q, %q", a, b)
		}
		if CompareDisplay(a, a) != 0 {
			t.Fatalf("not reflexive for %q", a)
		}
	})
}

// TestFindingsTextCountsSites: two plugin files of one plugin folder on the
// same site are one site, not two, and the entries are told apart.
func TestFindingsTextCountsSites(t *testing.T) {
	f := func(site, entry string) FleetFinding {
		return FleetFinding{Site: site, Finding: model.Finding{
			ComponentType: model.ComponentPlugin, Slug: "agency-tools", EntryID: ptr(entry),
			InstalledVersion: "2.0.0", AdvisoryID: "00000000-0000-4000-8000-000000000010",
			Severity: model.SeverityHigh, Title: "Missing Authorization", FixedVersion: ptr("2.0.1"),
			Confidence: model.ConfidenceSlugAndVersion, Source: "wordfence",
		}}
	}
	l := FindingList{MinSeverity: model.SeverityLow, NotChecked: []string{}, Attribution: []string{},
		Findings: []FleetFinding{f("acme", "agency-tools/agency-tools-cli.php"), f("acme", "agency-tools/agency-tools.php"), f("bakery", "agency-tools/agency-tools.php")}}
	var buf bytes.Buffer
	if err := Render(&buf, l, FormatText, report.Options{Width: 100}); err != nil {
		t.Fatal(err)
	}
	out := strings.Join(strings.Fields(buf.String()), " ")
	if !strings.Contains(out, "2 sites: acme 2.0.0, bakery 2.0.0 in several files of the plugin on acme: agency-tools/agency-tools-cli.php, agency-tools/agency-tools.php") {
		t.Errorf("site list wrong:\n%s", out)
	}
}

// TestSummaryFileNoAbsolutePath: the summary's file field (JSON and CSV)
// never reveals an absolute location, like every other message.
func TestSummaryFileNoAbsolutePath(t *testing.T) {
	sites := loadFleet(t)
	abs, err := filepath.Abs(sites[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	sites[0].Path = abs
	sites[1].Path = "inventories/b.json"
	s := Summary(sites, testNow)
	for _, r := range s.Sites {
		if filepath.IsAbs(r.File) || strings.Contains(r.File, string(filepath.Separator)+"testdata"+string(filepath.Separator)) && filepath.IsAbs(r.File) {
			t.Errorf("summary file %q is absolute", r.File)
		}
	}
	for _, f := range []Format{FormatJSON, FormatCSV} {
		var buf bytes.Buffer
		if err := Render(&buf, s, f, report.Options{}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), abs) {
			t.Errorf("%s summary contains the absolute path %q", f, abs)
		}
		if !strings.Contains(buf.String(), "inventories/b.json") {
			t.Errorf("%s summary lost the relative path", f)
		}
	}
}

// TestDisplayOrder: text and Markdown list names in natural order (shop-2
// before shop-10); JSON and CSV keep byte order, and rendering does not
// reorder the view it was given.
func TestDisplayOrder(t *testing.T) {
	mk := func(label string) Site {
		i := inv(label, "2026-12-15T09:00:00Z", "6.7.1")
		i.Plugins = []model.Plugin{pl("addon-10", "1.0"), pl("addon-2", "1.0")}
		i.Advisories = meta("2026-12-14T09:30:00Z")
		i.Findings = []model.Finding{
			fd("plugin", "addon-10", "1.0", "A-10", "high", "", "", "Addon 10"),
			fd("plugin", "addon-2", "1.0", "A-2", "high", "", "", "Addon 2"),
		}
		return Site{Path: label + ".json", Name: label, Inv: i}
	}
	sites := []Site{mk("shop-10"), mk("shop-2")}
	q, err := ParseQuery("", "addon-*", "")
	if err != nil {
		t.Fatal(err)
	}
	views := map[string]any{
		"summary": Summary(sites, testNow), "findings": Findings(sites, ""), "components": Components(sites, false), "find": Search(sites, q),
		"diff": Diff(Site{Path: "b.json", Name: "shop-2", Inv: inv("shop-2", "2026-12-14T09:00:00Z", "6.7.1")}, sites[1]),
	}
	for name, v := range views {
		var before, after bytes.Buffer
		Render(&before, v, FormatJSON, report.Options{})
		for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
			var b bytes.Buffer
			if err := Render(&b, v, f, report.Options{Width: 200}); err != nil {
				t.Fatal(err)
			}
			s := b.String()
			for _, pair := range [][2]string{{"shop-2", "shop-10"}, {"addon-2", "addon-10"}} {
				i, j := strings.Index(s, pair[0]), strings.Index(s, pair[1])
				if i < 0 || j < 0 {
					continue
				}
				natural := i < j
				if want := f == FormatText || f == FormatMarkdown; natural != want {
					t.Errorf("%s %s: %s before %s = %v, want %v\n%s", name, f, pair[0], pair[1], natural, want, s)
				}
			}
		}
		Render(&after, v, FormatJSON, report.Options{})
		if !bytes.Equal(before.Bytes(), after.Bytes()) {
			t.Errorf("%s: rendering changed the view", name)
		}
	}
}

// TestFindingsBranchFixes: one advisory with a different fix per installed
// branch is shown as one block per fix, so no site is told to update to a
// version older than its own; a branch fix carries the note.
func TestFindingsBranchFixes(t *testing.T) {
	core := func(label, installed, fixed string, branch bool) Site {
		i := inv(label, "2026-12-15T09:00:00Z", installed)
		i.Advisories = meta("2026-12-14T09:30:00Z")
		f := fd("core", "wordpress", installed, "WP-1", "high", fixed, "", "WordPress Core < 6.4.2 - Example")
		f.EntryID = nil
		f.FixedVersionBranchDependent = branch
		i.Findings = []model.Finding{f}
		return Site{Path: label + ".json", Name: label, Inv: i}
	}
	sites := []Site{core("old", "6.2", "6.3.3", true), core("new", "6.4.1", "6.4.2", false)}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		var b bytes.Buffer
		if err := Render(&b, Findings(sites, ""), f, report.Options{Width: 200}); err != nil {
			t.Fatal(err)
		}
		out := strings.ReplaceAll(b.String(), "\\", "")
		for _, want := range []string{"6.3.3 (branch fix; newer branches have their own, see the advisory)", "6.4.2"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q in\n%s", f, want, out)
			}
		}
		if f == FormatText && strings.Count(out, "fixed in") != 2 {
			t.Errorf("text: want one block per fix\n%s", out)
		}
	}
	e := Summary(sites, testNow).TopComponents[0]
	if *e.FixedIn != "6.4.2" || e.FixedInBranchDependent {
		t.Errorf("exposure = %+v", e)
	}
}

// TestSummaryLongNames: a site name that does not fit its column stands in one
// piece on its own line above its row, at every width, so that two names that
// differ only at the end stay apart; nothing is cut and hostile characters
// stay out.
func TestSummaryLongNames(t *testing.T) {
	const (
		prod    = "northwind-traders-international-shop-production"
		staging = "northwind-traders-international-shop-staging"
		longest = "Example Bakery and Coffee Roastery of the Old Town, Second Branch on the Harbour Street, test site"
		hostile = "evil\x1b[2J\u202eshop\nnorthwind-traders-international-shop"
	)
	mk := func(name, wp string) Site {
		return Site{Path: "x.json", Name: name, Inv: inv(name, "2026-12-15T09:00:00Z", wp)}
	}
	s := Summary([]Site{mk("acme", "6.0.1"), mk(prod, "6.0.2"), mk(staging, "6.0.3"), mk(longest, "6.0.4"), mk(hostile, "6.0.5")}, testNow)
	for _, width := range []int{200, 100, 80, 60} {
		var b bytes.Buffer
		if err := Render(&b, s, FormatText, report.Options{Now: testNow, Width: width}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		checkClean(t, "summary", out)
		lines := strings.Split(out, "\n")
		for _, l := range lines {
			if textfmt.Width(l) > width {
				t.Errorf("width %d: line too long: %q", width, l)
			}
		}
		// rowAfter returns the line after the one that is exactly name.
		rowAfter := func(name string) string {
			for i, l := range lines {
				if l == "  "+name {
					return lines[i+1]
				}
			}
			return ""
		}
		for name, wp := range map[string]string{prod: "6.0.2", staging: "6.0.3", "evil[2Jshop northwind-traders-international-shop": "6.0.5"} {
			if f := strings.Fields(rowAfter(name)); len(f) == 0 || f[0] != wp {
				t.Errorf("width %d: %q is not in one piece above its row:\n%s", width, name, out)
			}
		}
		if !strings.Contains(out, "\n  acme  ") {
			t.Errorf("width %d: a short name left its row:\n%s", width, out)
		}
		if !strings.Contains(strings.Join(strings.Fields(out), " "), longest+" 6.0.4 ") {
			t.Errorf("width %d: the longest name is not complete:\n%s", width, out)
		}
	}
	var b bytes.Buffer
	if err := Render(&b, s, FormatMarkdown, opts); err != nil {
		t.Fatal(err)
	}
	checkClean(t, "markdown", b.String())
	for _, name := range []string{prod, staging, longest} {
		if !strings.Contains(b.String(), "| "+name+" |") {
			t.Errorf("markdown lacks %q", name)
		}
	}
}

// TestFindLongNames: as in the summary, a site name that does not fit its
// column stands in one piece above its row.
func TestFindLongNames(t *testing.T) {
	const (
		prod    = "northwind-traders-international-shop-production"
		staging = "northwind-traders-international-shop-staging"
	)
	var sites []Site
	for name, wp := range map[string]string{"acme": "6.0.1", prod: "6.0.2", staging: "6.0.3"} {
		sites = append(sites, Site{Path: "x.json", Name: name, Inv: inv(name, "2026-12-15T09:00:00Z", wp)})
	}
	q, err := ParseQuery("core", "", "")
	if err != nil {
		t.Fatal(err)
	}
	res := Search(sites, q)
	if len(res.Hits) != 3 {
		t.Fatalf("hits = %d, want 3", len(res.Hits))
	}
	for _, width := range []int{200, 100, 80, 60} {
		var b bytes.Buffer
		if err := Render(&b, res, FormatText, report.Options{Now: testNow, Width: width}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		lines := strings.Split(out, "\n")
		for name, wp := range map[string]string{prod: "6.0.2", staging: "6.0.3"} {
			ok := false
			for i, l := range lines[:len(lines)-1] {
				ok = ok || l == "  "+name && strings.Contains(lines[i+1], wp)
			}
			if !ok {
				t.Errorf("width %d: %q is not in one piece above its row:\n%s", width, name, out)
			}
		}
		if !strings.Contains(out, "\n  acme  ") {
			t.Errorf("width %d: a short name left its row:\n%s", width, out)
		}
	}
}

func TestSummaryCSVColumns(t *testing.T) {
	one := 1
	var header string
	for _, checksums := range []*int{nil, &one} {
		for _, releases := range []*report.ReleaseCoverage{nil, {CoreBehind: 1}} {
			site := SiteSummary{CoreDifferences: checksums}
			if releases != nil {
				site.Updates = &one
			}
			s := FleetSummary{Sites: []SiteSummary{site}, Totals: Totals{SitesWithCoreDifferences: checksums}, ReleaseCoverage: releases}
			rows, err := csv.NewReader(strings.NewReader(rendered(t, s, FormatCSV))).ReadAll()
			if err != nil || len(rows) != 2 {
				t.Fatal(rows, err)
			}
			got := strings.Join(rows[0], ",")
			if header == "" {
				header = got
			}
			if got != header || len(rows[0]) != 38 {
				t.Errorf("unexpected header %s", got)
			}
			want := []string{"", "", "", "", "", "", ""}
			if checksums != nil {
				want[0], want[1] = "1", "1"
			}
			if releases != nil {
				want[4], want[5], want[6] = "1", "1", "0"
			}
			if got := rows[1][31:]; !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		}
	}
}

func TestDiffMarkdownLabels(t *testing.T) {
	pair := loadFleet(t, "gallery-before.json", "gallery-after.json")
	for _, d := range []any{Diff(pair[0], pair[1]), DiffFleets(pair[:1], pair[1:], false, nil)} {
		out := rendered(t, d, FormatMarkdown)
		for _, label := range []string{"akismet (plugin)", "storefront (theme)", "redirection (plugin)"} {
			if !strings.Contains(out, "| "+label+" |") || strings.Contains(out, "| plugin redirection |") {
				t.Errorf("want %s in %s", label, out)
			}
		}
	}
}
