package fleet

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

const (
	oldScan = "2026-12-14T09:00:00Z"
	newScan = "2026-12-15T09:00:00Z"
)

func TestCoreChangesResolved(t *testing.T) {
	before := &model.CoreChecksums{
		PathSet: "same", DifferentPaths: []string{"index.php"}, MissingPaths: []string{"wp-login.php"},
		TooLargePaths: []string{"wp-admin/a.php"}, NotReadPaths: []string{"wp-admin/b.php"},
	}
	after := &model.CoreChecksums{PathSet: before.PathSet, AllExamined: true}
	got := coreChanges("one", before, after)
	if len(got) != 1 || got[0].Change != "resolved" || got[0].Count != 2 ||
		!slices.Equal(got[0].Paths, []string{"index.php", "wp-login.php"}) {
		t.Errorf("resolved: %+v", got)
	}
}

// scanOf is a complete scan of a site with these findings.
func scanOf(label, at string, fs ...model.Finding) *model.Inventory {
	in := inv(label, at, "6.6.1")
	in.Advisories = meta(at)
	in.Findings = append([]model.Finding{}, fs...)
	for _, f := range fs {
		if f.ComponentType == model.ComponentPlugin {
			in.Plugins = append(in.Plugins, pl(f.Slug, f.InstalledVersion))
		}
	}
	return in
}

func sites(invs ...*model.Inventory) []Site {
	var out []Site
	for i, in := range invs {
		s := Site{Path: fmt.Sprintf("s%d.json", i), Inv: in}
		s.Name = s.key()
		out = append(out, s)
	}
	return out
}

func rendered(t *testing.T, v any, f Format) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, v, f, report.Options{Now: testNow, Width: 100}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func high(f model.Finding) bool {
	return model.SeverityRank(f.Severity) >= model.SeverityRank(model.SeverityHigh)
}

// TestFleetDiffQuietLine: the single line "nothing new" is printed only when
// every site was compared and checked, and it says what was left out.
func TestFleetDiffQuietLine(t *testing.T) {
	old, now := cf7Crit("5.3.1"), cf7Crit("5.3.1")
	clean := func() (b, a *model.Inventory) {
		b, a = scanOf("acme", oldScan, old), scanOf("acme", newScan, now)
		a.Advisories = meta(oldScan)
		return b, a
	}
	b, a := clean()
	if got := rendered(t, DiffFleets(sites(b), sites(a), false, nil).Filter("", true), FormatText); got != "Nothing new (1 site compared).\n" {
		t.Errorf("nothing new: %q", got)
	}
	if got := rendered(t, DiffFleets(sites(b), sites(a), false, nil), FormatText); got != "No changes (1 site compared).\n" {
		t.Errorf("no changes: %q", got)
	}

	for name, tc := range map[string]struct {
		change    func(b, a *model.Inventory)
		exploited bool
		want      string
	}{
		"not checked": {func(_, a *model.Inventory) { a.Advisories, a.Findings = nil, nil }, false, "Not checked for vulnerabilities now: acme."},
		"check failed": {func(_, a *model.Inventory) {
			a.Advisories, a.Findings, a.Status = nil, []model.Finding{}, model.StatusPartial
			a.Checks[4] = chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
		}, false, "Not checked for vulnerabilities now: acme."},
		"old not checked": {func(b, _ *model.Inventory) { b.Advisories, b.Findings = nil, nil }, false, "1 open finding could not be compared and may be new."},
		"old check failed": {func(b, _ *model.Inventory) {
			b.Findings = []model.Finding{}
			b.Checks[4] = chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
		}, false, "Not compared, because the old scan did not check for vulnerabilities: acme."},
		"wrong order": {func(b, _ *model.Inventory) { b.CollectedAt = "2026-12-16T09:00:00Z" }, false, "the old scan is newer than the new one"},
		"partial": {func(_, a *model.Inventory) {
			a.Status = model.StatusPartial
			a.Plugins = append(a.Plugins, pl("cache-control", ""))
			a.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonUnknownVersion)
		}, false, "Only partly checked now (cache-control (plugin) has no usable version): acme."},
		"composer not checked": {func(_, a *model.Inventory) {
			a.Composer = []model.ComposerPackage{{Name: "a/b", Version: "1.0"}}
		}, false, "Composer packages listed but not checked now: acme."},
		"stale": {func(_, a *model.Inventory) { a.Advisories.Stale = true }, false, "Checked now with data that is too old or has a date in the future"},
		"list dropped": {func(b, _ *model.Inventory) {
			withList(b)
		}, false, "Scanned now without --exploited"},
	} {
		b, a := clean()
		tc.change(b, a)
		got := rendered(t, DiffFleets(sites(b), sites(a), tc.exploited, nil).Filter(model.SeverityCritical, true), FormatText)
		if !strings.Contains(flat(got), tc.want) || strings.Contains(got, "Nothing new") {
			t.Errorf("%s: want %q in:\n%s", name, tc.want, got)
		}
	}

	b, a = clean()
	if got := flat(rendered(t, DiffFleets(sites(b), sites(a), false, []string{"new/x.json"}).Filter("", true), FormatText)); !strings.Contains(got, "Files that could not be used") || !strings.Contains(got, "new/x.json") {
		t.Errorf("a file that did not load: %s", got)
	}
	two := DiffFleets(sites(b, scanOf("gone", oldScan)), sites(a, scanOf("fresh", newScan)), false, nil).Filter("", true)
	has := flat(rendered(t, two, FormatText))
	for _, want := range []string{"Not scanned now: gone.", "New, with nothing to compare with, so every finding there counts as new: fresh."} {
		if !strings.Contains(has, want) {
			t.Errorf("lacks %q: %s", want, has)
		}
	}

	// What the filter or an acceptance hides is in the line.
	b, a = clean()
	m := fd("plugin", "forms", "1.0", "wf-m", "medium", "1.1", "", "Forms")
	acc := fd("plugin", "other", "1.0", "wf-o", "high", "1.1", "", "Other")
	acc.Accepted = &model.Acceptance{Reason: "Reviewed.", Expires: "2027-01-31"}
	a.Findings = append(a.Findings, m, acc)
	d := DiffFleets(sites(b), sites(a), false, nil)
	if got := rendered(t, d.Filter(model.SeverityHigh, true), FormatText); flat(got) != "Nothing new at high or above (1 site compared; 1 other finding left out by --min-severity; 1 new finding is accepted)." {
		t.Errorf("left out: %q", got)
	}
	both := d.Filter(model.SeverityHigh, true)
	both.Given = "high,exploited"
	if got := flat(rendered(t, both, FormatText)); !strings.HasPrefix(got, "Nothing new at high or above, or known to be exploited (") {
		t.Error(got)
	}
	if got := rendered(t, d.Filter(MinExploited, true), FormatText); !strings.HasPrefix(got, "Nothing new that is known to be exploited (1 site compared; 1 other finding left out") {
		t.Errorf("exploited only: %q", got)
	}
}

// TestFleetDiffKinds: each kind of change is listed, --new-only keeps exactly
// those that need attention, and Count takes those that are new.
func TestFleetDiffKinds(t *testing.T) {
	f := func(slug, sev string) model.Finding {
		return fd("plugin", slug, "1.0", "wf-"+slug, sev, "1.1", "", slug)
	}
	accept := func(f model.Finding) model.Finding {
		f.Accepted = &model.Acceptance{Reason: "Reviewed.", Expires: "2026-12-31"}
		return f
	}
	exploited := func(f model.Finding) model.Finding {
		f.KnownExploited = &model.Exploited{CVE: "CVE-2026-1", DateAdded: "2026-12-14"}
		return f
	}
	expired, suspended := f("expired", "high"), exploited(f("suspended", "high"))
	expired.ExpiredAcceptance = &model.Acceptance{Reason: "Reviewed.", Expires: "2026-12-14"}
	suspended.SuspendedAcceptance = &model.Acceptance{Reason: "Reviewed.", Expires: "2026-12-31"}
	b := withList(scanOf("acme", oldScan, f("raised", "medium"), accept(f("expired", "high")), accept(f("withdrawn", "high")), accept(f("suspended", "high")),
		f("exploited", "low"), f("accepted", "high"), f("resolved", "high"), f("same", "high")))
	a := withList(scanOf("acme", newScan, f("new", "high"), f("raised", "critical"), expired, f("withdrawn", "high"), suspended,
		exploited(f("exploited", "low")), accept(f("accepted", "high")), f("same", "high"), accept(f("calm", "high"))))
	d := DiffFleets(sites(b), sites(a), true, nil)

	what := func(d FleetDiff) string {
		var out []string
		for _, c := range d.changes() {
			out = append(out, c.what+" "+c.Slug)
		}
		return strings.Join(out, "; ")
	}
	const attention = "new new; now exploited exploited; suspended suspended; raised raised; expired expired; withdrawn withdrawn"
	if got := what(d); got != attention+"; new, accepted calm; accepted accepted; resolved resolved" {
		t.Errorf("all: %s", got)
	}
	if got := what(d.Filter("", true)); got != attention {
		t.Errorf("--new-only: %s", got)
	}
	if got := what(d.Filter(MinExploited, true)); got != "now exploited exploited; suspended suspended" {
		t.Errorf("--new-only --min-severity=exploited: %s", got)
	}
	if got := what(d.Filter(model.SeverityCritical, true)); got != "now exploited exploited; suspended suspended; raised raised" {
		t.Errorf("--new-only --min-severity=critical: %s", got)
	}
	if n := len(d.Filter("", true).componentChanges()); n != 0 {
		t.Errorf("--new-only shows %d component changes", n)
	}

	crit := func(f model.Finding) bool { return f.Severity == model.SeverityCritical }
	never := func(f model.Finding) bool { return f.KnownExploited != nil }
	for _, tc := range []struct {
		name           string
		met            func(model.Finding) bool
		exploited      bool
		open, accepted int
	}{
		{"high", high, false, 5, 1}, // new, raised, expired, withdrawn, suspended
		{"critical", crit, false, 1, 0},
		{"exploited", never, true, 2, 0},
	} {
		for _, v := range []FleetDiff{d, DiffSites(sites(b)[0], sites(a)[0], true)} {
			if o, acc := v.Count(tc.met, tc.exploited); o != tc.open || acc != tc.accepted {
				t.Errorf("--fail-on=%s: %d open, %d accepted; want %d, %d", tc.name, o, acc, tc.open, tc.accepted)
			}
		}
	}
	for _, f := range []Format{FormatText, FormatMarkdown, FormatCSV} {
		out := rendered(t, d, f)
		for _, slug := range []string{"new", "raised", "expired", "withdrawn", "suspended", "exploited", "accepted", "resolved", "calm"} {
			if !strings.Contains(out, slug) {
				t.Errorf("%s lacks %s", f, slug)
			}
		}
		if strings.Contains(out, "wf-same") {
			t.Errorf("%s has the unchanged finding", f)
		}
	}
}

// TestFleetDiffNotResolved: a finding is not resolved when the new scan could
// not judge the component.
func TestFleetDiffNotResolved(t *testing.T) {
	for name, tc := range map[string]struct {
		change           func(a *model.Inventory)
		resolved, unsure int
	}{
		"gone":    {func(a *model.Inventory) { a.Plugins = []model.Plugin{} }, 1, 0},
		"updated": {func(a *model.Inventory) { a.Plugins = []model.Plugin{pl("contact-form-7", "5.3.2")} }, 1, 0},
		"version unknown now": {func(a *model.Inventory) {
			a.Plugins = []model.Plugin{pl("contact-form-7", "")}
			a.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "plugin", Slug: "contact-form-7"}}
			a.Status = model.StatusPartial
		}, 0, 1},
		"folder not readable now": {func(a *model.Inventory) {
			a.Plugins = nil
			a.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonUnreadable)
			a.Status = model.StatusPartial
		}, 0, 1},
		"updated, another one not readable": {func(a *model.Inventory) {
			a.Plugins = []model.Plugin{pl("contact-form-7", "5.3.2")}
			a.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonUnreadable)
			a.Status = model.StatusPartial
		}, 1, 0},
	} {
		a := scanOf("acme", newScan)
		tc.change(a)
		d := DiffFleets(sites(scanOf("acme", oldScan, cf7Crit("5.3.1"))), sites(a), false, nil)
		if d.Totals.Resolved != tc.resolved || d.Totals.Unsure != tc.unsure {
			t.Errorf("%s: %d resolved, %d unsure", name, d.Totals.Resolved, d.Totals.Unsure)
		}
		if got := flat(rendered(t, d, FormatText)); tc.unsure > 0 && !strings.Contains(got, "1 finding of the old scan could not be checked now, so not shown as resolved.") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// TestFleetDiffPairs: sites are paired by label, also when Load had to number
// them, and two inventories with one label are never compared by chance.
func TestFleetDiffPairs(t *testing.T) {
	b := sites(scanOf("shop", oldScan), scanOf("shop", oldScan), scanOf("acme", oldScan))
	a := sites(scanOf("acme", newScan), scanOf("shop", newScan, cf7Crit("5.3.1")))
	b[1].Name = "shop (2)"
	d := DiffFleets(b, a, false, nil)
	if len(d.Sites) != 2 || d.Sites[0].State != StateCompared || d.Sites[1].State != StateNotCompared || !slices.Equal(d.Sites[1].Problems, []string{ProblemDuplicateLabel}) {
		t.Fatalf("%+v", d.Sites)
	}
	if d.Totals.NotComparedFound != 1 || d.Totals.New != 0 {
		t.Errorf("totals: %+v", d.Totals)
	}
	// A new site: what is open there counts.
	d = DiffFleets(sites(scanOf("acme", oldScan)), a, false, nil)
	if open, _ := d.Count(high, false); open != 1 || d.Totals.NewSites != 1 {
		t.Errorf("new site: %d open, %+v", open, d.Totals)
	}
}

// TestFleetDiffCSV: each problem is a row, also without any finding, and all
// rows have the columns of the header.
func TestFleetDiffCSV(t *testing.T) {
	a := scanOf("acme", newScan)
	a.Advisories, a.Findings = nil, nil
	d := DiffFleets(sites(scanOf("acme", oldScan, cf7Crit("5.3.1")), scanOf("gone", oldScan)), sites(a, scanOf("fresh", newScan)), false, []string{"new/bad.json"})
	rows, err := csv.NewReader(strings.NewReader(rendered(t, d.Filter("", true), FormatCSV))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := slices.Index(rows[0], "problem")
	var got []string
	for _, r := range rows[1:] {
		got = append(got, r[0]+" "+r[1]+" "+r[col])
	}
	if want := []string{"acme site_not_compared not_checked", "fresh site_new ", "gone site_not_scanned_now ", " file_not_loaded new/bad.json"}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

// TestByCause: sites with the same cause share a line, and no site is lost
// when there are many causes.
func TestByCause(t *testing.T) {
	var names, causes []string
	for i := range 30 {
		names, causes = append(names, fmt.Sprint("s", i)), append(causes, fmt.Sprint("cause ", min(i/3, 8)))
	}
	out := ByCause("partly", names, causes)
	if len(out) != maxCauses+1 || out[0].Text != "partly (cause 8)" || len(out[0].Sites) != 6 || out[maxCauses].Text != "partly (several causes)" {
		t.Errorf("%+v", out)
	}
	n := 0
	for _, l := range out {
		n += len(l.Sites)
	}
	if n != len(names) {
		t.Errorf("%d of %d sites named", n, len(names))
	}
}

func TestFleetDiffMixedCollections(t *testing.T) {
	f := cf7Crit("5.3.1")
	before := sites(scanOf("saved", oldScan, f), scanOf("fresh", oldScan, f))
	saved, fresh := scanOf("saved", oldScan, f), scanOf("fresh", newScan, f)
	for _, inv := range []*model.Inventory{saved, fresh} {
		inv.Findings = []model.Finding{}
		inv.Advisories = meta(newScan)
	}
	fresh.Plugins[0].Version = ptr("5.3.2")
	saved.Rematched, saved.MatchedAt, saved.MatchedBy = true, newScan, "0.3.1-dev"
	saved.Extend12()
	d := DiffFleets(before, sites(saved, fresh), false, nil)
	if d.Totals.Resolved != 1 || d.Totals.NoLongerInData != 1 || d.Sites[0].SameCollection || !d.Sites[1].SameCollection {
		t.Errorf("mixed collections: %+v", d)
	}
	if got := rendered(t, d, FormatCSV); !strings.Contains(got, "fresh,finding_resolved,") || !strings.Contains(got, "saved,finding_no_longer_in_data,") {
		t.Errorf("mixed CSV: %s", got)
	}
	if got := rendered(t, d.Filter("", true), FormatText); !strings.Contains(got, "same collection for saved") || strings.Contains(got, "for fresh") {
		t.Errorf("mixed notice: %s", got)
	}
	saved.Advisories.Undetermined = []model.ComponentRef{{ComponentType: f.ComponentType, Slug: f.Slug, EntryID: f.EntryID}}
	d = DiffFleets(before, sites(saved, fresh), false, nil)
	if d.Totals.Unsure != 1 || d.Totals.NoLongerInData != 0 || d.Totals.Resolved != 1 {
		t.Errorf("unchecked finding: %+v", d.Totals)
	}
}

func TestDiffAdvisoryData(t *testing.T) {
	for name, change := range map[string]func(*model.AdvisoryMeta){
		"source":  func(m *model.AdvisoryMeta) { m.Source = "other" },
		"fetched": func(m *model.AdvisoryMeta) { m.FetchedAt = newScan },
		"feed":    func(m *model.AdvisoryMeta) { m.FeedUpdatedAt = nil },
		"records": func(m *model.AdvisoryMeta) { m.Records-- },
	} {
		b, a := siteWithAll("store", oldScan), siteWithAll("store", oldScan)
		a.CollectedAt = newScan
		change(a.Advisories)
		change(a.ComposerAdvisories)
		a.Findings = []model.Finding{}
		d := DiffFleets(sites(b, scanOf("other", oldScan)), sites(a, scanOf("other", oldScan)), false, nil)
		if d.Totals.NoLongerInData != 4 || d.Totals.Resolved != 0 || d.Totals.CheckedLess != 1 {
			t.Errorf("%s: %+v", name, d.Totals)
		}
		for _, format := range []Format{FormatText, FormatMarkdown} {
			out := flat(rendered(t, d.Filter("", true), format))
			if !strings.Contains(out, "different advisory data") || !strings.Contains(out, "store") || strings.Contains(out, "other") {
				t.Errorf("%s: %s", name, out)
			}
		}
	}
}

func TestDiffAdvisoryDataAndUpdates(t *testing.T) {
	b, a := siteWithAll("store", oldScan), siteWithAll("store", newScan)
	a.Findings = []model.Finding{}
	a.Plugins[1].Version = ptr("1.1")
	a.Themes = a.Themes[1:]
	d := Diff(sites(b)[0], sites(a)[0])
	if len(d.Resolved) != 2 || len(d.NoLongerInData) != 2 || d.NoLongerInData[0].Slug != "wordpress" || d.NoLongerInData[1].ComponentType != TypeComposer {
		t.Errorf("resolved %v, missing %v", d.Resolved, d.NoLongerInData)
	}
}

// TestDiffAdvisoryDataSpellings: a version that is only written differently
// now is the same release. Its findings are no longer in the data; they are
// not resolved.
func TestDiffAdvisoryDataSpellings(t *testing.T) {
	b, a := siteWithAll("store", oldScan), siteWithAll("store", newScan)
	a.Advisories.Records--
	a.ComposerAdvisories.Records--
	a.Findings = []model.Finding{}
	a.Plugins[1].Version, a.Themes[0].Version, a.Composer[1].Version = ptr("v1.0"), ptr("v1.0"), "v3.14.0"
	x := Diff(sites(b)[0], sites(a)[0])
	if len(x.Spellings) != 3 || len(x.Updated) != 0 || x.Core != nil || len(x.Resolved) != 0 || len(x.NoLongerInData) != 4 {
		t.Errorf("spellings %v, updated %v, resolved %v, missing %v", x.Spellings, x.Updated, x.Resolved, x.NoLongerInData)
	}
	d := DiffFleets(sites(b), sites(a), false, nil)
	if d.Totals.NoLongerInData != 4 || d.Totals.Resolved != 0 || !d.Sites[0].DifferentData || len(d.Sites[0].Spellings) != 3 ||
		!slices.Contains(d.Sites[0].Problems, ProblemMissingAdvisories) {
		t.Errorf("fleet diff: %+v", d.Sites[0])
	}
	csv := rendered(t, d, FormatCSV)
	if strings.Count(csv, "store,spelling,") != 3 || strings.Count(csv, "store,finding_no_longer_in_data,") != 4 || strings.Contains(csv, "finding_resolved") {
		t.Errorf("CSV: %s", csv)
	}
	// A new release is an update: those findings are resolved.
	a.Plugins[1].Version = ptr("1.1")
	if x = Diff(sites(b)[0], sites(a)[0]); len(x.Resolved) != 1 || x.Resolved[0].Slug != "foo" || len(x.NoLongerInData) != 3 {
		t.Errorf("update: resolved %v, missing %v", x.Resolved, x.NoLongerInData)
	}
}

func TestDiffNoticeLeftOut(t *testing.T) {
	before, after := scanOf("acme", oldScan, cf7Crit("5.3.1")), scanOf("acme", newScan, cf7Crit("5.3.1"))
	after.Advisories = meta(oldScan)
	after.Findings = append(after.Findings, fd("plugin", "forms", "1.0", "wf-m", "unknown", "", "", "Forms"))
	d := DiffFleets(sites(before), sites(after), false, nil)
	got := flat(rendered(t, d.Filter("high", true), FormatText))
	if !strings.Contains(got, "1 informational notice left out") || strings.Contains(got, "1 other finding") {
		t.Error(got)
	}
}

func TestNewFindingSites(t *testing.T) {
	old := sites(scanOf("one", oldScan), scanOf("two", oldScan))
	now := sites(scanOf("one", newScan, cf7Crit("5.3"), wooHigh("8.1")), scanOf("two", newScan))
	d := DiffFleets(old, now, true, nil)
	if got := d.headline(); !strings.Contains(got, "2 sites compared. 2 new findings on 1 site") {
		t.Error(got)
	}
}
