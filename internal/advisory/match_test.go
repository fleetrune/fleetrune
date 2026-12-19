package advisory

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

var fetched = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

func writeDataset(t testing.TB, recs []model.AdvisoryRecord) string {
	t.Helper()
	return writeDatasetAt(t, fetched.Format(time.RFC3339), recs)
}

// writeDatasetAt writes a dataset fetched (and feed updated) at fetchedAt.
func writeDatasetAt(t testing.TB, fetchedAt string, recs []model.AdvisoryRecord) string {
	t.Helper()
	if len(recs) == 0 { // a dataset needs one; it is about nothing installed
		recs = []model.AdvisoryRecord{rec("OTHER", model.ComponentPlugin, "not-installed-anywhere", model.AffectedRange{})}
	}
	ds := &model.AdvisoryDataset{
		Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersion, Source: "wordfence",
		FeedUpdatedAt: model.Str(fetchedAt), FetchedAt: fetchedAt,
		Attribution: "Copyright Example", Records: recs,
	}
	var buf bytes.Buffer
	if err := Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "advisories.json")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func rec(id, typ, slug string, ranges ...model.AffectedRange) model.AdvisoryRecord {
	return model.AdvisoryRecord{ID: id, Type: typ, Slug: slug, Title: "t-" + id,
		Severity: model.SeverityMedium, Affected: ranges, FixedVersions: []string{}, Reference: "https://example.test/" + id}
}

func plugin(slug, entry string, version *string) model.Plugin {
	return model.Plugin{Slug: slug, EntryID: entry, Kind: model.PluginStandard, Version: version, OriginHint: model.OriginUnknown}
}

func inventory(core *string, plugins []model.Plugin, themes []model.Theme) *model.Inventory {
	return &model.Inventory{WordPress: model.WordPress{Layout: model.LayoutStandard, Version: core}, Plugins: plugins, Themes: themes}
}

func matchNow(t *testing.T, path string, inv *model.Inventory) model.Check {
	t.Helper()
	c, err := Match([]string{path}, inv, Options{Now: fetched.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ids(fs []model.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.AdvisoryID)
	}
	return out
}

// TestMatchRangeBoundaries covers A-16: inclusive and exclusive bounds, open
// bounds, prerelease versions and PHP's quirks, for a single plugin.
func TestMatchRangeBoundaries(t *testing.T) {
	r := func(from string, fi bool, to string, ti bool) model.AffectedRange {
		return model.AffectedRange{From: from, FromInclusive: fi, To: to, ToInclusive: ti}
	}
	cases := []struct {
		name      string
		installed string
		ranges    []model.AffectedRange
		want      bool
	}{
		{"inclusive from, at bound", "1.0.0", []model.AffectedRange{r("1.0.0", true, "2.0.0", false)}, true},
		{"exclusive from, at bound", "1.0.0", []model.AffectedRange{r("1.0.0", false, "2.0.0", false)}, false},
		{"exclusive from, above", "1.0.1", []model.AffectedRange{r("1.0.0", false, "2.0.0", false)}, true},
		{"inclusive to, at bound", "2.0.0", []model.AffectedRange{r("1.0.0", true, "2.0.0", true)}, true},
		{"exclusive to, at bound", "2.0.0", []model.AffectedRange{r("1.0.0", true, "2.0.0", false)}, false},
		{"below range", "0.9.9", []model.AffectedRange{r("1.0.0", true, "2.0.0", true)}, false},
		{"above range", "2.0.1", []model.AffectedRange{r("1.0.0", true, "2.0.0", true)}, false},
		{"open lower bound", "0.0.1", []model.AffectedRange{r("", false, "2.0.0", false)}, true},
		{"open upper bound", "99.0", []model.AffectedRange{r("1.0.0", true, "", false)}, true},
		{"open upper, below", "0.9", []model.AffectedRange{r("1.0.0", true, "", false)}, false},
		{"all versions", "123.4", []model.AffectedRange{r("", false, "", false)}, true},
		{"single version hit", "1.5", []model.AffectedRange{r("1.5", true, "1.5", true)}, true},
		{"single version miss", "1.5.1", []model.AffectedRange{r("1.5", true, "1.5", true)}, false},
		{"second range matches", "3.0.5", []model.AffectedRange{r("", false, "2.0", false), r("3.0", true, "3.1", false)}, true},
		{"between ranges", "2.5", []model.AffectedRange{r("", false, "2.0", false), r("3.0", true, "3.1", false)}, false},
		{"beta before release", "2.0.0-beta1", []model.AffectedRange{r("", false, "2.0.0", false)}, true},
		{"RC before release", "2.0.0RC2", []model.AffectedRange{r("", false, "2.0.0", false)}, true},
		{"dev before release", "2.0.0-dev", []model.AffectedRange{r("", false, "2.0.0", false)}, true},
		{"alpha before beta bound", "2.0.0-alpha", []model.AffectedRange{r("", false, "2.0.0-beta", false)}, true},
		{"pl after release", "2.0.0pl1", []model.AffectedRange{r("", false, "2.0.0", true)}, false},
		{"prerelease of lower bound excluded", "1.0.0-beta", []model.AffectedRange{r("1.0.0", true, "2.0.0", false)}, false},
		{"numeric not lexical", "1.10", []model.AffectedRange{r("", false, "1.9", true)}, false},
		{"php: 1.0 < 1.0.0", "1.0", []model.AffectedRange{r("", false, "1.0.0", false)}, true},
		{"1.0.0 can be 1.0", "1.0.0", []model.AffectedRange{r("", false, "1.0", true)}, true},
		{"inverted range matches nothing", "1.5", []model.AffectedRange{r("2.0", true, "1.0", true)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeDataset(t, []model.AdvisoryRecord{rec("X", model.ComponentPlugin, "acme-forms", tc.ranges...)})
			inv := inventory(model.Str("6.7"), []model.Plugin{plugin("acme-forms", "acme-forms/acme-forms.php", model.Str(tc.installed))}, []model.Theme{})
			c := matchNow(t, path, inv)
			if c.Status != model.CheckOK || c.Reason != nil {
				t.Fatalf("check = %+v", c)
			}
			if got := len(inv.Findings) == 1; got != tc.want {
				t.Fatalf("matched = %v, want %v (findings %+v)", got, tc.want, inv.Findings)
			}
		})
	}
}

func TestMatchAllTypes(t *testing.T) {
	cvss := 7.5
	recs := []model.AdvisoryRecord{
		rec("CORE-1", model.ComponentCore, "wordpress", model.AffectedRange{From: "6.0", FromInclusive: true, To: "6.4.2", ToInclusive: true}),
		rec("CORE-2", model.ComponentCore, "wordpress", model.AffectedRange{To: "5.0"}),
		rec("AF-2", model.ComponentPlugin, "acme-forms", model.AffectedRange{To: "2.0.0"}),
		rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{}),
		rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{To: "9"}), // duplicate id
		rec("HF-1", model.ComponentPlugin, "hello-fleet", model.AffectedRange{}),
		rec("MU-1", model.ComponentPlugin, "acme-mu", model.AffectedRange{}),
		rec("AT-1", model.ComponentTheme, "acme-theme", model.AffectedRange{From: "1.0", To: "1.5", ToInclusive: true}),
		rec("AT-1", model.ComponentPlugin, "acme-theme", model.AffectedRange{}), // same slug, other type
		rec("NI-1", model.ComponentPlugin, "not-installed", model.AffectedRange{}),
	}
	recs[2].CVE = model.Str("CVE-2026-0002")
	recs[2].CVSS = &cvss
	recs[2].Severity = model.SeverityHigh
	recs[2].FixedVersions = []string{"2.0.0"}
	path := writeDataset(t, recs)

	custom := plugin("hello-fleet", "hello-fleet.php", model.Str("1.0"))
	custom.OriginHint = model.OriginCustomUpdateSource
	mu := plugin("acme-mu", "acme-mu.php", model.Str("0.1"))
	mu.Kind = model.PluginMustUse
	inv := inventory(model.Str("6.4.2"), []model.Plugin{
		plugin("acme-forms", "acme-forms/acme-forms.php", model.Str("1.9")),
		plugin("acme-forms", "acme-forms/legacy.php", model.Str("3.0")),
		custom, mu,
	}, []model.Theme{{Slug: "acme-theme", Version: model.Str("1.5")}})

	c := matchNow(t, path, inv)
	if c.Status != model.CheckOK {
		t.Fatalf("check = %+v", c)
	}
	want := []string{"CORE-1", "AF-1", "AF-2", "AF-1", "MU-1", "HF-1", "AT-1"}
	if got := ids(inv.Findings); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	f := inv.Findings
	if f[0].ComponentType != model.ComponentCore || f[0].Slug != "wordpress" || f[0].EntryID != nil || f[0].InstalledVersion != "6.4.2" {
		t.Fatalf("core finding = %+v", f[0])
	}
	if *f[1].EntryID != "acme-forms/acme-forms.php" || *f[3].EntryID != "acme-forms/legacy.php" {
		t.Fatalf("entry ordering wrong: %+v", f)
	}
	af2 := f[2]
	if af2.Severity != model.SeverityHigh || *af2.CVSS != 7.5 || *af2.CVE != "CVE-2026-0002" || *af2.FixedVersion != "2.0.0" ||
		af2.Source != "wordfence" || af2.Reference != "https://example.test/AF-2" || af2.Title != "t-AF-2" ||
		af2.Confidence != model.ConfidenceSlugAndVersion {
		t.Fatalf("finding fields = %+v", af2)
	}
	if f[5].Confidence != model.ConfidenceLow {
		t.Fatalf("custom update source must give low confidence: %+v", f[5])
	}
	if f[6].ComponentType != model.ComponentTheme || f[6].EntryID != nil {
		t.Fatalf("theme finding = %+v", f[6])
	}
	a := inv.Advisories
	if a == nil || a.Source != "wordfence" || a.Records != len(recs) || a.Attribution != "Copyright Example" ||
		a.FetchedAt != "2026-12-15T09:00:00Z" || a.FeedUpdatedAt == nil || a.Undetermined == nil || len(a.Undetermined) != 0 {
		t.Fatalf("meta = %+v", a)
	}
}

func TestUncheckedLimit(t *testing.T) {
	const entries = 100
	for _, ranges := range []int{1, 1000} {
		inv := inventory(model.Str("6.7"), []model.Plugin{}, []model.Theme{})
		for i := range entries {
			inv.Plugins = append(inv.Plugins, plugin("tools", fmt.Sprintf("tools/%d.php", i), nil))
		}
		n := min(policy.MaxFindings/entries, MaxUncheckedVersions/(entries*ranges)) + 1
		var records []model.AdvisoryRecord
		for i := range n {
			r := rec(fmt.Sprintf("test-%d", i), model.ComponentPlugin, "tools", model.AffectedRange{})
			r.Affected = make([]model.AffectedRange, ranges)
			records = append(records, r)
		}
		c := matchNow(t, writeDataset(t, records), inv)
		if c.Status != model.CheckFailed || c.Reason == nil || *c.Reason != model.ReasonLimitReached || inv.Advisories != nil || inv.Findings != nil {
			t.Fatalf("%d ranges: %+v", ranges, c)
		}
	}
}

func TestMatchUndetermined(t *testing.T) {
	recs := []model.AdvisoryRecord{
		rec("CORE-1", model.ComponentCore, "wordpress", model.AffectedRange{}),
		rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{}),
		rec("AF-2", model.ComponentPlugin, "acme-forms", model.AffectedRange{To: "1"}),
		rec("AT-1", model.ComponentTheme, "acme-theme", model.AffectedRange{}),
	}
	path := writeDataset(t, recs)
	inv := inventory(nil, []model.Plugin{
		plugin("acme-forms", "acme-forms/a.php", nil),
		plugin("acme-forms", "acme-forms/b.php", model.Str("2.0")),
		plugin("acme-shop", "acme-shop/s.php", nil), // no records: not undetermined
	}, []model.Theme{{Slug: "acme-theme", Version: model.Str("not a version")}})
	c := matchNow(t, path, inv)
	if c.Status != model.CheckPartial || c.Reason == nil || *c.Reason != model.ReasonUndetermined {
		t.Fatalf("check = %+v", c)
	}
	u := inv.Advisories.Undetermined
	if len(u) == 3 && (len(u[0].Details) != 1 || len(u[1].Details) != 2 || u[1].Details[1].AdvisoryID != "AF-2" || len(u[2].Details) != 1) {
		t.Errorf("missing unchecked records: %+v", u)
	}
	if len(u) != 3 || u[0].ComponentType != model.ComponentCore || u[1].Slug != "acme-forms" || *u[1].EntryID != "acme-forms/a.php" ||
		u[2].ComponentType != model.ComponentTheme {
		t.Fatalf("undetermined = %+v", u)
	}
	// The plugin entry with a known version is still matched, once per advisory.
	if got := ids(inv.Findings); !reflect.DeepEqual(got, []string{"AF-1"}) {
		t.Fatalf("findings = %v", got)
	}
}

func TestMatchNoInstalledMatch(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{rec("NI-1", model.ComponentPlugin, "not-installed", model.AffectedRange{})})
	inv := inventory(model.Str("6.7"), []model.Plugin{plugin("acme-forms", "acme-forms/a.php", model.Str("1"))}, []model.Theme{})
	c := matchNow(t, path, inv)
	if c.Status != model.CheckOK || inv.Findings == nil || len(inv.Findings) != 0 || inv.Advisories.Records != 1 {
		t.Fatalf("check=%+v findings=%#v meta=%+v", c, inv.Findings, inv.Advisories)
	}
	// Nothing installed: still ok, [] not nil.
	inv = inventory(model.Str("6.7"), []model.Plugin{}, []model.Theme{})
	c = matchNow(t, writeDataset(t, nil), inv)
	if c.Status != model.CheckOK || inv.Findings == nil || inv.Advisories.Undetermined == nil || inv.Advisories.Records != 1 {
		t.Fatalf("check=%+v inv=%+v", c, inv)
	}
}

func TestMatchStale(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{})})
	newInv := func(v *string) *model.Inventory {
		return inventory(model.Str("6.7"), []model.Plugin{plugin("acme-forms", "acme-forms/a.php", v)}, []model.Theme{})
	}
	cases := []struct {
		name   string
		now    time.Time
		maxAge time.Duration
		ver    *string
		status string
		reason string
	}{
		{"fresh", fetched.Add(24 * time.Hour), 0, model.Str("1"), model.CheckOK, ""},
		{"exactly max age", fetched.Add(policy.DefaultMaxAdvisoryAge), 0, model.Str("1"), model.CheckOK, ""},
		{"stale default", fetched.Add(policy.DefaultMaxAdvisoryAge + time.Second), 0, model.Str("1"), model.CheckStale, model.ReasonStaleDataset},
		{"custom max age", fetched.Add(2 * time.Hour), time.Hour, model.Str("1"), model.CheckStale, model.ReasonStaleDataset},
		{"undetermined only", fetched.Add(time.Hour), 0, nil, model.CheckPartial, model.ReasonUndetermined},
		{"stale and undetermined: partial wins", fetched.Add(30 * 24 * time.Hour), 0, nil, model.CheckPartial, model.ReasonMultipleReasons},
		{"future fetch time", fetched.Add(-time.Hour), 0, model.Str("1"), model.CheckOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := newInv(tc.ver)
			c, err := Match([]string{path}, inv, Options{Now: tc.now, MaxAge: tc.maxAge})
			if err != nil {
				t.Fatal(err)
			}
			reason := ""
			if c.Reason != nil {
				reason = *c.Reason
			}
			if c.ID != model.CheckAdvisories || c.Status != tc.status || reason != tc.reason {
				t.Fatalf("check = %s/%s, want %s/%s", c.Status, reason, tc.status, tc.reason)
			}
			if tc.ver != nil && len(inv.Findings) != 1 {
				t.Fatalf("stale dataset must still be used: %+v", inv.Findings)
			}
		})
	}
}

func TestMatchErrorsLeaveInventoryUntouched(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(doc(validRecord)+"garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := writeDataset(t, []model.AdvisoryRecord{rec("A", model.ComponentPlugin, "acme-forms", model.AffectedRange{})})
	cases := []struct {
		name   string
		path   string
		lim    Limits
		want   error
		reason string
	}{
		{"missing", filepath.Join(dir, "nope.json"), Limits{}, ErrDatasetUnreadable, model.ReasonUnreadable},
		{"invalid", bad, Limits{}, ErrDatasetInvalid, model.ReasonMalformed},
		{"oversized", big, Limits{MaxBytes: 100}, ErrDatasetTooLarge, model.ReasonLimitReached},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventory(model.Str("6.7"), []model.Plugin{plugin("acme-forms", "acme-forms/a.php", model.Str("1"))}, nil)
			c, err := match([]string{tc.path}, inv, Options{Now: fetched}, tc.lim)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), dir) {
				t.Fatalf("error contains path: %v", err)
			}
			if c.Status != model.CheckFailed || *c.Reason != tc.reason {
				t.Fatalf("check = %+v", c)
			}
			if inv.Advisories != nil || inv.Findings != nil {
				t.Fatalf("inventory modified on error")
			}
		})
	}
	two := writeDataset(t, []model.AdvisoryRecord{
		rec("A", model.ComponentPlugin, "acme-forms", model.AffectedRange{}),
		rec("B", model.ComponentPlugin, "acme-forms", model.AffectedRange{}),
	})
	inv := inventory(nil, nil, nil)
	if _, err := match([]string{two}, inv, Options{}, Limits{MaxRecords: 1}); !errors.Is(err, ErrDatasetTooLarge) || inv.Advisories != nil {
		t.Fatalf("too many records: %v", err)
	}
}

func TestMatchFindingCap(t *testing.T) {
	// One slug with many entries and many records produces more than
	// MaxFindings findings; the first MaxFindings in output order are kept.
	const entries = 30
	recCount := policy.MaxFindings/entries + 50
	recs := make([]model.AdvisoryRecord, 0, recCount)
	for i := 0; i < recCount; i++ {
		recs = append(recs, rec(strings.Repeat("0", 6-len(itoa(i)))+itoa(i), model.ComponentPlugin, "acme-forms", model.AffectedRange{}))
	}
	path := writeDataset(t, recs)
	var plugins []model.Plugin
	for i := 0; i < entries; i++ {
		plugins = append(plugins, plugin("acme-forms", "acme-forms/e"+itoa(100+i)+".php", model.Str("1")))
	}
	inv := inventory(model.Str("6.7"), plugins, []model.Theme{})
	c := matchNow(t, path, inv)
	if len(inv.Findings) != policy.MaxFindings {
		t.Fatalf("findings = %d", len(inv.Findings))
	}
	// core has no records, so only limit_reached applies.
	if c.Status != model.CheckPartial || *c.Reason != model.ReasonLimitReached {
		t.Fatalf("check = %+v", c)
	}
	for i := 1; i < len(inv.Findings); i++ {
		if !findingLess(&inv.Findings[i-1], &inv.Findings[i]) {
			t.Fatalf("findings not strictly sorted at %d", i)
		}
	}
	if *inv.Findings[0].EntryID != "acme-forms/e100.php" || inv.Findings[0].AdvisoryID != "000000" {
		t.Fatalf("first finding = %+v", inv.Findings[0])
	}
	// Limit plus stale: partial wins, reason multiple.
	inv = inventory(model.Str("6.7"), plugins, []model.Theme{})
	c, err := Match([]string{path}, inv, Options{Now: fetched.Add(30 * 24 * time.Hour)})
	if err != nil || c.Status != model.CheckPartial || *c.Reason != model.ReasonMultipleReasons {
		t.Fatalf("limit+stale: %+v %v", c, err)
	}
}

// TestMatchMissingInventoryParts: a part of the inventory that was not
// available (nil) can never yield "ok".
func TestMatchMissingInventoryParts(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{})})
	plugins := []model.Plugin{plugin("acme-forms", "acme-forms/a.php", model.Str("1"))}
	stale := fetched.Add(30 * 24 * time.Hour)
	cases := []struct {
		name         string
		core         *string
		plugins      []model.Plugin
		themes       []model.Theme
		now          time.Time
		status       string
		reason       string
		undetermined int
	}{
		{"all present", model.Str("6.7"), plugins, []model.Theme{}, fetched, model.CheckOK, "", 0},
		{"nil core version, no core records", nil, plugins, []model.Theme{}, fetched, model.CheckPartial, model.ReasonUndetermined, 1},
		{"core version outside grammar", model.Str("6.7 beta"), plugins, []model.Theme{}, fetched, model.CheckPartial, model.ReasonUndetermined, 1},
		{"nil plugins", model.Str("6.7"), nil, []model.Theme{}, fetched, model.CheckPartial, model.ReasonUndetermined, 0},
		{"nil themes", model.Str("6.7"), plugins, nil, fetched, model.CheckPartial, model.ReasonUndetermined, 0},
		{"everything missing", nil, nil, nil, fetched, model.CheckPartial, model.ReasonUndetermined, 1},
		{"nil plugins and stale", model.Str("6.7"), nil, []model.Theme{}, stale, model.CheckPartial, model.ReasonMultipleReasons, 0},
		{"stale only", model.Str("6.7"), plugins, []model.Theme{}, stale, model.CheckStale, model.ReasonStaleDataset, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventory(tc.core, tc.plugins, tc.themes)
			c, err := Match([]string{path}, inv, Options{Now: tc.now})
			if err != nil {
				t.Fatal(err)
			}
			reason := ""
			if c.Reason != nil {
				reason = *c.Reason
			}
			if c.Status != tc.status || reason != tc.reason {
				t.Fatalf("check = %s/%s, want %s/%s", c.Status, reason, tc.status, tc.reason)
			}
			u := inv.Advisories.Undetermined
			if len(u) != tc.undetermined {
				t.Fatalf("undetermined = %+v", u)
			}
			if tc.undetermined == 1 && (u[0].ComponentType != model.ComponentCore || u[0].Slug != "wordpress" || u[0].EntryID != nil) {
				t.Fatalf("core ref = %+v", u[0])
			}
		})
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestMatchHostileTitleSanitized(t *testing.T) {
	r := rec("A", model.ComponentPlugin, "acme-forms", model.AffectedRange{})
	path := writeDataset(t, []model.AdvisoryRecord{r})
	// Write sanitizes, so inject the escape into the file directly.
	b, _ := os.ReadFile(path)
	b = bytes.Replace(b, []byte(`"title":"t-A"`), []byte(`"title":"\u001b]0;pwned\u0007\u001b[2Jx"`), 1)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	inv := inventory(nil, []model.Plugin{plugin("acme-forms", "acme-forms/a.php", model.Str("1"))}, nil)
	matchNow(t, path, inv)
	if got := inv.Findings[0].Title; strings.ContainsAny(got, "\x1b\x07") || got != "]0;pwned[2Jx" {
		t.Fatalf("title = %q", got)
	}
}

// TestMatchFixedVersionMultiBranch: software with several maintained
// branches lists one fix per branch. The finding names the lowest fix above
// the installed version (5.8 -> 5.8.3, never 4.7.22), and null when every
// listed fix is at or below it.
func TestMatchFixedVersionMultiBranch(t *testing.T) {
	r := rec("CORE-MB", model.ComponentCore, "wordpress", model.AffectedRange{From: "3.7", FromInclusive: true, To: "6.4.2", ToInclusive: true})
	r.FixedVersions = []string{"6.4.3", "3.7.37", "4.7.22", "5.8.3", "4.9.20", "5.9.2", "6.0.1"}
	path := writeDataset(t, []model.AdvisoryRecord{r})
	for _, tc := range []struct {
		installed string
		want      *string
	}{
		{"5.8", model.Str("5.8.3")},
		{"5.8.2", model.Str("5.8.3")},
		{"4.7.1", model.Str("4.7.22")},
		{"3.7", model.Str("3.7.37")},
		{"6.4.2", model.Str("6.4.3")},
		{"5.9.9", model.Str("6.0.1")},
	} {
		inv := inventory(model.Str(tc.installed), []model.Plugin{}, []model.Theme{})
		matchNow(t, path, inv)
		if len(inv.Findings) != 1 {
			t.Fatalf("%s: findings = %+v", tc.installed, inv.Findings)
		}
		if got := inv.Findings[0].FixedVersion; (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("installed %s: fixed_version = %v, want %v", tc.installed, deref(got), deref(tc.want))
		}
	}
	// Every listed fix below the installed version: no fix for this version.
	r.Affected = []model.AffectedRange{{}}
	r.FixedVersions = []string{"4.7.22", "5.8.3"}
	inv := inventory(model.Str("6.1"), []model.Plugin{}, []model.Theme{})
	matchNow(t, writeDataset(t, []model.AdvisoryRecord{r}), inv)
	if len(inv.Findings) != 1 || inv.Findings[0].FixedVersion != nil {
		t.Fatalf("no fix above 6.1 must give null: %+v", inv.Findings)
	}
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

// TestMatchNestedThemes: a theme one level deeper ("group/astra") matches
// advisories for its directory name and keeps its full slug in findings and
// in the undetermined list.
func TestMatchNestedThemes(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{
		rec("TH-1", model.ComponentTheme, "astra", model.AffectedRange{To: "2.0", ToInclusive: true}),
		rec("TH-2", model.ComponentTheme, "kadence", model.AffectedRange{}),
	})
	inv := inventory(model.Str("6.4.3"), []model.Plugin{}, []model.Theme{
		{Slug: "group/astra", Version: model.Str("1.0")},
		{Slug: "other/kadence"},
	})
	c := matchNow(t, path, inv)
	if len(inv.Findings) != 1 || inv.Findings[0].Slug != "group/astra" || inv.Findings[0].AdvisoryID != "TH-1" {
		t.Fatalf("findings = %+v", inv.Findings)
	}
	u := inv.Advisories.Undetermined
	if c.Status != model.CheckPartial || len(u) != 1 || u[0].Slug != "other/kadence" {
		t.Fatalf("check %+v undetermined %+v", c, u)
	}
}

// TestMatchDeadline: matching past the deadline fails closed: the
// check is failed/deadline_exceeded and no findings are reported.
func TestMatchDeadline(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{})})
	inv := inventory(model.Str("6.4.3"), []model.Plugin{plugin("acme-forms", "acme-forms/acme-forms.php", model.Str("1.0"))}, []model.Theme{})
	// What an earlier match found must not stay, as if it were all there is.
	inv.Findings = []model.Finding{{AdvisoryID: "OLD"}}
	c, err := Match([]string{path}, inv, Options{Now: fetched, Deadline: time.Now().Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != model.CheckFailed || *c.Reason != model.ReasonDeadline || inv.Advisories != nil || inv.Findings != nil {
		t.Fatalf("check %+v advisories %+v findings %+v", c, inv.Advisories, inv.Findings)
	}
}

// TestMatchComparisonBudget: total matching work is bounded. Entries
// that share a version are compared once per record, so a site with many
// entry files of one plugin costs no more than one; distinct versions spend
// the budget and the check fails closed with limit_reached.
func TestMatchComparisonBudget(t *testing.T) {
	var ranges []model.AffectedRange
	for i := 0; i < 50; i++ {
		ranges = append(ranges, model.AffectedRange{From: fmt.Sprintf("%d.0", i), FromInclusive: true, To: fmt.Sprintf("%d.5", i)})
	}
	path := writeDataset(t, []model.AdvisoryRecord{rec("M-1", model.ComponentPlugin, "multi", ranges...)})
	same := []model.Plugin{}
	distinct := []model.Plugin{}
	for i := 0; i < 500; i++ {
		same = append(same, plugin("multi", fmt.Sprintf("multi/e%03d.php", i), model.Str("1.2")))
		distinct = append(distinct, plugin("multi", fmt.Sprintf("multi/e%03d.php", i), model.Str(fmt.Sprintf("1.%d", i))))
	}
	inv := inventory(model.Str("6.4.3"), same, []model.Theme{})
	c, err := Match([]string{path}, inv, Options{Now: fetched, MaxComparisons: 1000})
	if err != nil || c.Status != model.CheckOK || len(inv.Findings) != 500 {
		t.Fatalf("shared version: check %+v err %v findings %d", c, err, len(inv.Findings))
	}
	inv = inventory(model.Str("6.4.3"), distinct, []model.Theme{})
	c, err = Match([]string{path}, inv, Options{Now: fetched, MaxComparisons: 1000})
	if err != nil || c.Status != model.CheckFailed || *c.Reason != model.ReasonLimitReached || inv.Findings != nil || inv.Advisories != nil {
		t.Fatalf("distinct versions: check %+v err %v", c, err)
	}
}

// TestMatchStaleRule: a dataset is stale when fetched_at OR feed_updated_at
// is older than the maximum age, and advisories.stale stays true when the
// check is partial for another reason.
func TestMatchStaleRule(t *testing.T) {
	recent := fetched.Format(time.RFC3339)
	old := fetched.Add(-60 * 24 * time.Hour).Format(time.RFC3339)
	write := func(feed *string, fetchedAt string) string {
		ds := &model.AdvisoryDataset{Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersion, Source: "wordfence",
			FeedUpdatedAt: feed, FetchedAt: fetchedAt, Attribution: "A",
			Records: []model.AdvisoryRecord{rec("X", model.ComponentPlugin, "x", model.AffectedRange{})}}
		var buf bytes.Buffer
		if err := Write(&buf, ds); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "a.json")
		os.WriteFile(p, buf.Bytes(), 0o600)
		return p
	}
	for _, tc := range []struct {
		name      string
		feed      *string
		fetchedAt string
		core      *string
		status    string
		reason    string
		stale     bool
	}{
		{"fresh", model.Str(recent), recent, model.Str("6.4.3"), model.CheckOK, "", false},
		{"fresh, no feed time", nil, recent, model.Str("6.4.3"), model.CheckOK, "", false},
		{"old fetch", model.Str(recent), old, model.Str("6.4.3"), model.CheckStale, model.ReasonStaleDataset, true},
		{"old feed, recent copy", model.Str(old), recent, model.Str("6.4.3"), model.CheckStale, model.ReasonStaleDataset, true},
		{"old feed and partial", model.Str(old), recent, nil, model.CheckPartial, model.ReasonMultipleReasons, true},
	} {
		inv := inventory(tc.core, []model.Plugin{}, []model.Theme{})
		c, err := Match([]string{write(tc.feed, tc.fetchedAt)}, inv, Options{Now: fetched.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if c.Status != tc.status || (tc.reason != "" && *c.Reason != tc.reason) || inv.Advisories.Stale != tc.stale {
			t.Errorf("%s: check %+v stale %v", tc.name, c, inv.Advisories.Stale)
		}
	}
	if r := Staleness(Header{FetchedAt: old, FeedUpdatedAt: model.Str(old)}, fetched, 7*24*time.Hour); r != StaleBoth {
		t.Errorf("Staleness both = %v", r)
	}
}

// TestStalenessFuture: a timestamp more than policy.MaxClockSkew (24 h) after
// the scan's time cannot be right (a wrong clock, or a doctored file), so the
// dataset counts as stale; up to 24 h ahead is clock skew and not stale.
func TestStalenessFuture(t *testing.T) {
	now := fetched
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	week := 7 * 24 * time.Hour
	for _, tc := range []struct {
		name    string
		fetched string
		feed    *string
		want    StaleRule
	}{
		{"fetched 1 h ahead (skew)", at(time.Hour), nil, NotStale},
		{"fetched exactly 24 h ahead", at(24 * time.Hour), nil, NotStale},
		{"fetched 24 h 1 s ahead", at(24*time.Hour + time.Second), nil, StaleFuture},
		{"fetched 30 days ahead", at(30 * 24 * time.Hour), model.Str(at(-time.Hour)), StaleFuture},
		{"feed updated 2 days ahead", at(-time.Hour), model.Str(at(48 * time.Hour)), StaleFuture},
		{"future wins over old", at(48 * time.Hour), model.Str(at(-60 * 24 * time.Hour)), StaleFuture},
	} {
		if got := Staleness(Header{FetchedAt: tc.fetched, FeedUpdatedAt: tc.feed}, now, week); got != tc.want {
			t.Errorf("%s: Staleness = %v, want %v", tc.name, got, tc.want)
		}
		if got := IsStale(Header{FetchedAt: tc.fetched, FeedUpdatedAt: tc.feed}, now, week); got != (tc.want != NotStale) {
			t.Errorf("%s: IsStale = %v", tc.name, got)
		}
	}
	// Through Match: stale check, findings still produced.
	path := writeDatasetAt(t, at(3*24*time.Hour), []model.AdvisoryRecord{rec("AF-1", model.ComponentPlugin, "acme-forms", model.AffectedRange{})})
	inv := inventory(model.Str("6.4.3"), []model.Plugin{plugin("acme-forms", "acme-forms/acme-forms.php", model.Str("1.0"))}, []model.Theme{})
	c, err := Match([]string{path}, inv, Options{Now: now})
	if err != nil || c.Status != model.CheckStale || *c.Reason != model.ReasonStaleDataset || !inv.Advisories.Stale || len(inv.Findings) != 1 {
		t.Fatalf("future dataset: check %+v err %v advisories %+v", c, err, inv.Advisories)
	}
}

// TestMatchSlugCaseInsensitive: a plugin folder that differs from the
// advisory's slug only in letter case ("Akismet/") is still matched; the
// finding keeps the installed slug.
func TestMatchSlugCaseInsensitive(t *testing.T) {
	path := writeDataset(t, []model.AdvisoryRecord{
		rec("P-1", model.ComponentPlugin, "akismet", model.AffectedRange{To: "5.0", ToInclusive: true}),
	})
	inv := inventory(model.Str("6.4.3"), []model.Plugin{plugin("Akismet", "Akismet/akismet.php", model.Str("4.0"))}, []model.Theme{})
	matchNow(t, path, inv)
	if len(inv.Findings) != 1 || inv.Findings[0].Slug != "Akismet" {
		t.Fatalf("findings = %+v", inv.Findings)
	}
}

// TestMatchHelloDollyAlias: WordPress bundles Hello Dolly as plugins/hello.php
// (slug "hello"), while advisories name it "hello-dolly". Only that exact
// entry gets the alias, and the finding keeps the inventory's slug.
func TestMatchHelloDollyAlias(t *testing.T) {
	v := "1.7.2"
	path := writeDataset(t, []model.AdvisoryRecord{
		rec("HD-1", model.ComponentPlugin, "hello-dolly", model.AffectedRange{To: "1.7.3"}),
	})
	inv := inventory(nil, []model.Plugin{plugin("hello", "hello.php", &v)}, nil)
	matchNow(t, path, inv)
	if len(inv.Findings) != 1 || inv.Findings[0].AdvisoryID != "HD-1" || inv.Findings[0].Slug != "hello" {
		t.Fatalf("hello.php should match hello-dolly and keep slug hello: %+v", inv.Findings)
	}
	// A directory plugin that happens to be called "hello" is not Hello Dolly.
	inv = inventory(nil, []model.Plugin{plugin("hello", "hello/hello.php", &v)}, nil)
	matchNow(t, path, inv)
	if len(inv.Findings) != 0 {
		t.Fatalf("hello/hello.php must not match hello-dolly: %+v", inv.Findings)
	}
}

// TestMatchBranchDependentFix: records for software with several maintained
// branches (WordPress core) often give one wide affected range and one fix
// per branch. When the lowest fix above the installed version lies inside
// an affected range itself, it is only the fix of its own branch, and the
// finding says so; selection is unchanged.
func TestMatchBranchDependentFix(t *testing.T) {
	wide := rec("WP-1", model.ComponentCore, "wordpress", model.AffectedRange{From: "", To: "6.4.1", ToInclusive: true})
	wide.FixedVersions = []string{"6.3.3", "6.4.2"}
	split := rec("WP-2", model.ComponentCore, "wordpress",
		model.AffectedRange{To: "6.3.2", ToInclusive: true}, model.AffectedRange{From: "6.4", FromInclusive: true, To: "6.4.1", ToInclusive: true})
	split.FixedVersions = []string{"6.3.3", "6.4.2"}
	single := rec("WP-3", model.ComponentCore, "wordpress", model.AffectedRange{To: "6.4.1", ToInclusive: true})
	single.FixedVersions = []string{"6.3.3"}
	none := rec("WP-4", model.ComponentCore, "wordpress", model.AffectedRange{To: "6.4.1", ToInclusive: true})
	path := writeDataset(t, []model.AdvisoryRecord{wide, split, single, none})
	type want struct {
		fixed  string
		branch bool
	}
	for installed, w := range map[string]map[string]want{
		"6.2":   {"WP-1": {"6.3.3", true}, "WP-2": {"6.3.3", false}, "WP-3": {"6.3.3", false}, "WP-4": {"", false}},
		"6.3.1": {"WP-1": {"6.3.3", true}, "WP-2": {"6.3.3", false}, "WP-3": {"6.3.3", false}, "WP-4": {"", false}},
		"6.4.1": {"WP-1": {"6.4.2", false}, "WP-2": {"6.4.2", false}, "WP-3": {"", false}, "WP-4": {"", false}},
	} {
		inv := inventory(model.Str(installed), []model.Plugin{}, []model.Theme{})
		matchNow(t, path, inv)
		if len(inv.Findings) != 4 {
			t.Fatalf("%s: %d findings, want 4", installed, len(inv.Findings))
		}
		for _, f := range inv.Findings {
			fixed := ""
			if f.FixedVersion != nil {
				fixed = *f.FixedVersion
			}
			if got := (want{fixed, f.FixedVersionBranchDependent}); got != w[f.AdvisoryID] {
				t.Errorf("installed %s, %s: %+v, want %+v", installed, f.AdvisoryID, got, w[f.AdvisoryID])
			}
		}
	}
}

// plugins/foo.php and mu-plugins/foo.php have the same slug and entry ID. Each
// is compared with its own version.
func TestMatchTwoKindsOfOneName(t *testing.T) {
	r := rec("W1", model.ComponentPlugin, "foo", model.AffectedRange{To: "1.1"})
	r.FixedVersions = []string{"1.1"}
	older := rec("W2", model.ComponentPlugin, "foo", model.AffectedRange{To: "0.9"})
	older.FixedVersions = []string{"0.9"}
	path := writeDataset(t, []model.AdvisoryRecord{r, older})
	for _, c := range []struct {
		name          string
		normal, must  *string
		findings      []string // advisory and installed version
		targets       []string // installed version and target
		undeterminate int
	}{
		{"one affected", model.Str("1.0"), model.Str("1.1"), []string{"W1 1.0"}, []string{"1.0 1.1"}, 0},
		{"the other affected", model.Str("1.1"), model.Str("1.0"), []string{"W1 1.0"}, []string{"1.0 1.1"}, 0},
		{"both, two versions", model.Str("1.0"), model.Str("0.5"), []string{"W1 0.5", "W1 1.0", "W2 0.5"}, []string{"0.5 1.1", "1.0 1.1"}, 0},
		{"both, one version", model.Str("1.0"), model.Str("1.0"), []string{"W1 1.0"}, []string{"1.0 1.1"}, 0},
		{"one unknown", nil, model.Str("1.0"), []string{"W1 1.0"}, []string{"1.0 1.1"}, 1},
	} {
		must := plugin("foo", "foo.php", c.must)
		must.Kind = model.PluginMustUse
		inv := inventory(model.Str("6.8"), []model.Plugin{plugin("foo", "foo.php", c.normal), must}, []model.Theme{})
		var ups []UpdateTarget
		if _, err := Match([]string{path}, inv, Options{Now: fetched, Updates: &ups}); err != nil {
			t.Fatal(err)
		}
		var findings, targets []string
		for _, f := range inv.Findings {
			findings = append(findings, f.AdvisoryID+" "+f.InstalledVersion)
		}
		for _, u := range ups {
			targets = append(targets, u.Installed+" "+u.Version)
		}
		slices.Sort(targets)
		if !slices.Equal(findings, c.findings) || !slices.Equal(targets, c.targets) || len(inv.Advisories.Undetermined) != c.undeterminate {
			t.Errorf("%s: findings %q, targets %q, undetermined %+v", c.name, findings, targets, inv.Advisories.Undetermined)
		}
	}
}
