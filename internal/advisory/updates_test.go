package advisory

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/model"
)

func matchUpdates(t *testing.T, records ...string) []UpdateTarget {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ds.json")
	doc := `{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[` + strings.Join(records, ",") + `]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := &model.Inventory{WordPress: model.WordPress{Version: model.Str("5.8")}, Plugins: []model.Plugin{}, Themes: []model.Theme{}}
	var got []UpdateTarget
	if c, err := Match([]string{p}, inv, Options{Now: clocktest.Now(), Updates: &got}); err != nil || c.Status == model.CheckFailed {
		t.Fatalf("%+v %v", c, err)
	}
	return got
}

func coreRec(id, sev, fixed string, ranges ...string) string {
	var rs, fs []string
	for _, r := range ranges {
		from, to, _ := strings.Cut(r, " ")
		rs = append(rs, fmt.Sprintf(`{"from":%q,"from_inclusive":true,"to":%q,"to_inclusive":true}`, from, to))
	}
	for _, f := range strings.Fields(fixed) {
		fs = append(fs, fmt.Sprintf("%q", f))
	}
	return fmt.Sprintf(`{"id":%q,"type":"core","slug":"wordpress","title":"t","cve":null,"cvss":null,"severity":%q,"affected":[%s],"fixed_versions":[%s],"reference":""}`,
		id, sev, strings.Join(rs, ","), strings.Join(fs, ","))
}

// say writes a target in one line: the version, its state and the version that it
// stands in for.
func say(ts ...UpdateTarget) string {
	var out []string
	for _, t := range ts {
		s := t.Version + []string{"", " unfixed", " uncertain", " none"}[t.State]
		if t.Instead != "" {
			s += " not " + t.Instead
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// TestVerifiedUpdates: a target is compared with every record about the
// component, and a later fix that is clean takes the place of one that is not.
func TestVerifiedUpdates(t *testing.T) {
	a := coreRec("a", "high", "5.8.3 5.9.1", "5.8 5.8.2", "5.9 5.9")
	nofix := coreRec("n", "medium", "", " ") // as CVE-2017-14990
	for name, tc := range map[string]struct {
		recs []string
		want string
	}{
		"one finding":                                   {[]string{a}, "5.8.3"},
		"highest of two, PHP ordering":                  {[]string{a, coreRec("b", "low", "5.8.12", " 5.8.11")}, "5.8.12"},
		"inside another matched range":                  {[]string{a, coreRec("b", "low", "5.9", "5.8 5.8")}, "5.9.1 not 5.9"}, // 5.9 is affected by a
		"a notice does not count":                       {[]string{a, coreRec("b", "unknown", "7.0", " 6.9")}, "5.8.3"},
		"covered by a record that does not match":       {[]string{a, coreRec("b", "high", "5.8.9", "5.8.1 5.8.8")}, "5.8.9 not 5.8.3"},
		"later versions are vulnerable, the fix is not": {[]string{a, coreRec("b", "high", "6.7.2", "6.5 6.7.1")}, "5.8.3"},
		"two steps":                                      {[]string{a, coreRec("b", "high", "5.8.9", "5.8.1 5.8.8"), coreRec("c", "low", "5.8.10", "5.8.9 5.8.9")}, "5.8.10 not 5.8.3"},
		"an unmatched record without a fix":              {[]string{a, coreRec("b", "high", "", "5.8.1 5.8.8")}, "5.9.1 not 5.8.3"},
		"an unmatched record without a fix covers all":   {[]string{a, coreRec("b", "high", "", "5.8.1 9")}, "5.8.3 none"},
		"a finding without a fix covers every version":   {[]string{a, nofix}, "5.8.3"},
		"the same, and the fix is vulnerable itself":     {[]string{a, nofix, coreRec("b", "high", "5.8.9", "5.8.1 5.8.8")}, "5.8.9 not 5.8.3"},
		"a finding without a fix that ends":              {[]string{a, coreRec("b", "low", "", "5.8 5.8.5"), coreRec("c", "low", "6.0", "5.9.1 5.9.9")}, "5.8.3"},
		"a finding whose fix is on an older branch":      {[]string{a, coreRec("b", "high", "5.7.1", " 5.7", "5.8 9")}, "5.8.3 unfixed"},
		"the only later fix is of a notice":              {[]string{a, coreRec("b", "high", "", "5.8.1 5.9.8"), coreRec("c", "unknown", "6.0", "5.9 5.9.9")}, "5.8.3 none"},
		"nothing fixed":                                  {[]string{nofix}, ""},
		"one fix for each branch, the other is affected": {[]string{a, coreRec("b", "high", "5.8.1 5.9.4", "5.8 5.8", "5.9 5.9.3"), coreRec("c", "low", "5.9", " 5.8.9")}, "5.9.4 not 5.9"},
	} {
		if got := say(matchUpdates(t, tc.recs...)...); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		slices.Reverse(tc.recs)
		if got := say(matchUpdates(t, tc.recs...)...); got != tc.want {
			t.Errorf("%s, records reversed: got %q, want %q", name, got, tc.want)
		}
	}
}

// TestUpdateToMalware: a malicious release is never the target, with or without a later fix.
func TestUpdateToMalware(t *testing.T) {
	fix := fixedRec("GHSA-1", model.ComponentComposer, "acme/http", "1.2.3", span("1.0", "1.2.3"))
	evil := rec("MAL-1", model.ComponentComposer, "acme/http", span("1.2.3", "1.2.4"))
	evil.Malicious, evil.Severity = true, model.SeverityCritical
	later := fixedRec("GHSA-2", model.ComponentComposer, "acme/http", "1.2.4", span("1.2.3", "1.2.4"))
	for want, recs := range map[string][]model.AdvisoryRecord{"1.2.3 none": {fix, evil}, "1.2.4 not 1.2.3": {fix, evil, later}} {
		if got := say(updatesFor(t, withPackages(pkg("acme/http", "1.2.0")), writeComposer(t, recs...))...); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// TestUpdateNotComparable: a range that cannot be compared leaves the target
// uncertain. No dataset that loads has one, so this is asked of the search itself.
func TestUpdateNotComparable(t *testing.T) {
	for to, want := range map[string]string{"5.8.2": "5.8.3", "trunk": "5.8.3 uncertain"} {
		k := newKnownRecords()
		k.keep(&model.AdvisoryRecord{Type: model.ComponentCore, Slug: "wordpress", Severity: model.SeverityHigh,
			Affected: []model.AffectedRange{{To: to, ToInclusive: true}}, FixedVersions: []string{"5.8.3"}})
		s := targetSearch{k: k, typ: model.ComponentCore, installed: "5.8", keys: make([]compKey, 1), about: []*aboutOne{k.by[compKey{model.ComponentCore, "wordpress"}]}}
		if got, ok := s.find("5.8.3"); !ok || say(got) != want {
			t.Errorf("up to %s: %s, want %s", to, say(got), want)
		}
	}
}

// TestUpdateWorkBounded: when the search has used up its comparisons or its time, the
// component has no target. It never costs a finding.
func TestUpdateWorkBounded(t *testing.T) {
	var about aboutOne
	about.records = []keptRecord{{typ: model.ComponentCore, ranges: []model.AffectedRange{{To: "5.8.2", ToInclusive: true}}}}
	for _, s := range []targetSearch{
		{k: &knownRecords{work: 3}},
		{k: &knownRecords{work: 1000}, deadline: time.Now().Add(-time.Second)},
	} {
		s.typ, s.installed, s.about, s.keys = model.ComponentCore, "5.8", []*aboutOne{&about}, make([]compKey, 1)
		if got, ok := s.find("5.8.3"); ok {
			t.Errorf("%+v", got)
		}
	}
}

// TestUpdateManyOfOneName: thousands of plugin files and packages with one name and
// version cost no more than the bound, and no target is guessed.
func TestUpdateManyOfOneName(t *testing.T) {
	inv := withPackages()
	for i := 0; i < 2500; i++ {
		inv.Plugins = append(inv.Plugins, plugin("shop", fmt.Sprintf("shop/%d.php", i), model.Str("1.0")))
		inv.Composer = append(inv.Composer, pkg(fmt.Sprintf("v%d/shop", i), "1.0"))
	}
	start := time.Now()
	got := updatesFor(t, inv, writeDataset(t, []model.AdvisoryRecord{fixedRec("W1", model.ComponentPlugin, "shop", "1.1", span("", "1.1"))}))
	if len(inv.Findings) != 2500 || len(got) != 0 {
		t.Errorf("%d findings, %d targets", len(inv.Findings), len(got))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}

// TestUpdateRangesBounded: past the memory bound for kept ranges nothing is
// confirmed; the findings are unaffected.
func TestUpdateRangesBounded(t *testing.T) {
	var ranges []string
	for i := 0; i < MaxRangesPerRecord-1; i++ {
		ranges = append(ranges, fmt.Sprintf("1.%d 1.%d", i, i))
	}
	ranges = append(ranges, "5.8 5.8")
	var recs []string
	for i := 0; i*(MaxRangesPerRecord+1) <= maxKeptRanges; i++ {
		recs = append(recs, coreRec(fmt.Sprint("r", i), "high", "5.8.1", ranges...))
	}
	if got := matchUpdates(t, recs...); len(got) != 0 {
		t.Errorf("confirmed %+v over the bound", got)
	}
	if got := matchUpdates(t, recs[:2]...); len(got) != 1 {
		t.Errorf("under the bound: %+v", got)
	}
}

// TestSetUpdates: every finding that an update clears says which one, and only
// when that version clears all of them.
func TestSetUpdates(t *testing.T) {
	low := rec("W1", model.ComponentPlugin, "forms", span("", "1.2"))
	low.FixedVersions = []string{"1.2"}
	high := rec("W2", model.ComponentPlugin, "forms", span("", "1.10"))
	high.FixedVersions = []string{"1.10"}
	nofix := rec("W3", model.ComponentPlugin, "forms", span("", "9"))
	notice := rec("W4", model.ComponentPlugin, "forms", span("", "9"))
	notice.Severity, notice.FixedVersions = model.SeverityUnknown, []string{"9"}
	// Version 1.10 is affected again, by a finding that has a fix.
	again := rec("W5", model.ComponentPlugin, "forms", span("", "1.1"), span("1.10", "1.11"))
	again.FixedVersions = []string{"1.1", "1.11"}

	run := func(cut int, recs ...model.AdvisoryRecord) string {
		inv := inventory(model.Str("6.8"), []model.Plugin{plugin("forms", "forms/forms.php", model.Str("1.0"))}, []model.Theme{})
		var targets []UpdateTarget
		if _, err := Match([]string{writeDataset(t, recs)}, inv, Options{Now: fetched, Updates: &targets}); err != nil {
			t.Fatal(err)
		}
		inv.Findings = inv.Findings[:len(inv.Findings)-cut]
		SetUpdates(inv, targets)
		var out []string
		for _, f := range inv.Findings {
			out = append(out, f.AdvisoryID+":"+deref(f.UpdateTo))
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		name string
		cut  int
		recs []model.AdvisoryRecord
		want string
	}{
		{"the highest, on each with a fix", 0, []model.AdvisoryRecord{low, high, notice}, "W1:1.10 W2:1.10 W4:<nil>"},
		{"one without a fix covers it", 0, []model.AdvisoryRecord{low, high, nofix, notice}, "W1:1.10 W2:1.10 W3:<nil> W4:<nil>"},
		{"affected again", 0, []model.AdvisoryRecord{low, high, again}, "W1:<nil> W2:<nil> W5:<nil>"},
		{"the highest was cut off", 1, []model.AdvisoryRecord{low, high}, "W1:<nil>"},
	} {
		if got := run(c.cut, c.recs...); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// The data about packages can know a later fix than the data about plugins.
// Then nobody knows that the earlier one is enough.
func TestUpdateAndThePackagesReport(t *testing.T) {
	wp := rec("W1", model.ComponentPlugin, "woocommerce", span("", "8.8.5"))
	wp.CVE, wp.FixedVersions = model.Str("CVE-2026-0001"), []string{"8.8.5"}
	for fixed, want := range map[string]string{"8.8.5": "8.8.5", "8.8.4": "8.8.5", "8.9.3": "<nil>"} {
		comp := rec("GHSA-1", model.ComponentComposer, "woocommerce/woocommerce", span("8.0.0", fixed))
		comp.CVE, comp.FixedVersions = wp.CVE, []string{fixed}
		inv := inventory(model.Str("6.8"), []model.Plugin{plugin("woocommerce", "woocommerce/woocommerce.php", model.Str("8.8.3"))}, []model.Theme{})
		inv.Composer = []model.ComposerPackage{pkg("woocommerce/woocommerce", "8.8.3")}
		var targets []UpdateTarget
		if _, err := Match([]string{writeDataset(t, []model.AdvisoryRecord{wp}), writeComposer(t, comp)}, inv, Options{Now: fetched, Updates: &targets}); err != nil {
			t.Fatal(err)
		}
		SetUpdates(inv, targets)
		if f := inv.Findings[0]; len(inv.Findings) != 1 || len(f.AlsoReported) != 1 || deref(f.UpdateTo) != want {
			t.Errorf("the package is fixed in %s: update_to %q, want %q", fixed, deref(f.UpdateTo), want)
		}
	}
}

// TestSetUpdatesAdvice: when update_to cannot say what the search found, an
// inventory of schema 1.1 becomes one of 1.2 and each finding that an update
// clears says it. One of 1.0 stays 1.0, without either.
func TestSetUpdatesAdvice(t *testing.T) {
	low := rec("W1", model.ComponentPlugin, "forms", span("", "1.2"))
	low.FixedVersions = []string{"1.2"}
	high := rec("W2", model.ComponentPlugin, "forms", span("", "1.10"))
	high.FixedVersions = []string{"1.10"}
	notice := rec("W4", model.ComponentPlugin, "forms", span("", "9"))
	notice.Severity, notice.FixedVersions = model.SeverityUnknown, []string{"9"}
	// Version 1.10 is affected again, and fixed in 1.11.
	again := rec("W5", model.ComponentPlugin, "forms", span("", "1.1"), span("1.10", "1.11"))
	again.FixedVersions = []string{"1.1", "1.11"}
	// From 1.10 on, without a fix; not a finding of 1.0.
	later := rec("W6", model.ComponentPlugin, "forms", span("1.10", ""))

	run := func(extended bool, recs ...model.AdvisoryRecord) (string, string) {
		inv := inventory(model.Str("6.8"), []model.Plugin{plugin("forms", "forms/forms.php", model.Str("1.0"))}, []model.Theme{})
		var targets []UpdateTarget
		if _, err := Match([]string{writeDataset(t, recs)}, inv, Options{Now: fetched, Updates: &targets}); err != nil {
			t.Fatal(err)
		}
		if extended {
			inv.Extend()
		}
		SetUpdates(inv, targets)
		var out []string
		for _, f := range inv.Findings {
			s := f.AdvisoryID + ":"
			if f.UpdateTo != nil {
				s += *f.UpdateTo
			}
			s += ":"
			if a := f.UpdateAdvice; a != nil {
				s += a.Version + " " + a.State
				if a.InsteadOf != nil {
					s += " not " + *a.InsteadOf
				}
			}
			out = append(out, s)
		}
		return inv.SchemaVersion, strings.Join(out, ", ")
	}
	for _, c := range []struct {
		name     string
		extended bool
		recs     []model.AdvisoryRecord
		version  string
		want     string
	}{
		{"update_to says it", true, []model.AdvisoryRecord{low, high, notice}, "1.1", "W1:1.10:, W2:1.10:, W4::"},
		{"a later fix is clean", true, []model.AdvisoryRecord{low, high, again, notice}, "1.2",
			"W1::1.11 clean not 1.10, W2::1.11 clean not 1.10, W4::, W5::1.11 clean not 1.10"},
		{"none is clean", true, []model.AdvisoryRecord{low, high, later}, "1.2", "W1::1.10 none_known, W2::1.10 none_known"},
		{"format 1.0", false, []model.AdvisoryRecord{low, high, again}, "", "W1::, W2::, W5::"},
	} {
		if version, got := run(c.extended, c.recs...); version != c.version || got != c.want {
			t.Errorf("%s: %s %s\nwant %s %s", c.name, version, got, c.version, c.want)
		}
	}
}
