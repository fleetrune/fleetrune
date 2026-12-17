package advisory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if c, err := Match([]string{p}, inv, Options{Updates: &got}); err != nil || c.Status == model.CheckFailed {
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

// TestVerifiedUpdates: the matcher confirms an update target only when it is
// outside the affected ranges of every matched finding that has a fix.
func TestVerifiedUpdates(t *testing.T) {
	a := coreRec("a", "high", "5.8.3 5.9.1", "5.8 5.8.2", "5.9 5.9")
	for name, tc := range map[string]struct {
		recs []string
		want string // "" = not confirmed
	}{
		"one finding":                    {[]string{a}, "5.8.3"},
		"highest of two, PHP ordering":   {[]string{a, coreRec("b", "low", "5.8.12", " 5.8.11")}, "5.8.12"},
		"inside another matched range":   {[]string{a, coreRec("b", "low", "5.9", "5.8 5.8")}, ""}, // 5.9 is affected by a
		"unfixed finding does not count": {[]string{a, coreRec("b", "medium", "", " ")}, "5.8.3"},
		"notice does not count":          {[]string{a, coreRec("b", "unknown", "7.0", " 6.9")}, "5.8.3"},
		"unmatched record is ignored":    {[]string{a, coreRec("b", "high", "5.8.9", "5.8.1 5.8.8")}, "5.8.3"},
		"nothing fixed":                  {[]string{coreRec("b", "medium", "", " ")}, ""},
	} {
		got := matchUpdates(t, tc.recs...)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: confirmed %+v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Version != tc.want || got[0].Component.ComponentType != model.ComponentCore {
			t.Errorf("%s: got %+v, want %s", name, got, tc.want)
		}
	}
}

// TestUpdateNotComparable: a range that cannot be compared confirms nothing. No
// dataset that loads has one, so this is asked of the matcher itself.
func TestUpdateNotComparable(t *testing.T) {
	for _, tc := range []struct {
		to   string
		want int
	}{{"5.8.2", 1}, {"trunk", 0}} {
		m := &matcher{wantUpdates: true}
		m.keepForUpdate(model.ComponentRef{ComponentType: model.ComponentCore, Slug: "wordpress"}, "5.8", "5.8.3", []model.AffectedRange{{To: tc.to, ToInclusive: true}})
		if got := m.confirmedUpdates(); len(got) != tc.want {
			t.Errorf("up to %s: confirmed %+v", tc.to, got)
		}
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
	for i := 0; i*MaxRangesPerRecord <= maxKeptRanges; i++ {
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
		{"the highest, on each with a fix", 0, []model.AdvisoryRecord{low, high, nofix, notice}, "W1:1.10 W2:1.10 W3:<nil> W4:<nil>"},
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
