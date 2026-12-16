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
