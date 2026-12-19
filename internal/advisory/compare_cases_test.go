package advisory

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestCompareCases is shared with readers of the inventory in other languages.
func TestCompareCases(t *testing.T) {
	data, err := os.ReadFile("../../testdata/versions/compare-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Type, A, B, Note string
		Same             bool `json:"same_release"`
		Order            int
		Comparable       bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 60 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, tc := range cases {
		if tc.Note == "" || (tc.Type != "core" && tc.Type != "plugin" && tc.Type != "theme" && tc.Type != "composer") {
			t.Fatalf("invalid case: %+v", tc)
		}
		check := func(a, b string, want int) {
			t.Helper()
			x, y := Key(tc.Type, a), Key(tc.Type, b)
			if c, ok := x.Compare(y); c != want || ok != tc.Comparable || (ok && x == y) != tc.Same {
				t.Errorf("%s %q and %q: keys %+v and %+v, order %d, comparable %v", tc.Type, a, b, x, y, c, ok)
			}
			if same := SameRelease(tc.Type, a, b); same != tc.Same {
				t.Errorf("%s %q and %q: same release %v, want %v", tc.Type, a, b, same, tc.Same)
			}
			// A plus followed by text is ambiguous in a fleet. Advisory
			// ranges still read it as a separator, as they do in a scan.
			if tc.Type != "composer" && !tc.Comparable && strings.Contains(a+b, "+") {
				return
			}
			compare := compareRelease(tc.Type)
			if c, ok := compare(a, b); c != want || ok != tc.Comparable {
				t.Errorf("%s %q vs %q: order %d, %v, want %d, %v", tc.Type, a, b, c, ok, want, tc.Comparable)
			}
			// An empty bound means an open range.
			if strings.Trim(b, " \t\r\n") == "" {
				return
			}
			for _, test := range []struct {
				r     model.AffectedRange
				match bool
			}{
				{model.AffectedRange{To: b}, want < 0},
				{model.AffectedRange{From: b}, want > 0},
				{model.AffectedRange{From: b, FromInclusive: true, To: b, ToInclusive: true}, want == 0},
			} {
				r, expected := test.r, tc.Comparable && test.match
				// Composer includes pre-releases at an inclusive lower bound.
				if tc.Type == "composer" && r.FromInclusive && tc.Comparable {
					from, _ := composerFrom(a, b)
					expected = from >= 0 && want <= 0
				}
				in, ok := inRange(tc.Type, a, &r, compare)
				if ok != tc.Comparable || in != expected {
					t.Errorf("%s %q in %+v: %v, %v, want %v, %v", tc.Type, a, r, in, ok, expected, tc.Comparable)
				}
				if (tc.Type == "plugin" || tc.Type == "theme") && tc.Comparable {
					tag, ok := inRange(tc.Type, a, &r, comparePlain)
					if !ok || tc.Same && tag != expected {
						t.Errorf("%s %q in %+v: tag gave %v, %v", tc.Type, a, r, tag, ok)
					}
					expected = expected || tag
				}
				all, valid := inRanges(tc.Type, a, []model.AffectedRange{r})
				if valid != tc.Comparable || all != expected {
					t.Errorf("%s %q in %+v: both readings gave %v, %v", tc.Type, a, r, all, valid)
				}
			}
		}
		check(tc.A, tc.B, tc.Order)
		check(tc.B, tc.A, -tc.Order)
	}
}

// A key must agree with the matcher even for unusual separators and words.
func FuzzVersionKey(f *testing.F) {
	for _, tc := range phpTable {
		f.Add(tc.a, tc.b)
	}
	for _, r := range releases {
		for _, v := range r {
			f.Add(r[0], v)
		}
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, typ := range []string{"core", "plugin", "theme", "composer"} {
			x, y := Key(typ, a), Key(typ, b)
			c, ok := x.Compare(y)
			want, valid := compareRelease(typ)(a, b)
			if typ != "composer" {
				a, b := TrimVersion(a), TrimVersion(b)
				m, n := matchKey(typ, a), matchKey(typ, b)
				if d, known := m.Compare(n); d != want || known != valid {
					t.Fatalf("%s %q and %q: matcher got %d,%v, want %d,%v", typ, a, b, d, known, want, valid)
				}
				if m == n && valid {
					for _, read := range readings(typ) {
						if d, known := read(a, b); d != 0 || !known {
							t.Fatalf("%s %q and %q share a key but differ in a range", typ, a, b)
						}
					}
				}
				for _, v := range []string{a, b} {
					if _, build, has := strings.Cut(v, "+"); has && strings.Trim(build, "0123456789.") != "" {
						want, valid = 0, false
					}
				}
			}
			if c != want || ok != valid || ok && x == y && c != 0 || typ == "composer" && ok && (x == y) != (c == 0) {
				t.Fatalf("%s %q and %q: %+v %+v, got %d,%v, want %d,%v", typ, a, b, x, y, c, ok, want, valid)
			}
		}
	})
}

func TestOneComparisonPerRelease(t *testing.T) {
	inv := inventory(model.Str("6.7.1"), []model.Plugin{
		plugin("forms", "forms/a.php", model.Str("v3.4.1")),
		plugin("forms", "forms/b.php", model.Str("3.4.1")),
	}, []model.Theme{})
	path := writeDataset(t, []model.AdvisoryRecord{rec("X", model.ComponentPlugin, "forms", span("3", "4"))})
	check, err := Match([]string{path}, inv, Options{Now: fetched, MaxComparisons: 2})
	if err != nil || check.Status != model.CheckOK || len(inv.Findings) != 2 || inv.Findings[0].InstalledVersion != "v3.4.1" || inv.Findings[1].InstalledVersion != "3.4.1" {
		t.Fatalf("shared release: check %+v err %v findings %+v", check, err, inv.Findings)
	}
}

func TestBuildMetadataInScan(t *testing.T) {
	inv := inventory(model.Str("6.7.1"), []model.Plugin{
		plugin("forms", "forms/a.php", model.Str("1.0+abc")),
		plugin("forms", "forms/b.php", model.Str("1.0+def")),
	}, []model.Theme{})
	path := writeDataset(t, []model.AdvisoryRecord{rec("X", model.ComponentPlugin, "forms", span("1.0-alpha", "1.0-beta"))})
	if check := matchNow(t, path, inv); check.Status != model.CheckOK || len(inv.Findings) != 1 || inv.Findings[0].InstalledVersion != "1.0+abc" {
		t.Errorf("check %+v findings %+v", check, inv.Findings)
	}
}
