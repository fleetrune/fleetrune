package advisory

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// releases are versions in order; those on one line are one release.
var releases = [][]string{
	{"0"}, {"1", "1.0", "v1", "1.0.0.0"}, {"1.1", "1.01"},
	{"6.8.9"},
	{"6.9-foo"},
	{"6.9-dev", "6.9.0-dev"},
	{"6.9-alpha-61234", "6.9-alpha-61234-src", "6.9.0-alpha-61234"},
	{"6.9-beta1", "6.9beta1", "6.9-BETA1"},
	{"6.9-beta1-61300", "6.9.0-beta1-61300"},
	{"6.9-RC1", "6.9-rc1", "6.9.0-RC1", "6.9.0.0-rc.1"},
	{"6.9-RC2"},
	{"6.9", "6.9.0", "6.9.0.0", "v6.9", "V6.9.0", "6.9-src", "6.9.0-src", "06.9"},
	{"6.9-61400", "6.9.61400"},
	{"6.10", "6.10.0"},
	{"6.10-p1", "6.10.0-pl1"},
	{"6.10.0.1"},
	{"6.10.1-alpha-61500"},
	{"6.10.1", "6.10.1.0"},
	{"7", "7.0", "7.0.0"},
}

func TestCompareReleases(t *testing.T) {
	for i, a := range releases {
		for j, b := range releases {
			want := 0
			if i != j {
				want = -1
				if i > j {
					want = 1
				}
			}
			for _, x := range a {
				for _, y := range b {
					if x == "6.9-61400" || x == "6.9.61400" || y == "6.9-61400" || y == "6.9.61400" {
						continue // a number after a "-" counts as the next number, as in PHP
					}
					if got, ok := CompareReleases(x, y); !ok || got != want {
						t.Errorf("CompareReleases(%q, %q) = %d, %v, want %d", x, y, got, ok, want)
					}
				}
			}
		}
	}
	if c, _ := CompareReleases("6.9-61400", "6.9.1"); c != 1 {
		t.Error("6.9-61400 is 6.9.61400")
	}
	for _, v := range []string{"", "six", "6.9 ", "6.*"} {
		if _, ok := CompareReleases(v, "6.9"); ok {
			t.Errorf("%q is compared", v)
		}
	}
}

// TestVersionOrders: lists are sorted with these orders, so each must be a total
// preorder, also for odd spellings.
func TestVersionOrders(t *testing.T) {
	var all []string
	for _, r := range releases {
		all = append(all, r...)
	}
	all = append(all, "1.", "-1", "1..0", "1.x", "1.0.x", "1.0.x.0", "1.0.x.1", "1~0", "1.0~2", "1-0-p", "v", "v1.0v", "v.1", "1.0-src-src", "1a", "1.0.a.0", "2.0-free", "2.0.0-free", "2.0.1-free", "1.0p", "1.0.p.0", "1.0.0.p.1", "1.00", "0.0", "00.1")
	for _, typ := range []string{model.ComponentCore, model.ComponentPlugin} {
		cmp, vs := compareFor(typ), slices.DeleteFunc(slices.Clone(all), func(v string) bool { return !ValidVersion(v) })
		at := make([][]int, len(vs))
		for i, a := range vs {
			at[i] = make([]int, len(vs))
			for j, b := range vs {
				at[i][j], _ = cmp(a, b)
			}
		}
		for i := range vs {
			for j := range vs {
				if at[i][j] != -at[j][i] || at[i][i] != 0 {
					t.Fatalf("%s: %q and %q: %d, %d", typ, vs[i], vs[j], at[i][j], at[j][i])
				}
				for k := range vs {
					if at[i][j] <= 0 && at[j][k] <= 0 && (at[i][k] > 0 || at[i][k] == 0 && (at[i][j] < 0 || at[j][k] < 0)) {
						t.Fatalf("%s: %q, %q and %q have no order", typ, vs[i], vs[j], vs[k])
					}
				}
			}
		}
	}
}

// TestFirstReleaseOfASeries: the data writes 6.9.0 and WordPress 6.9. FleetRune
// 0.2.0 found nothing there.
func TestFirstReleaseOfASeries(t *testing.T) {
	// Ranges as in the Wordfence feed.
	r := fixedRec("A", model.ComponentCore, "wordpress", "6.8.6 6.9.11",
		model.AffectedRange{From: "6.8.0", FromInclusive: true, To: "6.8.5", ToInclusive: true},
		model.AffectedRange{From: "6.9.0", FromInclusive: true, To: "6.9.10", ToInclusive: true})
	ends := fixedRec("B", model.ComponentCore, "wordpress", "6.9.0", span("6.8.0", "6.9.0"))
	last := fixedRec("C", model.ComponentCore, "wordpress", "6.9.1", model.AffectedRange{To: "6.9", ToInclusive: true})
	for v, want := range map[string]string{
		"6.9": "A 6.9.11, C 6.9.1", "6.9.0": "A 6.9.11, C 6.9.1", "6.9.0.0": "A 6.9.11, C 6.9.1", "6.9-src": "A 6.9.11, C 6.9.1",
		"6.9.1": "A 6.9.11", "6.9.1-alpha-61500": "A 6.9.11", "6.9.10": "A 6.9.11", "6.9.11": "",
		"6.8": "A 6.8.6, B 6.9.0, C 6.9.1", "6.8.5": "A 6.8.6, B 6.9.0, C 6.9.1", "6.8.6": "B 6.9.0, C 6.9.1",
		// Older than 6.9, also when the data says 6.9.0.
		"6.9-RC1": "B 6.9.0, C 6.9.1", "6.9-beta1-12345": "B 6.9.0, C 6.9.1", "6.9-alpha-61234-src": "B 6.9.0, C 6.9.1", "7.0": "",
	} {
		inv := inventory(&v, []model.Plugin{}, []model.Theme{})
		if c := matchNow(t, writeDataset(t, []model.AdvisoryRecord{r, ends, last}), inv); c.Status != model.CheckOK {
			t.Errorf("%s: %+v", v, c)
		}
		if got := found(inv); got != want {
			t.Errorf("WordPress %s: %q, want %q", v, got, want)
		}
	}
}

// found lists the findings with their fixes.
func found(inv *model.Inventory) string {
	var out []string
	for _, f := range inv.Findings {
		out = append(out, f.AdvisoryID+" "+deref(f.FixedVersion))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// TestPluginVersionsReadTwoWays: 2.0 of a plugin can be 2.0.0 or an older
// version. A range that has it in one reading counts.
func TestPluginVersionsReadTwoWays(t *testing.T) {
	to := func(v string, inclusive bool) model.AffectedRange {
		return model.AffectedRange{To: v, ToInclusive: inclusive}
	}
	for _, c := range []struct {
		installed string
		r         model.AffectedRange
		fixes     string
		want, up  string // the finding and its target
	}{
		{"2.0", model.AffectedRange{From: "2.0.0", FromInclusive: true, To: "2.0.4", ToInclusive: true}, "2.0.5", "X 2.0.5", "2.0.5"}, // 0.2.0 missed it
		{"2.0.0", to("2.0", true), "2.1", "X 2.1", "2.1"},           // and this
		{"2.0", to("2.0.0", false), "2.0.0", "X 2.0.0", "2.0.0"},    // found before, and still
		{"2.0.0", to("2.0.0", false), "2.0.0", "", ""},              // updated
		{"2.0.0", to("2.0", false), "2.0", "", ""},                  //
		{"2.0.0", span("2.0", ""), "", "X <nil>", ""},               //
		{"2.0.0.0", to("2.0.0", true), "2.0.1", "X 2.0.1", "2.0.1"}, // missed
		{"2.0-beta", to("2.0.0", false), "2.0.0", "X 2.0.0", "2.0.0"},
		{"2.0-beta", span("2.0.0", ""), "", "", ""},
		{"2.1", span("2.0.0", "2.1.0"), "2.1.0", "X 2.1.0", "2.1.0"},
		{"2.1.1", span("2.0.0", "2.1.0"), "2.1.0", "", ""},
		// The fix of an older branch is not named when the record covers it in one reading.
		{"2.0", model.AffectedRange{From: "2.0.0", FromInclusive: true, To: "2.0.4", ToInclusive: true}, "2.0.0 2.0.5", "X 2.0.5", "2.0.5"},
		// version_compare() takes v2.1 for older than every number.
		{"v2.1", span("2.0", "2.3"), "2.3", "X 2.3", "2.3"},
		{"v2.1", span("2.0", "2.3"), "1.5 2.3", "X 2.3", "2.3"},
		{"v2.1", to("1.5", false), "1.5", "", ""}, // 0.2.0 named 1.5
		{"2.0", to("v2.1", false), "v2.1", "X v2.1", "v2.1"},
	} {
		for _, typ := range []string{model.ComponentPlugin, model.ComponentTheme} {
			inv := inventory(model.Str("6.7.1"), []model.Plugin{plugin("shop", "shop/shop.php", &c.installed)}, []model.Theme{{Slug: "shop", Version: &c.installed}})
			targets := updatesFor(t, inv, writeDataset(t, []model.AdvisoryRecord{fixedRec("X", typ, "shop", c.fixes, c.r)}))
			if got := found(inv); got != c.want || say(targets...) != c.up {
				t.Errorf("%s %s, %+v: %q with target %q, want %q with %q", typ, c.installed, c.r, got, say(targets...), c.want, c.up)
			}
		}
	}
}

// TestTargetInBothReadings: a version is clean only when no reading covers it.
func TestTargetInBothReadings(t *testing.T) {
	a := fixedRec("A", model.ComponentPlugin, "shop", "2.0", span("", "2.0"))
	b := fixedRec("B", model.ComponentPlugin, "shop", "2.0.5", span("2.0.0", "2.0.5"))
	inv := inventory(model.Str("6.7.1"), []model.Plugin{plugin("shop", "shop/shop.php", model.Str("1.0"))}, []model.Theme{})
	if got := say(updatesFor(t, inv, writeDataset(t, []model.AdvisoryRecord{a, b}))...); got != "2.0.5 not 2.0" || inv.Findings[0].UpdateTo != nil {
		t.Errorf("target %q, update_to %v", got, inv.Findings[0].UpdateTo)
	}
}

// TestUpdateToInEveryVersion: readers since 0.2.0 refuse an update_to that is not
// the highest fix by version_compare(). Where that is not the highest release,
// there is none.
func TestUpdateToInEveryVersion(t *testing.T) {
	for _, c := range []struct{ typ, fixA, fixB, want string }{
		{model.ComponentCore, "6.9", "6.9.0", "6.9.0"},
		{model.ComponentPlugin, "6.9", "6.9.0", "6.9.0"},
		{model.ComponentPlugin, "v7.0", "6.9.0", "<nil>"},
		{model.ComponentPlugin, "v6.9", "6.9.0", "6.9.0"},
	} {
		for _, fixes := range [][2]string{{c.fixA, c.fixB}, {c.fixB, c.fixA}} {
			slug := "shop"
			if c.typ == model.ComponentCore {
				slug = "wordpress"
			}
			inv := inventory(model.Str("6.1"), []model.Plugin{plugin("shop", "shop/shop.php", model.Str("6.1"))}, []model.Theme{})
			updatesFor(t, inv, writeDataset(t, []model.AdvisoryRecord{
				fixedRec("A", c.typ, slug, fixes[0], span("", "6.2")), fixedRec("B", c.typ, slug, fixes[1], span("", "6.2"))}))
			if len(inv.Findings) != 2 {
				t.Fatalf("%+v: %s", c, found(inv))
			}
			for _, f := range inv.Findings {
				if got := deref(f.UpdateTo); got != c.want || got != "<nil>" && got != FormatHighestFixes(inv.Findings)(&f) {
					t.Errorf("%+v: update_to %q", c, got)
				}
			}
		}
	}
}

// TestVersionWithV: a "v" in front is no part of the version, in no reading. 0.2.0
// took v3.4.1 for older than every number and named 2.0.1 as the update.
func TestVersionWithV(t *testing.T) {
	for _, typ := range []string{model.ComponentPlugin, model.ComponentTheme} {
		recs := []model.AdvisoryRecord{
			fixedRec("A", typ, "shop", "1.0.2", span("", "1.0.2")),
			fixedRec("B", typ, "shop", "2.0.1", model.AffectedRange{To: "2.0.0", ToInclusive: true}),
			fixedRec("C", typ, "shop", "v3.5", span("v3.0", "v3.5")),
			fixedRec("D", typ, "shop", "4.0", span("4.0-rc1", "4.0")),
			fixedRec("E", typ, "shop", "6.0.0", span("6.0-beta2", "6.0.0")),
		}
		for v, want := range map[string]string{
			"v3.4.1": "C v3.5", "V3.4.1": "C v3.5", "v.3.4.1": "C v3.5", "3.4.1": "C v3.5", "v3.5": "", "3.5": "", "2.1": "", "v2.1": "",
			"v1.0": "A 1.0.2, B 2.0.1", "v2.0.0": "B 2.0.1", "2.0": "B 2.0.1", "v2.0": "B 2.0.1",
			"4.0-RC2": "D 4.0", "4.0-Beta1": "", "v4.0": "", "6.0-Beta2": "E 6.0.0", "6.0-Alpha1": "", "v6.0": "E 6.0.0", // 6.0 can be older than 6.0.0
		} {
			inv := inventory(model.Str("6.7.1"), []model.Plugin{plugin("shop", "shop/shop.php", &v)}, []model.Theme{{Slug: "shop", Version: &v}})
			updatesFor(t, inv, writeDataset(t, recs))
			if got := found(inv); got != want {
				t.Errorf("%s %s: %q, want %q", typ, v, got, want)
			}
		}
	}
}

// TestWordsStayAmbiguous: what a word in capitals means is known only for the words
// of version_compare(). For others, as "Pro", a finding of either reading stays.
func TestWordsStayAmbiguous(t *testing.T) {
	upTo := fixedRec("X", model.ComponentPlugin, "shop", "2.2", model.AffectedRange{To: "2.1", ToInclusive: true})
	for v, want := range map[string]string{"2.1-Pro": "X 2.2", "2.1-Premium": "X 2.2", "2.1P": "X 2.2", "2.1-free": "X 2.2", "2.1-src": "X 2.2", "2.1-Patch1": ""} {
		inv := inventory(model.Str("6.7.1"), []model.Plugin{plugin("shop", "shop/shop.php", &v)}, []model.Theme{})
		updatesFor(t, inv, writeDataset(t, []model.AdvisoryRecord{upTo}))
		if got := found(inv); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
	v := "6.9-Custom"
	inv := inventory(&v, []model.Plugin{}, []model.Theme{})
	matchNow(t, writeDataset(t, []model.AdvisoryRecord{fixedRec("X", model.ComponentCore, "wordpress", "6.9.1", model.AffectedRange{To: "6.9", ToInclusive: true})}), inv)
	if got := found(inv); got != "X 6.9.1" {
		t.Errorf("WordPress %s: %q", v, got)
	}
}

// TestFixesSpelledTwoWays: the version is the one that the format takes for the
// highest fix, so update_to is not null for it.
func TestFixesSpelledTwoWays(t *testing.T) {
	for _, fixes := range [][2]string{{"3.0", "3.0.0"}, {"3.0.0", "3.0"}} {
		inv := inventory(model.Str("6.7.1"), []model.Plugin{}, []model.Theme{})
		inv.Composer = []model.ComposerPackage{pkg("acme/lib", "1.2.5")}
		targets := updatesFor(t, inv, writeComposer(t, fixedRec("A", model.ComponentComposer, "acme/lib", fixes[0], span("", "3.0")), fixedRec("B", model.ComponentComposer, "acme/lib", fixes[1], span("", "3.0"))))
		for _, f := range inv.Findings {
			if deref(f.UpdateTo) != fixes[0] || say(targets...) != fixes[0] {
				t.Errorf("fixes %v: target %s, update_to %s", fixes, say(targets...), deref(f.UpdateTo))
			}
		}
	}
}

func TestSpellingMatters(t *testing.T) {
	for v, want := range map[string]bool{"6.9": true, "7": true, "2.0.0": true, "2.1.0": true, "v2.1.3": true, "6.9-RC1": true,
		"6.9.1": false, "2.1.3": false, "2.10.30.4": false, "dev": false, "": false} {
		if SpellingMatters(v) != want {
			t.Errorf("SpellingMatters(%q) is %v", v, !want)
		}
	}
}

func TestPublishedRelease(t *testing.T) {
	for _, c := range []struct{ typ, installed, latest, state string }{
		{"core", "6.9", "6.9.0", "up_to_date"}, {"plugin", "v3.4", "3.4", "up_to_date"}, {"theme", "V7.2", "7.2", "up_to_date"},
		{"plugin", "3.4-RC1", "3.4", "update_available"}, {"plugin", "4", "3", "newer_than_listed"}, {"plugin", "bad", "4", "not_comparable"},
		// Different releases that tie in order: neither is the listed one.
		{"plugin", "6.9", "6.9.0", "not_comparable"}, {"theme", "2.1-ce", "2.1-ee", "not_comparable"}, {"plugin", "1.0-p1", "1.0-patch1", "not_comparable"},
		{"core", "6.9-beta1", "6.9-bogus1", "not_comparable"},
	} {
		if got := ReleaseState(c.typ, &c.installed, &c.latest); got != c.state {
			t.Errorf("%v: %s", c, got)
		}
	}
	v := "1.0"
	if ReleaseState("plugin", nil, &v) != "version_unknown" || ReleaseState("plugin", &v, nil) != "not_comparable" {
		t.Error("missing versions")
	}
}

// TestReleaseStateCases derives the release state from the shared contract:
// the same release is up to date in any spelling, and a tie between two
// different releases is not comparable.
func TestReleaseStateCases(t *testing.T) {
	data, err := os.ReadFile("../../testdata/versions/compare-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Type, A, B string
		Same       bool `json:"same_release"`
		Order      int
		Comparable bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	ties := 0
	for _, tc := range cases {
		for _, pair := range [][3]any{{tc.A, tc.B, tc.Order}, {tc.B, tc.A, -tc.Order}} {
			installed, latest, order := pair[0].(string), pair[1].(string), pair[2].(int)
			want := model.ReleaseNotComparable
			switch {
			case !tc.Comparable:
			case order < 0:
				want = model.ReleaseAvailable
			case order > 0:
				want = model.ReleaseAhead
			case tc.Same:
				want = model.ReleaseCurrent
			default:
				ties++
			}
			if got := ReleaseState(tc.Type, &installed, &latest); got != want {
				t.Errorf("%s %q installed, %q listed: %s, want %s", tc.Type, installed, latest, got, want)
			}
		}
	}
	if ties == 0 {
		t.Error("the contract has no tie between different releases")
	}
}

func TestDirectorySpellings(t *testing.T) {
	for _, tc := range []struct {
		slug, version string
		valid         bool
	}{
		{"7-demo-2", "1.0.0-beta", true}, {"123", "2024.11.3", true},
		{"-demo", "beta", false}, {"../demo", "1/2", false},
		{"demo\x1b", "1\x1b", false}, {"demo\u202e", "1\n2", false},
		{strings.Repeat("a", 201), strings.Repeat("1", 65), false},
	} {
		if ValidIdentifier(tc.slug) != tc.valid || ValidVersion(tc.version) != tc.valid {
			t.Errorf("slug %q, version %q, want valid %v", tc.slug, tc.version, tc.valid)
		}
	}
}
