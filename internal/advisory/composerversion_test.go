package advisory

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// The expected forms are what composer/semver's VersionParser::normalize
// returns (Composer 2, December 2026); "" where it refuses the version or
// calls it a branch. The whole OSV Packagist export and 60,000 random strings
// were compared the same way when this was written.
func TestNormalizeComposer(t *testing.T) {
	for v, want := range map[string]string{
		"1":                            "1.0.0.0",
		"1.0":                          "1.0.0.0",
		"v1.0.0":                       "1.0.0.0",
		"V1.2.3":                       "1.2.3.0",
		"1.2.3.4":                      "1.2.3.4",
		"1.2.3.4.5":                    "",
		"1.0.0-beta1":                  "1.0.0.0-beta1",
		"1.0.0b1":                      "1.0.0.0-beta1",
		"1.0.0-beta.1":                 "1.0.0.0-beta1",
		"0.1.0-beta.13.2":              "0.1.0.0-beta13.2",
		"1.0.0-ALPHA2":                 "1.0.0.0-alpha2",
		"1.0.0a":                       "1.0.0.0-alpha",
		"9.0.0RC1":                     "9.0.0.0-RC1",
		"1.3.0-rc.2":                   "1.3.0.0-RC2",
		"2.4.5-p1":                     "2.4.5.0-patch1",
		"2.4.5-pl2":                    "2.4.5.0-patch2",
		"2.4.5-patch3":                 "2.4.5.0-patch3",
		"1.0.0-stable":                 "1.0.0.0",
		"1.0.0-dev":                    "1.0.0.0-dev",
		"1.0.0-beta2-dev":              "1.0.0.0-beta2-dev",
		"1.0-":                         "1.0.0.0",
		"1.0.0+build.7":                "1.0.0.0",
		"2020-09-14":                   "2020.09.14",
		"20210301":                     "20210301",
		"20210301-beta1":               "20210301-beta1",
		"2021.03.01":                   "2021.03.01.0",
		"2021.03.01.12.30":             "2021.03.01.12.30",
		"1.5.7c":                       "",
		"6.0.0-GM":                     "",
		"1.3.0r1":                      "",
		"2.1.0-dev1":                   "",
		"dev-main":                     "",
		"dev-feature/login":            "",
		"2.x-dev":                      "",
		"2.0.x-dev":                    "",
		"2024.92.x-dev":                "",
		"1.*":                          "",
		"+1":                           "",
		"1+":                           "",
		"1 .0":                         "",
		"":                             "",
		strings.Repeat("1.", 40) + "1": "",
	} {
		got, ok := normalizeComposer(v)
		if got != want || ok != (want != "") {
			t.Errorf("normalizeComposer(%q) = %q, %v; want %q", v, got, ok, want)
		}
	}
}

func TestCompareComposerOrder(t *testing.T) {
	// Ascending; versions in one row are equal.
	rows := [][]string{
		{"0"},
		{"1.0.0-dev", "v1.0-dev"},
		{"1.0.0-alpha"},
		{"1.0.0-alpha1", "1.0a1"},
		{"1.0.0-beta1", "1.0.0.0-b1"},
		{"1.0.0-beta2"},
		{"1.0.0-beta10"},
		{"1.0.0-RC1", "1.0.0-rc.1"},
		{"1.0.0", "1", "1.0", "v1.0.0", "1.0.0.0", "1.0.0-stable", "1.0.0+build"},
		{"1.0.0-p1", "1.0.0-patch1", "1.0.0-pl1"},
		{"1.0.0-p2"},
		{"1.0.0.1"},
		{"1.0.1"},
		{"1.2"},
		{"1.10", "01.10"},
		{"8.8.5"},
		{"2020-09-14"},
		{"20210301"},
	}
	for i, as := range rows {
		for j, bs := range rows {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			for _, a := range as {
				for _, b := range bs {
					if got, ok := CompareComposer(a, b); !ok || got != want {
						t.Errorf("CompareComposer(%q, %q) = %d, %v; want %d", a, b, got, ok, want)
					}
				}
			}
		}
	}
	for _, v := range []string{"dev-main", "2.x-dev", "", "1.5.7c"} {
		if _, ok := CompareComposer(v, "1.0"); ok {
			t.Errorf("CompareComposer(%q, 1.0) is ok", v)
		}
		if _, ok := CompareComposer("1.0", v); ok {
			t.Errorf("CompareComposer(1.0, %q) is ok", v)
		}
	}
}

func TestComposerFrom(t *testing.T) {
	for _, c := range []struct {
		v, bound string
		want     int
	}{
		{"8.8.0", "8.8.0", 1}, // above 8.8.0-dev, the first version ">=8.8.0" covers
		{"8.8.0-dev", "8.8.0", 0},
		{"8.8.0-beta1", "8.8.0", 1},
		{"8.7.99", "8.8.0", -1},
		{"8.8.0-beta1", "8.8.0-beta2", -1},
		{"8.8.0-beta2", "8.8.0-beta2", 0},
	} {
		if got, ok := composerFrom(c.v, c.bound); !ok || got != c.want {
			t.Errorf("composerFrom(%q, %q) = %d, %v; want %d", c.v, c.bound, got, ok, c.want)
		}
	}
}

func TestCompareForType(t *testing.T) {
	// WordPress and Composer disagree about "1.0" and "1.0.0".
	if c, _ := compareFor(model.ComponentPlugin)("1.0", "1.0.0"); c != -1 {
		t.Errorf("plugin order: %d, want -1", c)
	}
	if c, _ := compareFor(model.ComponentComposer)("1.0", "1.0.0"); c != 0 {
		t.Errorf("composer order: %d, want 0", c)
	}
}

func FuzzCompareComposer(f *testing.F) {
	for _, s := range []string{"1.0", "v1.0.0-beta.1", "dev-main", "2020-09-14", "1.0-", "1.0.0+x", "99999.1-p1.2-dev"} {
		f.Add(s, "1.0.0")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, ok1 := CompareComposer(a, b)
		ba, ok2 := CompareComposer(b, a)
		if ok1 != ok2 || ab != -ba {
			t.Fatalf("not antisymmetric: %q %q: %d %v, %d %v", a, b, ab, ok1, ba, ok2)
		}
		if n, ok := normalizeComposer(a); ok {
			if c, ok := CompareComposer(a, a); !ok || c != 0 {
				t.Fatalf("%q is not equal to itself", a)
			}
			if !ValidVersion(a) || n == "" {
				t.Fatalf("%q -> %q", a, n)
			}
		}
	})
}
