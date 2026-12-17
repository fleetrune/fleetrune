package advisory

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// phpTable holds results of PHP's version_compare(), generated with PHP 8.4.28
// (php -r 'echo version_compare($a, $b);') on 2026-12-15. Do not edit the
// expected values by hand; regenerate them with PHP.
var phpTable = []struct {
	a, b string
	want int
}{
	{"1.0", "1.0.0", -1},
	{"1.0.0", "1.0", 1},
	{"1.0", "1.0", 0},
	{"1.0-beta", "1.0", -1},
	{"1.0", "1.0-beta", 1},
	{"1.0RC1", "1.0rc2", -1},
	{"1.0rc1", "1.0RC1", 0},
	{"1.0rc2", "1.0RC1", 1},
	{"5.2", "5.10", -1},
	{"5.10", "5.2", 1},
	{"1.0pl1", "1.0", 1},
	{"1.0", "1.0pl1", -1},
	{"1.0p1", "1.0pl1", 0},
	{"6.7.1", "6.7", 1},
	{"6.7", "6.7.1", -1},
	{"1.0-dev", "1.0", -1},
	{"1.0-dev", "1.0alpha", -1},
	{"1.0alpha", "1.0a", 0},
	{"1.0a", "1.0b", -1},
	{"1.0alpha", "1.0beta", -1},
	{"1.0beta", "1.0b", 0},
	{"1.0b", "1.0RC", -1},
	{"1.0RC", "1.0", -1},
	{"1.0", "1.0.1", -1},
	{"1.0.0", "1.0.1", -1},
	{"1.0-alpha1", "1.0-alpha2", -1},
	{"1.0-alpha10", "1.0-alpha2", 1},
	{"1.0alpha1", "1.0-alpha1", 0},
	{"1.0_beta1", "1.0-beta1", 0},
	{"1.0+beta1", "1.0-beta1", 0},
	{"1.0.0.0", "1.0", 1},
	{"1.0.0.0", "1.0.0", 1},
	{"1.0.0.1", "1.0.0", 1},
	{"1", "1.0", -1},
	{"1", "1.0.0", -1},
	{"2", "10", -1},
	{"02", "2", 0},
	{"1.02", "1.2", 0},
	{"1.002", "1.1", 1},
	{"1.0a1", "1.0.a.1", 0},
	{"1.0-1", "1.0.1", 0},
	{"1.0~1", "1.0-1", -1},
	{"1.0~1", "1.0.1", -1},
	{"1~", "1", -1},
	{"1.0.", "1.0", 0},
	{"1.", "1", 0},
	{"1-", "1", 0},
	{"1.0.x", "1.0.0", -1},
	{"1.0.x", "1.0", -1},
	{"1.0.x", "1.0.1", -1},
	{"1.0-foo", "1.0", -1},
	{"1.0-foo", "1.0-dev", -1},
	{"1.0-foo", "1.0-alpha", -1},
	{"1.0-patch", "1.0", 1},
	{"1.0-patch", "1.0pl1", -1},
	{"1.0-p", "1.0", 1},
	{"1.0rc", "1.0rc1", -1},
	{"1.0-RC1", "1.0rc1", 0},
	{"1.0RC1", "1.0", -1},
	{"1.0rc1", "1.0b9", 1},
	{"1.0.0-rc.1", "1.0.0", -1},
	{"1.0.0-rc.1", "1.0.0-rc.2", -1},
	{"1.0.0-beta.11", "1.0.0-beta.2", 1},
	{"3.0.0-beta", "3.0.0-alpha", 1},
	{"3.0.0-RC1", "3.0.0-beta2", 1},
	{"6.4.3", "6.4.10", -1},
	{"6.4", "6.4.0", -1},
	{"6.4.0", "6.4", 1},
	{"10.0.0", "9.9.9", 1},
	{"0.9", "1.0", -1},
	{"0", "0.0", -1},
	{"0.0", "0", 1},
	{"1.0.0-dev", "1.0.0-alpha", -1},
	{"1dev", "1", -1},
	{"1alpha", "1dev", 1},
	{"1a", "1alpha", 0},
	{"1b", "1beta", 0},
	{"1.0.0a", "1.0.0", -1},
	{"1.0.0p", "1.0.0", 1},
	{"2.5.1.1", "2.5.1", 1},
	{"2.5.1", "2.5.1.1", -1},
	{"1.0pl", "1.0", 1},
	{"1.0pl", "1.0.1", 1},
	{"1.0.1", "1.0pl", -1},
	{"1.0-dev", "1.0-dev", 0},
	{"-1", "1", -1},
	{"-1", "-1", 0},
	{"+1", "1", -1},
	{".1", "1", -1},
	{".1", "0.1", -1},
	{"_1", "1", -1},
	{"~1", "1", -1},
	{"1.0_1", "1.0-1", 0},
	{"1.0__1", "1.0-1", 0},
	{"1.0..1", "1.0.1", 0},
	{"1.0.-1", "1.0.1", 0},
	{"1.0-", "1.0", 0},
	{"1.0--", "1.0", 0},
	{"4.9.13", "4.9.13", 0},
	{"4.9.13-alpha", "4.9.13-beta", -1},
	{"2.0.0b1", "2.0.0", -1},
	{"7.0.0.0.0.0.1", "7", 1},
	{"1.10", "1.9", 1},
	{"1.010", "1.9", 1},
	{"1.0.0.0001", "1.0.0.1", 0},
	{"1.alpha", "1.a", 0},
	{"1.a", "1.b", -1},
	{"1.abc", "1.a", 0},
	{"1.xyz", "1.0", -1},
	{"1.xyz", "1.dev", -1},
	{"1.d", "1.dev", -1},
	{"1.devel", "1.dev", 0},
	{"1.bxyz", "1.b", 0},
	{"1.rC1", "1.RC1", -1},
	{"1.Rc1", "1.dev", -1},
	{"1.RC", "1.rc", 0},
	{"1.A", "1.a", -1},
	{"1.P", "1.p", -1},
	{"1.0.0-RC1-dev", "1.0.0-RC1", -1},
	{"9223372036854775807", "9223372036854775806", 1},
}

func TestCompareVersionsPHPTable(t *testing.T) {
	if len(phpTable) < 60 {
		t.Fatalf("table has %d cases, want at least 60", len(phpTable))
	}
	for _, tc := range phpTable {
		got, ok := CompareVersions(tc.a, tc.b)
		if !ok {
			t.Errorf("CompareVersions(%q, %q): ok=false", tc.a, tc.b)
			continue
		}
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, PHP says %d", tc.a, tc.b, got, tc.want)
		}
		// Antisymmetry holds for every PHP-verified pair too.
		if rev, _ := CompareVersions(tc.b, tc.a); rev != -got {
			t.Errorf("CompareVersions(%q, %q) = %d, reverse = %d", tc.a, tc.b, got, rev)
		}
	}
}

// Numeric parts longer than 19 digits: php-src compares them by value since
// #25536 (2026-11-19); PHP 8.4.28 saturates them at 2^63-1 and says 0 here.
func TestCompareVersionsLongNumbers(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"99999999999999999999", "99999999999999999998", 1},
		{"1.00000000000000000000000001", "1.1", 0},
		{"1.123456789012345678901234567890", "1.123456789012345678901234567891", -1},
	}
	for _, tc := range cases {
		if got, ok := CompareVersions(tc.a, tc.b); !ok || got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, ok, tc.want)
		}
	}
}

func TestCompareVersionsGrammar(t *testing.T) {
	bad := []string{
		"", "dev", "abc", "1 0", "1.0\n", "1.0\x00", "1.0;rm", "v1/2", "1.0#", "1,0",
		"\uff11.\uff10", // full-width digits
		strings.Repeat("1", 65),
		"\x1b[31m1.0",
	}
	for _, s := range bad {
		if ValidVersion(s) {
			t.Errorf("ValidVersion(%q) = true", s)
		}
		if _, ok := CompareVersions(s, "1.0"); ok {
			t.Errorf("CompareVersions(%q, 1.0) ok=true", s)
		}
		if _, ok := CompareVersions("1.0", s); ok {
			t.Errorf("CompareVersions(1.0, %q) ok=true", s)
		}
	}
	good := []string{"1", "0", "1.0", "6.7.1-RC1", "2.0.0+build.5", "1_0", "1~beta", "-1", strings.Repeat("1", 64)}
	for _, s := range good {
		if !ValidVersion(s) {
			t.Errorf("ValidVersion(%q) = false", s)
		}
		if c, ok := CompareVersions(s, s); !ok || c != 0 {
			t.Errorf("CompareVersions(%q, %q) = %d, %v", s, s, c, ok)
		}
	}
}

func TestCanonicalize(t *testing.T) {
	cases := map[string]string{
		"1.0":      "1.0",
		"1.0RC1":   "1.0.RC.1",
		"1.0-beta": "1.0.beta",
		"1.0_1":    "1.0.1",
		"1.0+1":    "1.0.1",
		"1.0.":     "1.0",
		"1.0~1":    "1.0.~.1",
		"1..0":     "1.0",
		"-1":       "-.1",
		"1.0pl1":   "1.0.pl.1",
		"1.0-dev":  "1.0.dev",
		"5.10":     "5.10",
		"1a~b2":    "1.a.b.2",
	}
	for in, want := range cases {
		if got := canonicalize(in); got != want {
			t.Errorf("canonicalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzCompareVersions(f *testing.F) {
	for _, tc := range phpTable {
		f.Add(tc.a, tc.b)
	}
	f.Add("1.0~", "1.0.~")
	f.Add("-1", "+1")
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, okAB := CompareVersions(a, b)
		ba, okBA := CompareVersions(b, a)
		if okAB != okBA {
			t.Fatalf("ok differs: %q %q", a, b)
		}
		if okAB != (ValidVersion(a) && ValidVersion(b)) {
			t.Fatalf("ok=%v disagrees with grammar for %q %q", okAB, a, b)
		}
		if !okAB {
			if ab != 0 || ba != 0 {
				t.Fatalf("cmp must be 0 when !ok")
			}
			return
		}
		if ab < -1 || ab > 1 {
			t.Fatalf("cmp out of range: %d", ab)
		}
		if ab != -ba {
			t.Fatalf("not antisymmetric: cmp(%q,%q)=%d cmp(%q,%q)=%d", a, b, ab, b, a, ba)
		}
		if c, _ := CompareVersions(a, a); c != 0 {
			t.Fatalf("not reflexive: cmp(%q,%q)=%d", a, a, c)
		}
		for _, typ := range []string{model.ComponentCore, model.ComponentPlugin} {
			ab, _ := compareFor(typ)(a, b)
			if ba, _ := compareFor(typ)(b, a); ab != -ba {
				t.Fatalf("%s: not antisymmetric: %q, %q: %d, %d", typ, a, b, ab, ba)
			}
		}
	})
}
