package advisory

import (
	"regexp"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// ValidVersion reports whether s matches the contract's version grammar:
// 1..policy.MaxVersionLen bytes of [A-Za-z0-9.+_~-] containing at least one digit.
func ValidVersion(s string) bool {
	if len(s) == 0 || len(s) > policy.MaxVersionLen {
		return false
	}
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '.', c == '+', c == '_', c == '~', c == '-':
		default:
			return false
		}
	}
	return digit
}

// CompareVersions compares two versions the way PHP's version_compare() does
// (ext/standard/versioning.c), which is what WordPress and the Wordfence feed
// use. It returns -1, 0 or 1. ok is false when either input fails the version
// grammar; cmp is then 0 and must not be used.
//
// The port follows php-src as of the PHP-8.4 branch in December 2026:
//   - canonicalization drops one trailing "." (added in PHP 8.x), and
//   - numeric parts are compared by value at any length (php-src #25536,
//     2026-11-19). PHP 8.4.28 and earlier parse them with strtol and saturate
//     at 2^63-1, so they treat two numeric parts above that as equal. Real
//     version numbers never get there.
//
// Within the grammar the result is reflexive and antisymmetric; the fuzz test
// checks both.
func CompareVersions(a, b string) (cmp int, ok bool) {
	if !ValidVersion(a) || !ValidVersion(b) {
		return 0, false
	}
	return phpVersionCompare(a, b), true
}

// phpVersionCompare is php_version_compare(). Inputs are non-empty and contain
// no NUL bytes; the recursive calls pass "#N#", which PHP does not canonicalize
// because it starts with '#'.
func phpVersionCompare(orig1, orig2 string) int {
	if orig1 == "" || orig2 == "" {
		switch {
		case orig1 == "" && orig2 == "":
			return 0
		case orig1 != "":
			return 1
		default:
			return -1
		}
	}
	v1, v2 := orig1, orig2
	if v1[0] != '#' {
		v1 = canonicalize(v1)
	}
	if v2[0] != '#' {
		v2 = canonicalize(v2)
	}

	// p is the current part start; more reports whether a '.' followed the
	// last part taken (the C code's n1/n2 != NULL). Both start "true", like
	// n1 = ver1 in C.
	p1, p2 := 0, 0
	more1, more2 := true, true
	compare := 0
	var t1, t2 string
	for p1 < len(v1) && p2 < len(v2) && more1 && more2 {
		t1, more1 = part(v1, p1)
		t2, more2 = part(v2, p2)
		d1, d2 := startsDigit(t1), startsDigit(t2)
		switch {
		case d1 && d2:
			compare = compareNumeric(t1, t2)
		case !d1 && !d2:
			compare = compareSpecial(t1, t2)
		case d1:
			compare = compareSpecial("#N#", t2)
		default:
			compare = compareSpecial(t1, "#N#")
		}
		if compare != 0 {
			break
		}
		if more1 {
			p1 += len(t1) + 1
		}
		if more2 {
			p2 += len(t2) + 1
		}
	}
	if compare == 0 {
		switch {
		case more1:
			rest := v1[min(p1, len(v1)):]
			if startsDigit(rest) {
				compare = 1
			} else {
				compare = phpVersionCompare(rest, "#N#")
			}
		case more2:
			rest := v2[min(p2, len(v2)):]
			if startsDigit(rest) {
				compare = -1
			} else {
				compare = phpVersionCompare("#N#", rest)
			}
		}
	}
	return compare
}

// part returns the part of v starting at i up to the next '.', and whether a
// '.' was found.
func part(v string, i int) (string, bool) {
	for j := i; j < len(v); j++ {
		if v[j] == '.' {
			return v[i:j], true
		}
	}
	return v[i:], false
}

func startsDigit(s string) bool { return s != "" && isDigit(s[0]) }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// canonicalize is php_canonicalize_version(): "-", "_" and "+" become ".",
// a "." is inserted at every digit/non-digit transition, other
// non-alphanumerics become "." unless they sit at such a transition (then
// they are kept), runs of "." collapse, and one trailing "." is dropped. The
// first byte is copied unchanged, as in C.
func canonicalize(v string) string {
	if v == "" {
		return ""
	}
	isdig := func(c byte) bool { return isDigit(c) }
	isndig := func(c byte) bool { return !isDigit(c) && c != '.' }
	buf := make([]byte, 0, 2*len(v))
	buf = append(buf, v[0])
	lp := v[0]
	for i := 1; i < len(v); i++ {
		c := v[i]
		lq := buf[len(buf)-1]
		switch {
		case c == '-' || c == '_' || c == '+':
			if lq != '.' {
				buf = append(buf, '.')
			}
		case (isndig(lp) && isdig(c)) || (isdig(lp) && isndig(c)):
			if lq != '.' {
				buf = append(buf, '.')
			}
			buf = append(buf, c)
		case !isAlnum(c):
			if lq != '.' {
				buf = append(buf, '.')
			}
		default:
			buf = append(buf, c)
		}
		lp = c
	}
	if buf[len(buf)-1] == '.' {
		buf = buf[:len(buf)-1]
	}
	return string(buf)
}

// compareNumeric is compare_numeric_version_forms(): leading zeros ignored,
// then longer digit run is larger, then bytewise.
func compareNumeric(a, b string) int {
	a = trimZeros(a)
	b = trimZeros(b)
	la, lb := digitRun(a), digitRun(b)
	if la != lb {
		if la < lb {
			return -1
		}
		return 1
	}
	for i := 0; i < la; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func trimZeros(s string) string {
	i := 0
	for i < len(s) && s[i] == '0' {
		i++
	}
	return s[i:]
}

func digitRun(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

// specialForms is the ordered prefix table of compare_special_version_forms().
// Matching is by prefix and the first entry wins, so "abc" counts as "a" and
// "patch" as "p". A part matching nothing ranks -1, below "dev".
var specialForms = [...]struct {
	name  string
	order int
}{
	{"dev", 0},
	{"alpha", 1},
	{"a", 1},
	{"beta", 2},
	{"b", 2},
	{"RC", 3},
	{"rc", 3},
	{"#", 4},
	{"pl", 5},
	{"p", 5},
}

func specialOrder(form string) int {
	for _, f := range specialForms {
		if len(form) >= len(f.name) && form[:len(f.name)] == f.name {
			return f.order
		}
	}
	return -1
}

func compareSpecial(a, b string) int {
	o1, o2 := specialOrder(a), specialOrder(b)
	switch {
	case o1 < o2:
		return -1
	case o1 > o2:
		return 1
	}
	return 0
}

// CompareReleases compares two versions by the release they name: a number that
// is not there is zero, so 6.9, 6.9.0 and 6.9.0.0 are one release, and 6.9-RC1 is
// older than each of them. "-src" at the end, which WordPress has in its source
// repository, does not count either, nor does what plainSpelling takes away.
// Everything else is as in CompareVersions. Advisories write the
// first release of a series as 6.9.0 and WordPress calls it 6.9, which
// version_compare() takes for an older one.
//
// It is a total preorder: the numbers are compared one by one, then what follows.
func CompareReleases(a, b string) (cmp int, ok bool) {
	if !ValidVersion(a) || !ValidVersion(b) {
		return 0, false
	}
	if a == b {
		return 0, true
	}
	c, x, y := compareNumbers(releaseForm(a), releaseForm(b))
	if c != 0 {
		return c, true
	}
	return phpVersionCompare("0."+x, "0."+y), true
}

// compareNumbers orders the leading numbers, then leaves the suffixes
// for PHP's comparison when those numbers tie.
func compareNumbers(a, b string) (int, string, string) {
	for startsDigit(a) || startsDigit(b) {
		x, y := "0", "0"
		if startsDigit(a) {
			x, a, _ = strings.Cut(a, ".")
		}
		if startsDigit(b) {
			y, b, _ = strings.Cut(b, ".")
		}
		if c := compareNumeric(x, y); c != 0 {
			return c, "", ""
		}
	}
	return 0, a, b
}

func releaseForm(v string) string {
	return canonicalize(strings.TrimSuffix(plainSpelling(v), "-src"))
}

// comparePlain is CompareVersions without what cannot mean another version.
func comparePlain(a, b string) (cmp int, ok bool) {
	a, b = TrimVersion(a), TrimVersion(b)
	if !ValidVersion(a) || !ValidVersion(b) {
		return 0, false
	}
	return phpVersionCompare(plainSpelling(a), plainSpelling(b)), true
}

// WithoutPrefix removes one v or V, optionally followed by a dot, before a digit.
func WithoutPrefix(v string) string {
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		if rest := strings.TrimPrefix(v[1:], "."); startsDigit(rest) {
			return rest
		}
	}
	return v
}

// plainSpelling returns v without a "v" in front and with the words of
// version_compare() as that function knows them: to it v3.4 and 3.4-Beta1 are older
// than every number and every other pre-release, which nobody means. Any other
// word stays as it is, because 2.1-Pro would become later than 2.1 in lower case.
func plainSpelling(v string) string {
	v = WithoutPrefix(v)

	upper := func(c rune) bool { return c >= 'A' && c <= 'Z' }
	if !strings.ContainsFunc(v, upper) {
		return v
	}
	return versionWord.ReplaceAllStringFunc(v, func(w string) string {
		switch l := strings.ToLower(w); l {
		case "dev", "alpha", "beta", "rc", "pl", "patch":
			return l
		}
		return w
	})
}

var versionWord = regexp.MustCompile("[A-Za-z]+")

// versionOrder compares two versions: -1, 0 or 1, and whether both have a place
// in the order.
type versionOrder func(a, b string) (int, bool)

// TrimVersion removes only the four whitespace bytes allowed around
// WordPress versions in comparisons.
func TrimVersion(v string) string { return strings.Trim(v, " \t\r\n") }

// Keep the file grammar strict. Whitespace is ignored only for comparison.
func byRelease(a, b string) (int, bool) {
	return CompareReleases(TrimVersion(a), TrimVersion(b))
}

var (
	composerReadings = []versionOrder{CompareComposer}
	coreReadings     = []versionOrder{byRelease}
	pluginReadings   = []versionOrder{comparePlain, byRelease}
)

// readings returns the ways in which versions of a component type are compared
// with advisories. Authors of plugins and themes write 2.0 and 2.0.0 for one
// release, and sometimes for two. Nobody can tell, so both readings count: what is
// affected in one of them is affected, and only what is not in any is clean. The
// last one is by release.
func readings(typ string) []versionOrder {
	switch typ {
	case model.ComponentComposer:
		return composerReadings
	case model.ComponentCore:
		return coreReadings
	}
	return pluginReadings
}

// compareRelease returns the order of the releases of a component type.
func compareRelease(typ string) versionOrder {
	all := readings(typ)
	return all[len(all)-1]
}

// compareFor returns the one order in which versions of a component type are
// sorted: by release and, for plugins and themes, those of one release as
// version_compare() has them.
func compareFor(typ string) versionOrder {
	if typ == model.ComponentComposer || typ == model.ComponentCore {
		return compareRelease(typ)
	}
	return func(a, b string) (int, bool) {
		if c, ok := byRelease(a, b); c != 0 || !ok {
			return c, ok
		}
		return comparePlain(a, b)
	}
}

// SameRelease reports whether two spellings name one release in fleet views.
func SameRelease(typ, a, b string) bool {
	x := Key(typ, a)
	return x.Comparable() && x == Key(typ, b)
}

// SpellingMatters reports whether FleetRune 0.2.0 and earlier could take v for
// another release than an advisory means: one or two numbers (6.9 for 6.9.0), a
// zero at the end, or what Misread says.
func SpellingMatters(v string) bool {
	if !ValidVersion(v) {
		return false
	}
	if Misread(v) {
		return true
	}
	form, n, last := releaseForm(v), 0, ""
	for startsDigit(form) {
		last, form, _ = strings.Cut(form, ".")
		n++
	}
	return n > 0 && (n <= 2 || trimZeros(last) == "")
}

// Misread reports whether v is written in a way that FleetRune 0.2.0 and earlier
// took for a much older version, such as v3.4: they reported what it does not have.
func Misread(v string) bool { return plainSpelling(v) != v }

// ReleaseState compares an installed version with a listed one using the
// version key of the component type, as the fleet views do. A different
// spelling of the same release, such as v7.2 for 7.2, is up to date. Two
// different releases that tie in release order, such as the plugin tags
// 2.0 and 2.0.0 or 1.0-p1 and 1.0-patch1, are not comparable: neither
// is known to be the listed release.
func ReleaseState(typ string, installed, latest *string) string {
	if installed == nil {
		return model.ReleaseUnknown
	}
	if latest == nil {
		return model.ReleaseNotComparable
	}
	x, y := Key(typ, *installed), Key(typ, *latest)
	cmp, ok := x.Compare(y)
	switch {
	case !ok:
		return model.ReleaseNotComparable
	case cmp < 0:
		return model.ReleaseAvailable
	case cmp > 0:
		return model.ReleaseAhead
	case x == y:
		return model.ReleaseCurrent
	default:
		return model.ReleaseNotComparable
	}
}
