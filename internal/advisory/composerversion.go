package advisory

import (
	"regexp"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Versions of Composer packages are ordered the way Composer orders them
// (composer/semver), not the way WordPress does: "1.0", "v1.0.0" and
// "1.0.0.0" are one version, and a suffix says how stable a version is:
// dev < alpha < beta < RC < none < patch. Composer first writes a version in
// a normal form and then compares the forms with PHP's version_compare().

// composerDate is Composer's form for versions made of a date, such as
// 2020-09-14 or 20210301. Everything else is parsed by hand: a dataset can
// hold millions of versions.
var composerDate = regexp.MustCompile(`^([0-9]{4}(?:[.:-]?[0-9]{2}){1,6}(?:[.:-]?[0-9]{1,3}){0,2})(.*)$`)

// normalizeComposer returns Composer's normal form of a version, such as
// "1.2.0.0-beta1" for v1.2b1. ok is false for what has no place in the
// order: a branch (dev-main, 2.x-dev) or anything Composer does not accept
// as a version number.
func normalizeComposer(v string) (string, bool) {
	if !ValidVersion(v) {
		return "", false
	}
	// Build metadata does not count.
	if i := strings.IndexByte(v, '+'); i >= 0 {
		if i == 0 || i == len(v)-1 {
			return "", false
		}
		v = v[:i]
	}
	s := strings.TrimPrefix(strings.ToLower(v), "v")
	if base, rest, ok := composerNumbers(s); ok {
		if suffix, ok := composerSuffix(rest); ok {
			return base + suffix, true
		}
	}
	if m := composerDate.FindStringSubmatch(s); m != nil {
		if suffix, ok := composerSuffix(m[2]); ok {
			return strings.NewReplacer("-", ".", ":", ".").Replace(m[1]) + suffix, true
		}
	}
	return "", false
}

// composerNumbers takes one to four numbers off the front of s and fills
// them up to four. The first has at most five digits; longer ones are dates.
func composerNumbers(s string) (base, rest string, ok bool) {
	n := digits(s)
	if n == 0 || n > 5 {
		return "", "", false
	}
	end, parts := n, 1
	for parts < 4 && end < len(s) && s[end] == '.' {
		n := digits(s[end+1:])
		if n == 0 {
			break
		}
		end += 1 + n
		parts++
	}
	return s[:end] + strings.Repeat(".0", 4-parts), s[end:], true
}

func digits(s string) int {
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	return n
}

// composerStabilities are the suffix words Composer knows, each before any
// word it starts with, and how the normal form writes them.
var composerStabilities = []struct{ word, normal string }{
	{"stable", ""}, {"alpha", "-alpha"}, {"a", "-alpha"}, {"beta", "-beta"}, {"b", "-beta"},
	{"rc", "-RC"}, {"patch", "-patch"}, {"pl", "-patch"}, {"p", "-patch"},
}

// composerSuffix reads what follows the numbers: a separator, a stability
// with optional numbers, and "dev", all optional. ok is false when anything
// is left over.
func composerSuffix(s string) (string, bool) {
	if s != "" && strings.IndexByte("._-", s[0]) >= 0 {
		s = s[1:]
	}
	out := ""
	for _, st := range composerStabilities {
		rest, ok := strings.CutPrefix(s, st.word)
		if !ok {
			continue
		}
		end := 0
		for {
			i := end
			if i < len(rest) && (rest[i] == '.' || rest[i] == '-') {
				i++
			}
			n := digits(rest[i:])
			if n == 0 {
				break
			}
			end = i + n
		}
		if st.normal == "" {
			// Composer drops everything after "stable", but only once the
			// whole version was well formed.
			_, ok := composerDev(rest[end:])
			return "", ok
		}
		out = st.normal + strings.TrimLeft(rest[:end], ".-")
		s = rest[end:]
		break
	}
	dev, ok := composerDev(s)
	return out + dev, ok
}

func composerDev(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if s[0] == '.' || s[0] == '-' {
		s = s[1:]
	}
	return "-dev", s == "dev"
}

// CompareComposer compares two versions of a Composer package. It returns
// -1, 0 or 1. ok is false when either has no place in the order (see
// normalizeComposer); cmp is then 0 and must not be used.
func CompareComposer(a, b string) (cmp int, ok bool) {
	na, oka := normalizeComposer(a)
	nb, okb := normalizeComposer(b)
	if !oka || !okb {
		return 0, false
	}
	return phpVersionCompare(na, nb), true
}

// ComposerComparable reports whether v has a place in Composer's version
// order.
func ComposerComparable(v string) bool {
	_, ok := normalizeComposer(v)
	return ok
}

// composerFrom compares v with the inclusive lower bound of a range. Composer reads
// ">=8.8.0" as including the pre-releases of 8.8.0, and so does this: the
// first affected release most likely had the flaw in its betas too. A bound
// that names a stability itself is taken as written, and so is an exclusive one:
// ">8.8.0" leaves out 8.8.0 and everything before it.
func composerFrom(v, bound string) (cmp int, ok bool) {
	nv, okv := normalizeComposer(v)
	nb, okb := normalizeComposer(bound)
	if !okv || !okb {
		return 0, false
	}
	if !strings.Contains(nb, "-") {
		nb += "-dev"
	}
	return phpVersionCompare(nv, nb), true
}

// compareFor returns the version order of a component type.
func compareFor(typ string) func(a, b string) (int, bool) {
	if typ == model.ComponentComposer {
		return CompareComposer
	}
	return CompareVersions
}

// comparable reports whether an installed version of a component of type typ
// has a place in that order.
func comparable(typ, v string) bool {
	if typ == model.ComponentComposer {
		return ComposerComparable(v)
	}
	return ValidVersion(v)
}
