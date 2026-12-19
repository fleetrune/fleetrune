package advisory

import (
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// VersionKey is for comparison only. Keep the original string for output.
// Two comparable keys are equal if every reading used by the matcher agrees.
// Compare orders by release alone, so two different tags can tie.
type VersionKey struct {
	typ     string
	numbers string
	suffix  string // starts with "0." for WordPress, or the whole Composer version
	tag     string
}

// Key derives the release and, for plugins and themes, the tag as well.
// A version outside the grammar has no release. Keep its spelling apart
// from other unknowns (for example two different Composer branches).
func Key(typ, v string) VersionKey {
	v = strings.TrimSpace(v)
	k := VersionKey{typ: typ}
	if typ == model.ComponentComposer {
		if form, ok := normalizeComposer(v); ok {
			k.suffix = partKey(canonicalize(form))
		} else {
			k.tag = v
		}
		return k
	}
	if !ValidVersion(v) {
		k.tag = v
		return k
	}
	if typ != model.ComponentCore {
		k.tag = partKey(canonicalize(plainSpelling(v)))
	}
	form := releaseForm(v)
	// A missing number compares as zero. Drop only trailing zeroes
	// of the numeric prefix. The rest is compared after "0.", as in
	// CompareReleases, even for an unusual separator such as "~".
	var numbers strings.Builder
	for startsDigit(form) {
		n, rest, _ := strings.Cut(form, ".")
		if numbers.Len() > 0 {
			numbers.WriteByte('.')
		}
		numbers.WriteString(numberKey(n))
		form = rest
	}
	k.numbers = numbers.String()
	for strings.HasSuffix(k.numbers, ".0") {
		k.numbers = strings.TrimSuffix(k.numbers, ".0")
	}
	if k.numbers == "0" {
		k.numbers = ""
	}
	k.suffix = partKey(canonicalize("0." + form))
	return k
}

func numberKey(n string) string {
	if v := trimZeros(n); v != "" {
		return v
	}
	return "0"
}

// partKey writes each part as the value used by compareNumeric or
// compareSpecial. A word's rank, including that of an unknown word, is
// all that PHP compares. Use one spelling of each rank.
func partKey(form string) string {
	parts := strings.Split(form, ".")
	for i, p := range parts {
		if startsDigit(p) {
			parts[i] = numberKey(p)
			continue
		}
		rank := specialOrder(p)
		parts[i] = "x" // unknown word
		for _, f := range specialForms {
			if rank == f.order {
				parts[i] = f.name
				break
			}
		}
	}
	return strings.Join(parts, ".")
}

// Comparable reports whether the key has a place in release order.
func (k VersionKey) Comparable() bool { return k.suffix != "" }

// Compare returns -1, 0 or 1 for an older, equal or newer release.
// With false the result carries no information, even for identical strings.
func (k VersionKey) Compare(other VersionKey) (int, bool) {
	if k.typ != other.typ || !k.Comparable() || !other.Comparable() {
		return 0, false
	}
	if k.numbers != other.numbers {
		c, _, _ := compareNumbers(k.numbers, other.numbers)
		return c, true
	}
	if k.suffix == other.suffix {
		return 0, true
	}
	return phpVersionCompare(k.suffix, other.suffix), true
}
