package fleet

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
)

// Spellings lists the sites that use each spelling of one release.
type Spellings map[string][]string

func (s Spellings) Add(version, site string) {
	s[version] = append(s[version], site)
}

// Main counts each site once per spelling.
func (s Spellings) Main(typ string) string {
	main, most := "", 0
	for v, sites := range s {
		slices.Sort(sites)
		s[v] = slices.Compact(sites)
		if n := len(s[v]); n > most || n == most && SpellingOrder(typ, v, main) < 0 {
			main, most = v, n
		}
	}
	return main
}

// SpellingOrder prefers the canonical spelling in a tie. If no site
// uses it, prefer an unprefixed spelling, then the shorter one.
func SpellingOrder(typ, a, b string) int {
	if a == b {
		return 0
	}
	rank := func(v string) int {
		if advisory.Key(typ, v).Canonical() == v {
			return 0
		}
		if advisory.WithoutPrefix(v) == v {
			return 1
		}
		return 2
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// list includes the main spelling only when there are others to show.
func (s Spellings) list() []string {
	if len(s) < 2 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(s))
}

func (s Spellings) Text(typ string) string {
	return Written(s.Main(typ), s.list())
}

// Written shows the main spelling first and the others once each.
func Written(main string, versions []string) string {
	var others []string
	for _, v := range versions {
		if v != main {
			others = append(others, v)
		}
	}
	if len(others) == 0 {
		return main
	}
	slices.Sort(others)
	return main + " (also written " + strings.Join(slices.Compact(others), ", ") + ")"
}
