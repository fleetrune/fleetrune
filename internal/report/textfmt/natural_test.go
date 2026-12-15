package textfmt

import (
	"math/rand"
	"slices"
	"testing"
)

func TestNaturalCompare(t *testing.T) {
	want := []string{"", "0", "00", "01", "1", "2", "10", "99999999999999999999", "100000000000000000000", "a", "a-2", "a-2b", "a-10", "a1", "a1.2", "a1.10", "a2", "a10", "b", "plugin-2", "plugin-010", "plugin-10"}
	got := slices.Clone(want)
	rand.New(rand.NewSource(1)).Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
	slices.SortFunc(got, NaturalCompare)
	// "a-2" < "a1": '-' sorts before '1' byte by byte, as today.
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, a := range want {
		for _, b := range want {
			ab, ba := NaturalCompare(a, b), NaturalCompare(b, a)
			if (ab < 0) != (ba > 0) || (ab == 0) != (a == b) {
				t.Errorf("not a total order: %q vs %q: %d and %d", a, b, ab, ba)
			}
		}
	}
}
