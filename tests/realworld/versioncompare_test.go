package realworld_test

// Real-world version comparison check, driven by tests/realworld/versions.py.
//
// FLEETRUNE_REALWORLD_VERSIONS names a JSON file:
//
//	{"pairs": [[a, b, php_version_compare_result], ...], "strings": [s, ...]}
//
// The expected results come from real PHP version_compare(). The test fails
// on any pair where both versions pass the grammar but CompareVersions
// disagrees with PHP. It writes every pair it could not compare and every
// string ValidVersion refuses to FLEETRUNE_REALWORLD_VERSIONS_OUT (if set),
// so versions.py can report them. Without the environment variable the test
// is skipped: it needs the downloaded corpus.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
)

type corpus struct {
	Pairs   [][3]json.RawMessage `json:"pairs"`
	Strings []string             `json:"strings"`
}

type result struct {
	Compared     int         `json:"compared"`
	Mismatches   [][4]string `json:"mismatches"` // a, b, php, go
	Uncomparable [][3]string `json:"uncomparable"`
	Refused      []string    `json:"refused"`
}

func TestRealWorldVersionCompare(t *testing.T) {
	path := os.Getenv("FLEETRUNE_REALWORLD_VERSIONS")
	if path == "" {
		t.Skip("FLEETRUNE_REALWORLD_VERSIONS not set; run tests/realworld/run.py")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	res := result{Mismatches: [][4]string{}, Uncomparable: [][3]string{}, Refused: []string{}}
	for _, p := range c.Pairs {
		var a, b string
		var want int
		if json.Unmarshal(p[0], &a) != nil || json.Unmarshal(p[1], &b) != nil || json.Unmarshal(p[2], &want) != nil {
			t.Fatalf("bad pair %s", p)
		}
		got, ok := advisory.CompareVersions(a, b)
		if !ok {
			res.Uncomparable = append(res.Uncomparable, [3]string{a, b, itoa(want)})
			continue
		}
		res.Compared++
		if got != want {
			res.Mismatches = append(res.Mismatches, [4]string{a, b, itoa(want), itoa(got)})
			t.Errorf("CompareVersions(%q, %q) = %d, PHP version_compare = %d", a, b, got, want)
		}
	}
	for _, s := range c.Strings {
		if !advisory.ValidVersion(s) {
			res.Refused = append(res.Refused, s)
		}
	}
	t.Logf("compared %d pairs, %d mismatches, %d uncomparable; %d of %d strings refused by the grammar",
		res.Compared, len(res.Mismatches), len(res.Uncomparable), len(res.Refused), len(c.Strings))
	if out := os.Getenv("FLEETRUNE_REALWORLD_VERSIONS_OUT"); out != "" {
		b, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func itoa(i int) string {
	switch {
	case i < 0:
		return "-1"
	case i > 0:
		return "1"
	}
	return "0"
}
