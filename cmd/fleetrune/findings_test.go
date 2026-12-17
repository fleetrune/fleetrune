package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manyFindings writes a dataset with n medium advisories for the standard
// fixture's WordPress, one of them without a fix.
func manyFindings(t *testing.T, n int) string {
	t.Helper()
	var recs []string
	for i := 0; i < n; i++ {
		fixed := `"99.1"`
		if i == 0 {
			fixed = ""
		}
		recs = append(recs, fmt.Sprintf(`{"id":"id-%02d","type":"core","slug":"wordpress","title":"finding-%02d","cve":null,"cvss":null,"severity":"medium","affected":[{"from":"","from_inclusive":false,"to":"99","to_inclusive":true}],"fixed_versions":[%s],"reference":""}`, i, i, fixed))
	}
	if n == 0 { // a dataset needs one record; this is about nothing installed
		recs = []string{`{"id":"other","type":"plugin","slug":"not-installed-anywhere","title":"x","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"9","to_inclusive":true}],"fixed_versions":[],"reference":""}`}
	}
	p := filepath.Join(t.TempDir(), "ds.json")
	doc := `{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[` + strings.Join(recs, ",") + `]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAllFindingsFlag: text details three findings per component by default
// and all with --all-findings; the action table names a confirmed version;
// markdown and json are complete either way.
func TestAllFindingsFlag(t *testing.T) {
	scanSupported(t)
	ds := "--advisories=" + manyFindings(t, 8)
	count := func(args ...string) (int, string) {
		r := runCmd(append([]string{"scan", sites + "/standard", ds}, args...)...)
		if r.code != exitOK {
			t.Fatalf("%v: %+v", args, r)
		}
		return strings.Count(r.stdout, "finding-"), r.stdout
	}
	n, out := count()
	if n != 3 || !strings.Contains(out, "… and 5 more for WordPress core: 5 medium; use --all-findings or") {
		t.Errorf("default shows %d findings:\n%s", n, out)
	}
	if !strings.Contains(out, "8 medium (1 without a fix)") || !strings.Contains(out, "1  99.1\n") || strings.Contains(out, "at least") {
		t.Errorf("headline or confirmed target missing:\n%s", out)
	}
	for _, args := range [][]string{{"--all-findings"}, {"--format=markdown"}, {"--format=json"}, {"--format=json", "--all-findings"}} {
		if n, _ := count(args...); n != 8 {
			t.Errorf("%v shows %d findings, want 8", args, n)
		}
	}
	if r := runCmd("scan", "--explain", "--all-findings"); r.code != exitUsage {
		t.Errorf("--explain --all-findings: code %d", r.code)
	}
}

// TestHelpWarnsAboutMediumGate: with Wordfence data --fail-on=medium hits on
// every site; the CI help must say so.
func TestHelpWarnsAboutMediumGate(t *testing.T) {
	for _, topic := range []string{"ci", "scan"} {
		out := strings.Join(strings.Fields(runCmd("help", topic).stdout), " ")
		if !strings.Contains(out, "medium") || !strings.Contains(out, "every site") {
			t.Errorf("help %s does not warn about --fail-on=medium", topic)
		}
	}
}

// TestDatasetWithoutRecords: nothing in the file is not the same as nothing
// known against the site.
func TestDatasetWithoutRecords(t *testing.T) {
	scanSupported(t)
	p := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(p, []byte(`{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", sites+"/standard", "--advisories="+p); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "the advisory dataset has no records") {
		t.Errorf("%+v", r)
	}
}
