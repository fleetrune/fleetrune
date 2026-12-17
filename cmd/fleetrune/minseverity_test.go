package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMinSeverityAsGiven: what was left out is blamed on the value that was
// given. high,exploited shows the same as high, but asks about the list of known
// exploited vulnerabilities too, so a missing list is said.
func TestMinSeverityAsGiven(t *testing.T) {
	wp, _ := gapData(t)
	s, dir := newGapSite(t), t.TempDir()
	before, now := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	s.scan(filepath.Join(before, "shop.json"), wp)
	s.scan(filepath.Join(now, "shop.json"), wp)
	b, err := os.ReadFile(filepath.Join(now, "shop.json"))
	s.must(err)
	s.must(os.WriteFile(filepath.Join(now, "extra.json"), []byte(strings.Replace(string(b), `"label": "shop"`, `"label": "extra"`, 1)), 0o600))
	for given, want := range map[string]string{"critical,exploited": "critical,exploited", "exploited,critical": "critical,exploited", "critical": "critical", "exploited": "exploited"} {
		for _, f := range []string{"text", "markdown", "csv", "json"} {
			for _, cmd := range [][]string{{"findings", now}, {"diff", before, now}} {
				r := runCmd(append(append([]string{"fleet"}, cmd...), "--min-severity="+given, "--format="+f)...)
				all := strings.ReplaceAll(strings.Join(strings.Fields(r.stdout+r.stderr), " "), "\\", "")
				// The text of a diff counts what is left out without naming the flag.
				inText := cmd[0] == "findings" || f == "csv" || f == "json"
				if inText && !strings.Contains(all, "because of --min-severity="+want+".") {
					t.Errorf("%s %s %s: %s", cmd[0], given, f, all)
				}
				if cmd[0] == "findings" {
					if asks := strings.Contains(given, "exploited"); strings.Contains(all, "No site was compared with the list of known exploited vulnerabilities") != asks {
						t.Errorf("%s %s: asks about exploited %v: %s", given, f, asks, all)
					}
				}
			}
		}
	}
}
