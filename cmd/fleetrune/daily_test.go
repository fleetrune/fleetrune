package main

import (
	"strings"
	"testing"
)

// has fails unless s has every one of wants.
func has(t *testing.T, name, s string, wants ...string) {
	t.Helper()
	flat := strings.Join(strings.Fields(s), " ")
	for _, w := range wants {
		if !strings.Contains(flat, w) {
			t.Errorf("%s lacks %q:\n%s", name, w, s)
		}
	}
}

// TestMinSeverityValues: --min-severity takes what --fail-on takes, and what
// it took before.
func TestMinSeverityValues(t *testing.T) {
	high := runCmd("fleet", "findings", fleetDir, "--min-severity=high")
	if high.code != exitOK {
		t.Fatalf("%+v", high)
	}
	if r := runCmd("fleet", "findings", fleetDir, "--min-severity=exploited,high"); r != high {
		t.Errorf("exploited,high differs from high, which shows them too:\n%s", r.stdout)
	}
	r := runCmd("fleet", "findings", fleetDir, "--min-severity=exploited")
	has(t, "exploited", r.stdout, "No possible known vulnerabilities that are known to be exploited on the sites that were checked.",
		"other open findings are not shown because of --min-severity", "No site was compared with the list of known exploited vulnerabilities")
	if r := runCmd("fleet", "findings", fleetDir, "--min-severity=informational"); r.code != exitOK {
		t.Errorf("informational: %+v", r)
	}
	for _, v := range []string{"high,critical", "exploited,exploited", "high,", "informational,exploited", "unknown", "unrated", "high, exploited"} {
		if r := runCmd("fleet", "findings", fleetDir, "--min-severity="+v); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "--min-severity must be") {
			t.Errorf("%q: %+v", v, r)
		}
	}
}
