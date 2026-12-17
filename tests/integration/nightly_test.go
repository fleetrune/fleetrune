package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// examples/nightly.sh prints only what is new, and nothing when nothing is.
func TestNightlyExample(t *testing.T) {
	run := exampleScript(t, "nightly.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	day := time.Now().Format("2006-01-02")
	inventories := filepath.Join(base, "inventories")
	// next makes today's results those of an earlier day.
	next := func() {
		t.Helper()
		old := filepath.Join(inventories, "2026-01-01")
		if err := os.RemoveAll(old); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(inventories, day), old); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, env []string, want int, has, hasNot []string) {
		t.Helper()
		out, code := run(env, base)
		if code != want {
			t.Fatalf("%s: exit %d, want %d\n%s", step, code, want, out)
		}
		if want == 0 && out != "" {
			t.Errorf("%s: printed\n%s", step, out)
		}
		for _, w := range has {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", step, w, out)
			}
		}
		for _, w := range hasNot {
			if strings.Contains(out, w) {
				t.Errorf("%s: %q in\n%s", step, w, out)
			}
		}
	}

	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	list := filepath.Join(base, "sites.txt")
	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"\n")
	check("no data", nil, 2, []string{"the check could not run", "wordfence.json is missing"}, nil)

	sampleData(t, filepath.Join(base, "data"), time.Hour)
	exploited := filepath.Join(base, "data", "cisa-kev.json")
	list1, err := os.ReadFile(exploited)
	if err != nil {
		t.Fatal(err)
	}
	// Before attackers were known to use the WordPress core finding.
	writeFile(t, exploited, strings.ReplaceAll(string(list1), "CVE-2026-90009", "CVE-2026-80009"))
	check("first run", nil, 5, []string{"the first run", "acme-premium", "vlucas/phpdotenv"}, nil)
	next()
	check("nothing new", nil, 0, nil, nil)
	next()

	writeFile(t, exploited, string(list1))
	check("now exploited", nil, 5, []string{"compared with 2026-01-01", "CVE-2026-90009"}, []string{"acme-premium"})
	next()
	check("the day after", nil, 0, nil, nil)
	next()

	writeFile(t, filepath.Join(shop, "web", "app", "plugins", "acme-premium", "acme-premium.php"), "<?php\n/*\nPlugin Name: Acme\nVersion: 3.1.0\n*/\n")
	check("new finding", nil, 5, []string{"shop", "acme-premium"}, []string{"NOT CHECKED", "vlucas/phpdotenv"})
	check("another level", []string{"ALERT_ON=exploited"}, 0, nil, nil)
	next()

	// An accepted finding is silent until its acceptance ends.
	accepted := filepath.Join(base, "accepted.json")
	entry := func(expires time.Time) {
		t.Helper()
		writeFile(t, accepted, `{"format":"fleetrune-accepted","version":"1.0","accepted":[{"advisory_id":"00000000-0000-4000-8000-000000000011","component_type":"plugin","slug":"acme-premium","reason":"Patched.","expires":"`+expires.Format("2006-01-02")+`"}]}`)
	}
	entry(time.Now().AddDate(0, 1, 0))
	check("accepted", nil, 0, nil, nil)
	next()
	entry(time.Now().AddDate(0, 0, -2))
	check("acceptance ended", nil, 5, []string{"acme-premium"}, nil)
	next()
	check("ended the day before", nil, 0, nil, nil)
	next()

	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"-moved\n")
	check("site gone", nil, 4, []string{"NOT CHECKED:", "shop: the scan directory does not exist"}, []string{"acme-premium"})
	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"\n")
	check("site back", nil, 0, nil, nil)
	next()

	sampleData(t, filepath.Join(base, "data"), 9*24*time.Hour)
	check("old data", nil, 3, []string{"THE VULNERABILITY DATA IS OLD", "advisory dataset is older than the allowed age"}, []string{"acme-premium"})
	writeFile(t, accepted, "{")
	check("broken accepted file", nil, 2, []string{"the check could not run", "accepted file"}, nil)
}
