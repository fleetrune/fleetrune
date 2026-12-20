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

func TestReportEntryFiles(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/standard", "--advisories=" + sample, "--releases=" + releaseSample}
	js := runCmd(append(args, "--format=json")...)
	if js.code != exitPartial || strings.Count(js.stdout, `"advisory_id": "00000000-0000-4000-8000-000000000010"`) != 2 {
		t.Fatal(js)
	}
	saved := writeFile(t, "shop.json", js.stdout)
	for _, format := range []string{"text", "markdown"} {
		for _, command := range [][]string{args, {"report", saved}} {
			out := runCmd(append(command, "--format="+format)...)
			has(t, format, out.stdout, "5 possible known vulnerabilities in 4 components: 1 critical, 1 high, 2 medium, 1 low", "1 advisory, highest high", "2 plugin files",
				"6.7.2 clears the known findings", "2.0.1 clears the known findings", "second plugin file of agency-tools (compared above)", "not compared separately",
				"00000000-0000-4000-8000-000000000013", "≤ 2.4.0", "fixed in 2.4.1")
			if strings.Contains(out.stdout, "extra plugin entry") {
				t.Error("extra origin warning")
			}
		}
	}
}

func TestUncheckedDetails(t *testing.T) {
	scanSupported(t)
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--format=json")
	has(t, "unchecked", r.stdout, `"schema_version": "1.2"`, `"details": [`, `"advisory_id": "00000000-0000-4000-8000-000000000013"`, `"fixed_versions": [ "2.4.1" ]`)
	for old, bad := range map[string]string{`"to": "2.4.0"`: `"to": "secret"`, `"2.4.1"`: `"bad version"`, `"details": [`: `"details": [null,`, `"severity": "medium"`: `"severity": "urgent"`} {
		doc := strings.Replace(r.stdout, old, bad, 1)
		if doc == r.stdout || runCmd("validate", writeFile(t, "bad.json", doc)).code != exitFatal {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestFindingsBySite(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	for _, label := range []string{"shop", "blog", "news"} {
		args := []string{"scan", sites + "/standard", "--label=" + label, "--format=json", "--advisories=" + sample}
		if label == "shop" {
			args = append(args, "--exploited=../../testdata/advisories/sample-exploited.json")
		}
		r := runCmd(args...)
		if r.code != exitPartial {
			t.Fatal(r)
		}
		if err := os.WriteFile(filepath.Join(dir, label+".json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"text", "markdown", "json", "csv"} {
		args := []string{"fleet", "findings", dir, "--by=site", "--format=" + format}
		r := runCmd(args...)
		if r.code != exitOK {
			t.Fatal(r)
		}
		has(t, format, r.stdout, "2.0.1", "6.7.2", "agency-tools")
		switch format {
		case "json":
			has(t, format, r.stdout, `"by_site": [`, `"components": [`, `"update": "2.0.1"`, `"advisories": 1`)
		case "csv":
			has(t, format, r.stdout, ",site_severity,site_exploited,update,attribution")
		}
		if !(strings.Index(r.stdout, "shop") < strings.Index(r.stdout, "blog") && strings.Index(r.stdout, "blog") < strings.Index(r.stdout, "news")) {
			t.Errorf("site order: %s", r.stdout)
		}
		for _, id := range []string{"CVE-2026-90010", "00000000-0000-4000-8000-000000000010"} {
			f := runCmd(append(args, "--advisory="+id)...)
			if f.code != exitOK || strings.Contains(f.stdout, "agency-base") || strings.Contains(f.stdout, "acme-premium") {
				t.Fatal(f)
			}
			has(t, format, f.stdout, "shop", "blog", "news", "agency-tools", "2.0.1")
		}
	}
	for _, format := range []string{"text", "markdown"} {
		r := runCmd("fleet", "findings", dir, "--advisory=none", "--format="+format)
		has(t, format, r.stdout, "No open vulnerability matches this advisory", "15 other open findings")
	}
	if r := runCmd("fleet", "findings", dir, "--advisory=none", "--fail-on=critical"); r.code != exitThreshold || strings.Contains(r.stdout, "acme-premium") {
		t.Error(r)
	}
	for _, bad := range []string{"--by=", "--by=slug", "--advisory=", "--advisory=a b"} {
		if r := runCmd("fleet", "findings", dir, bad); r.code != exitUsage {
			t.Error(bad, r)
		}
	}
}

func TestBriefHelpTerminal(t *testing.T) {
	has(t, "brief", runCmd("help", "brief").stdout, "--names-for", "--names-from", "client names", "terminal")
}

func TestFindingsWorkList(t *testing.T) {
	scanSupported(t)
	raw := runCmd("scan", sites+"/standard", "--advisories="+sample, "--format=json", "--label=shop")
	path := writeFile(t, "shop.json", raw.stdout)
	for _, format := range []string{"text", "markdown"} {
		for _, by := range [][]string{nil, {"--by=site"}} {
			args := []string{"fleet", "findings", path, "--format=" + format, "--work-list", "--fail-on=critical", "--min-severity=high"}
			r := runCmd(append(args, by...)...)
			if r.code != exitThreshold || !strings.Contains(r.stdout, "Update agency-tools") || !strings.Contains(r.stdout, "shop") || strings.Contains(r.stdout, "Missing Authorization") || strings.Contains(r.stdout, "Update WordPress") {
				t.Error(r)
			}
		}
	}
	for _, format := range []string{"csv", "json"} {
		if r := runCmd("fleet", "findings", path, "--format="+format, "--work-list"); r.code != exitUsage {
			t.Error(r)
		}
	}
}

func TestUnconfirmedWork(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/bedrock", "--include-composer", "--advisories=" + packageData, "--advisories=" + sample, "--fail-on=critical"}
	js := runCmd(append(args, "--format=json")...)
	if js.code != exitPartial {
		t.Fatal(js.stderr)
	}
	saved := writeFile(t, "shop.json", js.stdout)
	for _, format := range []string{"text", "markdown"} {
		for _, cmd := range [][]string{args, {"report", saved}, {"fleet", "findings", saved, "--work-list"}, {"fleet", "findings", saved, "--by=site"}} {
			r := runCmd(append(cmd, "--format="+format)...)
			s := strings.Join(strings.Fields(strings.ReplaceAll(r.stdout, "\\", "")), " ")
			i := strings.Index(s, "Check by hand")
			if !strings.Contains(s, "3 possible known vulnerabilities") || !strings.Contains(s, "1 unconfirmed advisory") ||
				i < 0 || i > strings.Index(s, "Update ") || !strings.Contains(s[i:], "acme/private-toolkit dev-main") || !strings.Contains(s[i:], "unconfirmed, critical") {
				t.Errorf("%v %s: %.650s %s", cmd, format, s, r.stderr)
			}
		}
	}
	r := runCmd("fleet", "findings", saved, "--min-severity=critical", "--work-list")
	if !strings.Contains(r.stdout, "Check by hand") || strings.Contains(r.stdout, "No work listed") {
		t.Error(r.stdout)
	}
	if r := runCmd("fleet", "findings", saved, "--by=site", "--format=json"); strings.Contains(r.stdout, "Check by hand") {
		t.Error("items to check by hand in JSON work list")
	}
}
