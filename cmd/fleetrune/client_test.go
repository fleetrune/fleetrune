package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkClient(t *testing.T, r result, want ...string) {
	t.Helper()
	if r.code != 0 {
		t.Fatal(r)
	}
	for _, s := range want {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("missing %q in %s", s, r.stdout)
		}
	}
	for _, s := range []string{"activation list", "did not match", "share a name", "feed", "slug", "cvss", "rematch", "partial", "inventory", "schema", "[cve-", "[wf-", "fleetrune ", "--all", "--accepted", "not listed", "unchecked", "used different advisory data", "osv-packagist", "(composer", "must-use plugin", "check with the publisher", "<script>", "[link](", "@team"} {
		if strings.Contains(strings.ToLower(r.stdout), s) {
			t.Errorf("found %q in %s", s, r.stdout)
		}
	}
}

func TestClientMonthly(t *testing.T) {
	before, after := fleetDir+"/gallery-before.json", fleetDir+"/gallery-after.json"
	args := []string{"fleet", "diff", before, after, "--format=markdown", "--audience=client", "--client-name=Gallery *north*", "--agency-name=<script> @team"}
	checkClient(t, runCmd(args...), `Gallery \*north\*`, `\<script\>`, "2026-11-15", "2026-12-15", "2026-12-14", "1 fixed", "3 open", "3 updates made", "Data date", "Updates made", "6.6.2", "6.7.1", "downgrade", "Fixed findings", "Unrestricted File Upload](<", "wf-cf7-0001", "Open findings", "wf-redir-0001", "wf-woo-0001", "Updates available", "What was checked", "synthetic test attribution")
	if r := runCmd(args[:5]...); !strings.Contains(r.stdout, "used different advisory data") {
		t.Fatal(r)
	}
	for i, path := range []string{before, after} {
		dir := t.TempDir()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, label := range []string{"shop", "gallery"} {
			if err := os.WriteFile(filepath.Join(dir, label+".json"), []byte(strings.Replace(string(data), `"gallery"`, `"`+label+`"`, 1)), 0600); err != nil {
				t.Fatal(err)
			}
		}
		args[i+2] = dir
	}
	r := runCmd(args...)
	checkClient(t, r, "## gallery", "## shop")
	if strings.Count(r.stdout, "wf-redir-0001") < 2 || strings.Count(r.stdout, "synthetic test attribution") != 1 {
		t.Fatal(r)
	}
}

func TestClientUpdatesAndReport(t *testing.T) {
	scanSupported(t)
	f := writeFile(t, "review.json", `{"format":"fleetrune-accepted","version":"1.0","accepted":[{
		"advisory_id":"00000000-0000-4000-8000-000000000010","component_type":"plugin","slug":"agency-tools",
		"reason":"Form disabled. [link](https://example.org)","expires":"2026-12-31"}]}`)
	r := runCmd("scan", sites+"/standard", "--label=shop", "--advisories="+sample, "--releases="+releaseSample, "--accepted="+f, "--format=json")
	if r.code != 1 {
		t.Fatal(r)
	}
	path := writeFile(t, "shop.json", r.stdout)
	flags := []string{path, "--format=markdown", "--audience=client"}
	for _, all := range []bool{false, true} {
		args := append([]string{"fleet", "updates"}, flags...)
		if all {
			args = append(args, "--all")
		}
		checkClient(t, runCmd(args...), "Updates available", "6.9", "shop", "2026-12-15")
	}
	args := append([]string{"report"}, flags...)
	checkClient(t, runCmd(args...), "Open findings", "Accepted findings", "Form disabled.", "2026-12-31", "Updates available", "6.9", "What was checked")
	later := runAt(at("2027-01-01", "00:00:00"), nil, false, args...)
	checkClient(t, later, "expired", "2026-12-31")
	if strings.Contains(later.stdout, "Form disabled.") {
		t.Fatal(later)
	}
}

func TestClientFlags(t *testing.T) {
	p := fleetDir + "/gallery-after.json"
	for _, args := range [][]string{
		{"fleet", "updates", p, "--audience=client", "--format=json"},
		{"fleet", "diff", p, p, "--format=markdown", "--audience=client", "--new-only"},
		{"report", p, "--format=markdown", "--client-name=test"},
		{"report", p, "--format=markdown", "--audience=client", "--agency-name=two\nlines"},
		{"report", p, "--format=markdown", "--audience=other"},
	} {
		if r := runCmd(args...); r.code != 2 || r.stdout != "" {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestClientMonthlyScope(t *testing.T) {
	before, after := fleetDir+"/gallery-before.json", fleetDir+"/gallery-after.json"
	for _, pair := range [][2]string{{after, before}, {before, fleetDir + "/missing.json"}} {
		r := runCmd("fleet", "diff", pair[0], pair[1], "--audience=client")
		if r.code != exitFatal || r.stdout != "" {
			t.Fatal(r)
		}
	}
}

func TestClientRematch(t *testing.T) {
	old := storedScan(t, at("2026-12-23", "10:00:00"), sites+"/standard", "--label=shop", "--advisories="+sample)
	now := at("2026-12-24", "10:00:00")
	r := runAt(now, nil, false, "rematch", old, "--advisories="+sample, "--format=json")
	if r.code != exitPartial {
		t.Fatal(r)
	}
	next := writeFile(t, "shop.json", r.stdout)
	agency := runAt(now, nil, false, "report", next, "--format=markdown")
	has(t, "agency report", agency.stdout, "Check by hand", "cache-control", "00000000-0000-4000-8000-000000000013")
	for _, args := range [][]string{
		{"report", next, "--audience=client"},
		{"fleet", "diff", old, next, "--audience=client"},
	} {
		r := runAt(now, nil, false, args...)
		checkClient(t, r, "2026-12-23", "checked again on 2026-12-24", "may be out of date", "1 item to check by hand")
		if strings.Contains(r.stdout, "fetch --source") || strings.Contains(r.stdout, "PARTIAL SCAN") || strings.Contains(r.stdout, "Check by hand") || strings.Contains(r.stdout, "00000000-0000-4000-8000-000000000013") {
			t.Fatal(r.stdout)
		}
	}
}
