package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

// siteOf is the standard fixture with another WordPress version.
func siteOf(t *testing.T, version string) string {
	t.Helper()
	scanSupported(t)
	dir := filepath.Join(t.TempDir(), "site")
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	v := filepath.Join(dir, "wp-includes", "version.php")
	b, err := os.ReadFile(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v, []byte(strings.Replace(string(b), "'6.7.1'", "'"+version+"'", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// oldSite is the standard fixture with WordPress 6.4.2, and a dataset in which
// every finding of 6.4.2 is fixed in 6.7.1 at the highest, while another record,
// which does not match 6.4.2, covers 6.7.1 and is known to be exploited.
func oldSite(t *testing.T, more ...string) (dir, data, exploited string) {
	t.Helper()
	dir = siteOf(t, "6.4.2")
	recs := append([]string{
		coreRecord("old-a", "CVE-2026-70001", "high", "", "6.4.3", `"6.4.3"`),
		coreRecord("old-b", "CVE-2026-70002", "medium", "", "6.7.1", `"6.7.1"`),
		coreRecord("new-c", "CVE-2026-70003", "critical", "6.5", "6.7.2", `"6.7.2"`),
	}, more...)
	data = dataset(t, recs...)
	exploited = writeFile(t, "exploited.json", `{"format":"fleetrune-exploited","version":"1.0","source":"cisa-kev","released_at":"2026-12-14T15:00:00Z","fetched_at":"2026-12-15T00:00:00Z","entries":[{"cve":"CVE-2026-70003","date_added":"2026-12-01","ransomware":false}]}`)
	return dir, data, exploited
}

func dataset(t *testing.T, recs ...string) string {
	t.Helper()
	return writeFile(t, "data.json", `{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[`+strings.Join(recs, ",")+`]}`)
}

// coreRecord covers WordPress from up to, but not including, to.
func coreRecord(id, cve, severity, from, to, fixes string) string {
	inclusive := "true"
	if from == "" {
		inclusive = "false"
	}
	return `{"id":"` + id + `","type":"core","slug":"wordpress","title":"` + id + `","cve":"` + cve + `","cvss":null,"severity":"` + severity +
		`","affected":[{"from":"` + from + `","from_inclusive":` + inclusive + `,"to":"` + to + `","to_inclusive":false}],"fixed_versions":[` + fixes + `],"reference":""}`
}

// tableRow returns the row of WordPress core in a table of a report.
func tableRow(t *testing.T, out string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "WordPress core  ") || strings.HasPrefix(l, "| WordPress core |") {
			return flatten(l)
		}
	}
	t.Fatalf("no row for WordPress core:\n%s", out)
	return ""
}

// TestUpdateTargetIsNotVulnerable: no output names a version as the one to
// update to when the dataset lists that version as affected.
func TestUpdateTargetIsNotVulnerable(t *testing.T) {
	dir, data, exploited := oldSite(t)
	for _, format := range []string{"text", "markdown"} {
		for _, extra := range [][]string{nil, {"--exploited=" + exploited}} {
			r := runCmd(append([]string{"scan", dir, "--advisories=" + data, "--format=" + format}, extra...)...)
			if row := tableRow(t, r.stdout); !strings.HasSuffix(strings.TrimSuffix(row, " |"), " 6.7.2, not 6.7.1") {
				t.Errorf("%s %v: %s", format, extra, row)
			}
			if !strings.Contains(flatten(r.stdout), "but the data also lists it as affected by a known vulnerability") {
				t.Errorf("%s: the row is not explained:\n%s", format, r.stdout)
			}
		}
	}

	js := runCmd("scan", dir, "--label=old", "--advisories="+data, "--exploited="+exploited, "--format=json").stdout
	var inv struct {
		Version  string `json:"schema_version"`
		Findings []struct {
			ID     string  `json:"advisory_id"`
			To     *string `json:"update_to"`
			Advice *struct {
				Version   string  `json:"version"`
				InsteadOf *string `json:"instead_of"`
				State     string  `json:"state"`
			} `json:"update_advice"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(js), &inv); err != nil || len(inv.Findings) != 2 || inv.Version != "1.2" {
		t.Fatalf("%v, %d findings, format %s", err, len(inv.Findings), inv.Version)
	}
	for _, f := range inv.Findings {
		if f.To != nil {
			t.Errorf("json: update_to of %s is %s", f.ID, *f.To)
		}
		if a := f.Advice; a == nil || a.Version != "6.7.2" || a.InsteadOf == nil || *a.InsteadOf != "6.7.1" || a.State != "clean" {
			t.Errorf("json: update_advice of %s is %+v", f.ID, a)
		}
	}

	// What is saved says what the scan said.
	p := writeFile(t, "new.json", js)
	if r := runCmd("validate", p); r.code != exitOK {
		t.Errorf("%+v", r)
	}
	checkAdvised(t, p, "6.7.2, not 6.7.1", `The version after "not" fixes a finding here`)
	has(t, "findings", runCmd("fleet", "findings", p).stdout, "update to 6.7.2, which also clears its other findings that have a fix; not to 6.7.1, which has a known vulnerability itself")
	has(t, "findings, markdown", strings.ReplaceAll(runCmd("fleet", "findings", p, "--format=markdown").stdout, `\`, ""), "| 6.7.1 | 6.7.2, not 6.7.1 |")
	for _, view := range []string{"summary", "findings"} {
		if out := runCmd("fleet", view, p, "--format=json").stdout; !strings.Contains(out, `"update_to": "6.7.2"`) && !strings.Contains(out, `"version": "6.7.2"`) {
			t.Errorf("fleet %s, json: %s", view, out)
		}
	}

	// A file of format 1.1, as FleetRune 0.3 wrote it, knows only that 6.7.1 is
	// not certain.
	v11 := strings.Replace(withoutAdvice.ReplaceAllString(js, ""), `"schema_version": "1.2"`, `"schema_version": "1.1"`, 1)
	v11 = strings.Replace(v11, "\n  \"composer_development_left_out\": false,", "", 1)
	v11 = strings.Replace(v11, `  "mismatched_checksum_version": null,
  "core_checksums": null,
`, "", 1)
	v11 = strings.Replace(v11, `,
    {
      "id": "core_checksums",
      "status": "skipped",
      "reason": "not_enabled",
      "skipped": []
    }`, "", 1)
	if strings.Contains(v11, "update_advice") || strings.Contains(v11, "core_checksums") || strings.Contains(v11, "composer_development_left_out") {
		t.Fatalf("not the file this test needs:\n%s", v11)
	}
	checkSaved(t, writeFile(t, "old.json", v11))

	// FleetRune 0.2.0 saved it as certain. That is not repeated.
	old := strings.Replace(strings.ReplaceAll(v11, `"update_to": null`, `"update_to": "6.7.1"`), `"scanner_version": "`+buildinfo.Version+`"`, `"scanner_version": "0.2.0"`, 1)
	p = writeFile(t, "v020.json", old)
	if strings.Count(old, `"update_to": "6.7.1"`) != 2 || !strings.Contains(old, `"0.2.0"`) {
		t.Fatalf("not the file this test needs:\n%s", old)
	}
	if r := runCmd("validate", p); r.code != exitOK {
		t.Errorf("%+v", r)
	}
	checkSaved(t, p)
}

// withoutAdvice matches update_advice and its value in an inventory.
var withoutAdvice = regexp.MustCompile(`(?s)\n\s*"update_advice": (null|\{.*?\}),`)

// checkAdvised: report and fleet summary of a saved inventory say in the row of
// WordPress core what the scan said, and explain it. The summary can add a note
// in brackets.
func checkAdvised(t *testing.T, p, cell, note string) {
	t.Helper()
	for _, args := range [][]string{{"report", p}, {"report", p, "--format=markdown"}, {"fleet", "summary", p}, {"fleet", "summary", p, "--format=markdown"}} {
		r := runCmd(args...)
		if row := strings.ReplaceAll(strings.TrimSuffix(tableRow(t, r.stdout), " |"), `\`, ""); !strings.Contains(row, " "+cell) {
			t.Errorf("%v: %s, want %s", args, row, cell)
		}
		if !strings.Contains(flatten(strings.ReplaceAll(r.stdout, `\`, "")), note) {
			t.Errorf("%v: the note does not say %q:\n%s", args, note, r.stdout)
		}
	}
}

// always is like CVE-2017-14990: it covers every version and nobody has a fix.
var always = coreRecord("always", "CVE-2017-14990", "medium", "", "", "")

// TestUpdateTargetWithoutCleanVersion: the report says why there is none.
func TestUpdateTargetWithoutCleanVersion(t *testing.T) {
	for name, c := range map[string]struct {
		more      []string
		row, note string
	}{
		"a finding fixed on an older branch only": {[]string{coreRecord("branch", "CVE-2026-70005", "low", "", "", `"6.3.9"`)}, " 1 at least 6.7.2, not 6.7.1", "but one without a fix covers it as well"},
		"no fix, and not yet a finding":           {[]string{always, coreRecord("new-d", "CVE-2026-70004", "high", "6.6", "", "")}, " 1 later than 6.7.1", "look for a newer one"},
	} {
		dir, data, exploited := oldSite(t, c.more...)
		for _, format := range []string{"text", "markdown"} {
			r := runCmd("scan", dir, "--advisories="+data, "--format="+format)
			if row := strings.ReplaceAll(strings.TrimSuffix(tableRow(t, r.stdout), " |"), "| ", ""); !strings.HasSuffix(row, c.row) || !strings.Contains(flatten(r.stdout), c.note) {
				t.Errorf("%s, %s: %s\n%s", name, format, row, r.stdout)
			}
		}
		// Saved, it says the same.
		p := writeFile(t, "saved.json", runCmd("scan", dir, "--label=old", "--advisories="+data, "--exploited="+exploited, "--format=json").stdout)
		cell := strings.TrimPrefix(c.row, " 1 ")
		checkAdvised(t, p, cell, c.note)
		has(t, name+": findings", runCmd("fleet", "findings", p).stdout, map[bool]string{true: "update to a version " + cell, false: "update to " + cell}[strings.HasPrefix(cell, "later")])
	}
}

// TestUpdateTargetBesideUnfixed: a finding that no version fixes, which every WordPress
// site has, does not take the answer away. Each view says that it remains.
func TestUpdateTargetBesideUnfixed(t *testing.T) {
	dir, data, _ := oldSite(t, always)
	if row := tableRow(t, runCmd("scan", dir, "--advisories="+data).stdout); !strings.HasSuffix(row, " 1 6.7.2, not 6.7.1") {
		t.Errorf("text: %s", row)
	}

	// Without the record that covers 6.7.1 the highest fix is the answer, and saved.
	data = writeFile(t, "data.json", `{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[`+
		strings.Join([]string{always, coreRecord("old-a", "CVE-2026-70001", "high", "", "6.4.3", `"6.4.3"`), coreRecord("old-b", "CVE-2026-70002", "medium", "", "6.7.1", `"6.7.1"`)}, ",")+`]}`)
	ext := []string{"scan", dir, "--label=old", "--advisories=" + data, "--exploited=../../testdata/advisories/sample-exploited.json"}
	js := runCmd(append(ext, "--format=json")...).stdout
	if strings.Count(js, `"update_to": "6.7.1"`) != 2 || strings.Count(js, `"update_to": null`) != 1 {
		t.Errorf("json:\n%s", js)
	}
	p := writeFile(t, "old.json", js)
	for _, c := range []struct {
		args []string
		row  string
	}{
		{ext, "0 1 2 0 1 6.7.1"},
		{append(ext[:len(ext):len(ext)], "--format=markdown"), "| 1 | 6.7.1 |"},
		{[]string{"report", p}, "0 1 2 0 1 6.7.1"},
		{[]string{"report", p, "--format=markdown"}, "| 1 | 6.7.1 |"},
		{[]string{"fleet", "summary", p}, "6.7.1 (some unfixed)"},
		{[]string{"fleet", "summary", p, "--format=markdown"}, "6.7.1 (some unfixed) |"},
	} {
		out := runCmd(c.args...).stdout
		if row := tableRow(t, out); !strings.HasSuffix(strings.ReplaceAll(row, `\`, ""), c.row) || strings.Contains(out, "at least\"") {
			t.Errorf("%v: %s", c.args, row)
		}
	}
	has(t, "findings", runCmd("fleet", "findings", p, "--min-severity=high").stdout, "update to 6.7.1, which also clears its other findings that have a fix; 1 without a fix remains")
	has(t, "findings, markdown", strings.ReplaceAll(runCmd("fleet", "findings", p, "--min-severity=high", "--format=markdown").stdout, `\`, ""), "| 6.4.3 | 6.7.1 (1 unfixed) |")
}

// checkSaved: the views of a saved inventory name 6.7.1 as a lower limit only.
func checkSaved(t *testing.T, p string) {
	t.Helper()
	for _, args := range [][]string{{"report", p}, {"report", p, "--format=markdown"}, {"fleet", "summary", p}, {"fleet", "summary", p, "--format=markdown"}} {
		r := runCmd(args...)
		if row := tableRow(t, r.stdout); !strings.Contains(row, " at least 6.7.1") {
			t.Errorf("%v: %s", args, row)
		}
		if !strings.Contains(flatten(strings.ReplaceAll(r.stdout, `\`, "")), "may still have a known vulnerability") {
			t.Errorf("%v: the note does not say what \"at least\" means:\n%s", args, r.stdout)
		}
	}
	for _, args := range [][]string{{"fleet", "findings", p}, {"fleet", "findings", p, "--format=markdown"}} {
		if out := flatten(runCmd(args...).stdout); strings.Count(out, "at least 6.7.1") == 0 || strings.Contains(out, "update to 6.7.1") || strings.Contains(out, "| 6.7.1 | 6.7.1 |") {
			t.Errorf("%v: %s", args, out)
		}
	}
	for _, view := range []string{"summary", "findings"} {
		if out := runCmd("fleet", view, p, "--format=json").stdout; strings.Contains(out, `"update_to": "`) {
			t.Errorf("fleet %s, json: %s", view, out)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(runCmd("fleet", "findings", p, "--format=csv").stdout)).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("csv: %v, %d rows", err, len(rows))
	}
	for i, name := range rows[0] {
		if name == "update_to" && rows[1][i] != "" {
			t.Errorf("csv: update_to %s", rows[1][i])
		}
	}
}

// TestUpdateTargetWithAcceptedHighest: when an accepted finding has the highest
// fix, the version that the scan checked is about all findings, also the
// accepted one. The table is about the open ones, so scan says "at least" and
// their highest fix, and every view of the saved file says the same.
func TestUpdateTargetWithAcceptedHighest(t *testing.T) {
	expires := clocktest.Now().AddDate(0, 6, 0).Format(time.DateOnly)
	accepted := writeFile(t, "accepted.json", `{"format":"fleetrune-accepted","version":"1.0","accepted":[{"advisory_id":"old-b","component_type":"core","slug":"wordpress","reason":"Reviewed.","expires":"`+expires+`"}]}`)
	for name, c := range map[string]struct {
		recs   []string
		format string // of the saved file
	}{
		// update_advice says 6.7.2, not 6.7.1, about both findings.
		"a later version is clean": {[]string{
			coreRecord("old-a", "CVE-2026-70001", "high", "", "6.4.3", `"6.4.3"`),
			coreRecord("old-b", "CVE-2026-70002", "medium", "", "6.7.1", `"6.7.1"`),
			coreRecord("new-c", "CVE-2026-70003", "critical", "6.5", "6.7.2", `"6.7.2"`),
		}, "1.2"},
		// update_to says 6.7.1, about both findings.
		"the highest fix is clean": {[]string{
			coreRecord("old-a", "CVE-2026-70001", "high", "", "6.4.3", `"6.4.3"`),
			coreRecord("old-b", "CVE-2026-70002", "medium", "", "6.7.1", `"6.7.1"`),
		}, "1.1"},
	} {
		dir, data := siteOf(t, "6.4.2"), dataset(t, c.recs...)
		args := []string{"scan", dir, "--advisories=" + data, "--accepted=" + accepted}
		cell := strings.TrimPrefix(tableRow(t, runCmd(args...).stdout), "WordPress core 6.4.2 0 1 0 0 0 ")
		if cell != "at least 6.4.3" {
			t.Fatalf("%s: scan says %q", name, cell)
		}
		js := runCmd(append(args, "--format=json")...).stdout
		if !strings.Contains(js, `"schema_version": "`+c.format+`"`) {
			t.Fatalf("%s: not format %s:\n%s", name, c.format, js)
		}
		p := writeFile(t, "saved.json", js)
		checkAdvised(t, p, cell, "may still have a known vulnerability")
		for _, args := range [][]string{{"fleet", "findings", p}, {"fleet", "findings", p, "--format=markdown"}} {
			// The accepted finding comes last. Its own update is about all findings.
			out := runCmd(args...).stdout
			if i := strings.Index(strings.ToLower(out), "accepted "); i >= 0 {
				out = out[:i]
			}
			if out = flatten(out); strings.Contains(out, "update to 6.7") || strings.Contains(out, "| 6.7.") || !strings.Contains(out, "6.4.3") {
				t.Errorf("%s, %v: %s", name, args, out)
			}
		}
		if out := runCmd("fleet", "summary", p, "--format=json").stdout; strings.Contains(out, `"update_to": "`) {
			t.Errorf("%s: fleet summary, json: %s", name, out)
		}
	}
}
