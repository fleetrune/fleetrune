package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/report"
)

const localData = "../../testdata/advisories/sample-local.json"

func TestSeveralWordPressDatasets(t *testing.T) {
	scanSupported(t)
	file := acceptedFile(t, entry("LOCAL-1", "core", "wordpress", "2027-01-31", ""))
	flags := []string{"--advisories=" + wordpress, "--advisories=" + localData, "--accepted=" + file}
	scan := func(more ...string) result {
		return runCmd(append(append([]string{"scan", sites + "/standard"}, flags...), more...)...)
	}
	r := scan("--format=json", "--plugin-coverage")
	if r.code != exitPartial {
		t.Fatal(r.stderr)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil {
		t.Fatal(err)
	}
	ds := report.Datasets(inv)
	if inv.SchemaVersion != "1.4" || len(ds) != 2 || ds[0].Stale || !ds[1].Stale || ds[1].Source != "local" || !strings.Contains(r.stderr, "local") {
		t.Fatalf("datasets %+v, %s", ds, r.stderr)
	}
	if len(inv.Findings) != 7 || strings.Contains(strings.Join(inv.PluginCoverage.Plugins, ","), "akismet") {
		t.Fatal(r.stdout)
	}
	var merged bool
	for _, f := range inv.Findings {
		switch f.Slug {
		case "wordpress":
			if deref(f.CVE) != "CVE-2026-90009" {
				continue
			}
			merged = true
			if len(f.AlsoReported) != 1 || f.AlsoReported[0].AdvisoryID != "LOCAL-1" || f.Source != ds[0].Source || f.Accepted == nil || f.Severity != "critical" || deref(f.SeveritySource) != "local" {
				t.Fatalf("merged core: %+v", f)
			}
		case "akismet":
			if f.Source != "local" || len(f.AlsoReported) != 0 {
				t.Fatal(f)
			}
		case "agency-tools":
			if len(f.AlsoReported) != 1 || f.AlsoReported[0].ComposerGroup != nil {
				t.Fatal(f)
			}
		}
	}
	if !merged {
		t.Fatal("missing core finding")
	}
	for _, format := range []string{"text", "markdown"} {
		out := scan("--format=" + format).stdout
		if strings.Count(out, "Local notices.") != 1 || !strings.Contains(out, "LOCAL-1") || strings.Contains(out, "Update it with Composer") || !strings.Contains(out, "2026-12-01") {
			t.Errorf("%s: %s", format, out)
		}
	}
	for _, bad := range []string{
		strings.Replace(r.stdout, `"1.4"`, `"1.3"`, 1),
		strings.Replace(r.stdout, `"source": "local"`, `"source": "wordfence"`, 1),
		strings.Replace(r.stdout, "2026-12-01", "2030-12-01", 1),
		strings.Replace(r.stdout, `"additional_advisories": [`, `"additional_advisories": [null,`, 1),
	} {
		if _, err := report.Decode(strings.NewReader(bad)); err == nil {
			t.Error("accepted invalid metadata")
		}
	}
}

func TestRematchSeveralDatasets(t *testing.T) {
	old := storedScan(t, bedrockNow, sites+"/bedrock", "--include-composer")
	args := []string{"rematch", old, "--format=json", "--advisories=" + wordpress, "--advisories=" + localData}
	// With no earlier WordPress check only the first file applies by default.
	first := rematchJSON(t, runCmd(args...), exitOK)
	if first.Advisories.Source != "wordfence" || len(first.AdditionalAdvisories) != 0 {
		t.Fatal("added an extra source to a first comparison")
	}
	r := runCmd(append(args, "--replace-advisories", "--composer-advisories="+packageData)...)
	if r.code != exitPartial {
		t.Fatal(r.stderr)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || len(report.Datasets(inv)) != 3 || !inv.Rematched {
		t.Fatalf("%v: %s", err, r.stdout)
	}
	saved := writeFile(t, "again.json", r.stdout)
	rematchJSON(t, runCmd("rematch", saved, "--replace-advisories", "--advisories="+wordpress, "--format=json"), exitOK)
	for _, arg := range []string{"--advisories=missing.json", "--composer-advisories=missing.json", "--advisories=" + packageData} {
		r := runCmd(append(args, arg)...)
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, strings.Split(arg, "=")[0]) || strings.Contains(arg, "missing") && !strings.Contains(r.stderr, "missing.json") {
			t.Errorf("%s: %+v", arg, r)
		}
	}
}

func TestScanAllSiteDatasets(t *testing.T) {
	scanSupported(t)
	out := filepath.Join(t.TempDir(), "out")
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\t--advisories="+wordpress+" --advisories="+localData+"\ntwo\t"+sites+"/bedrock\n")
	r := runCmd("scan-all", "--out="+out, "--sites-file="+list, "--max-advisory-age=30d")
	if r.code != exitOK || !strings.Contains(r.stdout, "local") || !strings.Contains(r.stdout, "2026-12-01") {
		t.Fatalf("%+v", r)
	}
	for _, name := range []string{"one", "two"} {
		b, err := os.ReadFile(filepath.Join(out, name+".json"))
		if err != nil || strings.Contains(string(b), "additional_advisories") != (name == "one") {
			t.Errorf("%s: %v, %s", name, err, b)
		}
	}
}

func TestScanAllSiteDatasetsWithReview(t *testing.T) {
	scanSupported(t)
	const mark = "--composer-unversioned=acme/private-toolkit@"
	out := filepath.Join(t.TempDir(), "out")
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\t--advisories="+wordpress+" --advisories="+localData+
		" --advisories="+packageData+" "+mark+"2026-12-15\n")
	r := runAt(bedrockNow, nil, false, "scan-all", "--out="+out, "--sites-file="+list, "--include-composer", mark+"2026-12-14", "--max-advisory-age=30d")
	if r.code != exitOK || strings.Contains(r.stderr, "expired") {
		t.Fatal(r.code, r.stderr)
	}
	data, err := os.ReadFile(filepath.Join(out, "one.json"))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := report.Decode(bytes.NewReader(data))
	if err != nil || inv.SchemaVersion != "1.4" || len(inv.AdditionalAdvisories) != 1 || inv.AdditionalAdvisories[0].Source != "local" ||
		!inv.HasBranchReview() || inv.ComposerAdvisories.Undetermined[0].Until != "2026-12-15" {
		t.Fatal(err, string(data))
	}
}

func TestFleetSeveralDatasets(t *testing.T) {
	scanSupported(t)
	first := storedScan(t, bedrockNow, sites+"/bedrock", "--label=shop", "--advisories="+wordpress, "--advisories="+localData)
	last := storedScan(t, bedrockNow.Add(time.Hour), sites+"/bedrock", "--label=shop", "--advisories="+wordpress)
	for _, view := range []string{"summary", "findings"} {
		r := runCmd("fleet", view, first)
		if !strings.Contains(r.stdout, "Local notices.") || view == "summary" && !strings.Contains(r.stdout, "2026-12-01") {
			t.Errorf("%s: %s", view, r.stdout)
		}
	}
	r := runCmd("fleet", "diff", first, last, "--format=json")
	if !strings.Contains(r.stdout, `"findings_resolved": []`) || !strings.Contains(r.stdout, "LOCAL-2") {
		t.Errorf("dropped dataset: %s", r.stdout)
	}
}

func TestSeveralDatasetNotices(t *testing.T) {
	scanSupported(t)
	file := func(source string) string {
		return writeFile(t, source+".json", `{"format":"fleetrune-advisories","version":"1.0","source":"`+source+`","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"Shared notice.","records":[{"id":"ONE","type":"plugin","slug":"absent","title":"Sample issue","cve":null,"cvss":null,"severity":"low","affected":[{"from":"","from_inclusive":false,"to":"2.0","to_inclusive":false}],"fixed_versions":["2.0"],"reference":""}]}`)
	}
	a, b := file("first"), file("second")
	out := filepath.Join(t.TempDir(), "out")
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\t--advisories="+b+"\ntwo\t"+sites+"/bedrock\t--advisories="+b+"\n")
	r := runCmd("scan-all", "--out="+out, "--sites-file="+list, "--advisories="+a)
	if r.code != exitOK || strings.Count(r.stdout, "Shared notice.") != 1 {
		t.Errorf("scan-all: %+v", r)
	}
	for _, format := range []string{"text", "markdown"} {
		r = runCmd("rematch", out, "--format="+format, "--advisories="+a, "--advisories="+b)
		if r.code != exitOK || strings.Count(r.stdout, "Shared notice.") != 1 {
			t.Errorf("rematch %s: %d notices, %s", format, strings.Count(r.stdout, "Shared notice."), r.stderr)
		}
	}
}

func TestSiteDatasetOutsideAllRoots(t *testing.T) {
	scanSupported(t)
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\t--advisories="+sites+"/standard/wp-includes/version.php\ntwo\t"+sites+"/standard\n")
	r := runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "out"), "--sites-file="+list)
	if r.code != exitUsage || !strings.Contains(r.stderr, "inside this site directory") {
		t.Fatal(r.stderr)
	}
}

func TestSeveralDatasetErrors(t *testing.T) {
	scanSupported(t)
	for _, args := range [][]string{
		{"scan", sites + "/bedrock"},
		{"accept", "--file=" + filepath.Join(t.TempDir(), "accepted.json"), "--all-sites", "--type=core", "--slug=wordpress", "--advisory=LOCAL-1", "--reason=Offline copy.", "--expires=2026-12-31"},
	} {
		r := runCmd(append(args, "--advisories="+wordpress, "--advisories=missing-file.json")...)
		if r.code != exitUsage || !strings.Contains(r.stderr, "missing-file.json") {
			t.Errorf("%s: %+v", args[0], r)
		}
	}
	raw, err := os.ReadFile(localData)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", sites + "/bedrock", "--format=json", "--max-advisory-age=30d"}
	for i, source := range []string{"first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth"} {
		path := writeFile(t, source+".json", strings.Replace(string(raw), `"source":"local"`, `"source":"`+source+`"`, 1))
		args = append(args, "--advisories="+path)
		if i == 7 {
			r := runCmd(args...)
			inv, err := report.Decode(strings.NewReader(r.stdout))
			if r.code != exitOK || err != nil || len(report.Datasets(inv)) != 8 {
				t.Fatalf("%v: %s", err, r.stderr)
			}
		}
	}
	if r := runCmd(args...); r.code != exitUsage || !strings.Contains(r.stderr, "eight WordPress datasets") {
		t.Fatal(r.stderr)
	}
}

func TestRematchSiteSources(t *testing.T) {
	scanSupported(t)
	out := filepath.Join(t.TempDir(), "out")
	list := writeFile(t, "sites.txt", "one\t"+sites+"/standard\ntwo\t"+sites+"/standard\t--advisories="+localData+"\n")
	r := runCmd("scan-all", "--out="+out, "--sites-file="+list, "--advisories="+wordpress, "--plugin-coverage")
	if r.code != exitPartial {
		t.Fatal(r.code, r.stderr)
	}
	raw, err := os.ReadFile(localData)
	if err != nil {
		t.Fatal(err)
	}
	fresh := writeFile(t, "new.json", strings.Replace(string(raw), "LOCAL-2", "NEW-2", 1))
	args := []string{"rematch", out, "--format=json", "--advisories=" + fresh, "--advisories=" + wordpress}
	for _, replace := range []bool{false, true} {
		if replace {
			args = append(args, "--replace-advisories")
		}
		r = runCmd(args...)
		var got []json.RawMessage
		if r.code != exitPartial || json.Unmarshal([]byte(r.stdout), &got) != nil || len(got) != 2 {
			t.Errorf("replace %t: %d %s", replace, r.code, r.stderr)
			continue
		}
		for i, data := range got {
			inv, err := report.Decode(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			local := i == 1 || replace
			if (len(inv.AdditionalAdvisories) == 1) != local || bytes.Contains(data, []byte("NEW-2")) != local ||
				(inv.Advisories.Source == "local") != replace || slices.Contains(inv.PluginCoverage.Plugins, "akismet") == local ||
				report.IsStale(inv) != local {
				t.Errorf("replace %t, site %d: %+v, coverage %+v", replace, i, report.Datasets(inv), inv.PluginCoverage)
			}
		}
	}
	// A missing source on the second site must stop the run before the first write.
	r = runCmd("rematch", out, "--advisories="+wordpress)
	if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "missing a WordPress source") {
		t.Error(r.code, r.stderr)
	}
	// The first site does not use this source, but the file must still be valid.
	bad := writeFile(t, "bad.json", strings.Replace(string(raw), "critical", "invalid", 1))
	r = runCmd("rematch", filepath.Join(out, "one.json"), "--advisories="+bad, "--advisories="+wordpress)
	if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "bad.json") {
		t.Error(r.code, r.stderr)
	}
}

func TestClientDatasetSources(t *testing.T) {
	raw, err := os.ReadFile(localData)
	if err != nil {
		t.Fatal(err)
	}
	extra := writeFile(t, "extra.json", strings.Replace(string(raw), `"source":"local"`, `"source":"agency-premium"`, 1))
	path := storedScan(t, bedrockNow, sites+"/standard", "--label=shop", "--include-composer", "--advisories="+wordpress, "--advisories="+extra, "--advisories="+packageData)
	agency := runCmd("report", path, "--format=markdown")
	for _, args := range [][]string{{"report", path}, {"fleet", "diff", path, path}} {
		r := runCmd(append(args, "--audience=client")...)
		body, credit, ok := strings.Cut(r.stdout, "## Sources and licences")
		if r.code != exitOK || !ok || !strings.Contains(credit, "Local notices.") || !strings.Contains(body, "2026-12-01") || !strings.Contains(body, "out of date") {
			t.Fatal(r.code, r.stderr, r.stdout)
		}
		for _, id := range []string{"wordfence", "agency-premium", "osv-packagist"} {
			if strings.Contains(strings.ToLower(body), id) || !strings.Contains(agency.stdout, id) {
				t.Errorf("%s: wrong audience for %s", args[0], id)
			}
		}
	}
}

func TestAdvisoryAgeBySource(t *testing.T) {
	scanSupported(t)
	args := []string{"--advisories=" + wordpress, "--advisories=" + localData, "--advisory-age=local:30d", "--max-advisory-age=7d"}
	scan := runCmd(append([]string{"scan", sites + "/bedrock", "--format=json"}, args...)...)
	if scan.code != exitOK || strings.Contains(scan.stderr, "stale") {
		t.Fatal(scan.code, scan.stderr)
	}
	inv, err := report.Decode(strings.NewReader(scan.stdout))
	if err != nil || report.IsStale(inv) {
		t.Fatal(err, scan.stdout)
	}
	// A long limit on the local file cannot make the exploited list current.
	now := bedrockNow.AddDate(0, 0, 8)
	r := runAt(now, nil, false, "scan", sites+"/bedrock", "--format=json", "--advisories="+localData,
		"--exploited="+exploitedData, "--advisory-age=local:30d", "--fail-on=incomplete")
	inv, err = report.Decode(strings.NewReader(r.stdout))
	if r.code != 6 || err != nil || inv.Advisories.Stale || !inv.KnownExploited.Stale {
		t.Error(r.code, err, r.stderr)
	}
	old := writeFile(t, "old.json", scan.stdout)
	for _, cmd := range [][]string{{"scan", sites + "/bedrock"}, {"rematch", old}} {
		r := runCmd(append(append(cmd, "--format=json", "--advisory-age=wordfence:1d"), args...)...)
		inv, err := report.Decode(strings.NewReader(r.stdout))
		if r.code != exitOK || err != nil || !inv.Advisories.Stale || inv.AdditionalAdvisories[0].Stale {
			t.Error(cmd, err, r.stderr)
		}
	}
	for _, bad := range []string{"local", ":2d", "local:0d", "local:3651d", "local:1d", secret + ":30d"} {
		r := runCmd(append(append([]string{"scan", sites + "/bedrock"}, args...), "--advisory-age="+bad)...)
		if r.code != exitUsage || strings.Contains(r.stderr, secret) {
			t.Error(bad, r.code, r.stderr)
		}
	}
}
