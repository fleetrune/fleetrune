package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

func storedScan(t *testing.T, when time.Time, args ...string) string {
	t.Helper()
	scanSupported(t)
	r := runAt(when, nil, false, append([]string{"scan", "--format=json"}, args...)...)
	if r.code > exitPartial {
		t.Fatal(r.stderr)
	}
	return writeFile(t, "stored.json", r.stdout)
}

func rematchJSON(t *testing.T, r result, code int) *model.Inventory {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit %d, want %d: %s", r.code, code, r.stderr)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil {
		t.Fatal(err)
	}
	if inv.SchemaVersion != "1.2" || !strings.Contains(r.stdout, `"rematched": true`) || !strings.Contains(r.stdout, `"matched_at": "2026-12-15T10:00:00Z"`) {
		t.Fatal("missing comparison date or rematch mark")
	}
	return inv
}

func TestRematch(t *testing.T) {
	old := storedScan(t, bedrockNow.AddDate(0, 0, -3), sites+"/bedrock", "--include-composer", "--label=store")
	file := acceptedFile(t, entry("00000000-0000-4000-8000-000000000009", "core", "wordpress", "2026-12-14", ""))
	flags := []string{"--advisories=" + sample, "--composer-advisories=" + packageData, "--exploited=" + exploitedData, "--accepted=" + file}
	r := runCmd(append([]string{"rematch", old, "--format=json"}, flags...)...)
	got := rematchJSON(t, r, exitPartial)
	scan := runCmd(append(exploitedScan, "--label=store", "--exploited="+exploitedData, "--accepted="+file, "--format=json")...)
	want, err := report.Decode(strings.NewReader(scan.stdout))
	if err != nil {
		t.Fatal(err)
	}
	want.Extend12()
	if got.CollectedAt != "2026-12-12T10:00:00Z" || deref(got.Label) != "store" || !reflect.DeepEqual(got.Checks, want.Checks) ||
		!reflect.DeepEqual(got.Advisories, want.Advisories) || !reflect.DeepEqual(got.ComposerAdvisories, want.ComposerAdvisories) ||
		!reflect.DeepEqual(got.KnownExploited, want.KnownExploited) || !got.AcceptedFile {
		t.Fatalf("wrong dates, checks or sources: %+v", got)
	}
	if !reflect.DeepEqual(got.Findings, want.Findings) || !strings.Contains(r.stdout, `"expired_acceptance": {`) {
		t.Error("findings differ from today's scan")
	}
	for _, prev := range []string{scan.stdout, r.stdout} {
		p := writeFile(t, "previous.json", prev)
		next := rematchJSON(t, runCmd("rematch", p, "--replace-advisories", "--advisories="+manyFindings(t, 0), "--format=json"), exitOK)
		if len(next.Findings) != 0 || next.AcceptedFile || next.KnownExploited != nil || next.ComposerAdvisories != nil || len(next.Composer) == 0 || next.Advisories.Source != "x" {
			t.Errorf("kept old results or lost packages: %+v", next)
		}
	}
}

func TestRematchAgeAndChecksums(t *testing.T) {
	old := storedScan(t, bedrockNow.AddDate(0, 0, -8), sites+"/standard", "--core-checksums=../../testdata/checksums/checksums-6.7.1-en_US.json")
	data := "--advisories=" + manyFindings(t, 2)
	args := []string{"rematch", old, data, "--composer-advisories=" + packageData}
	r := runCmd(append(args, "--format=json")...)
	got := rematchJSON(t, r, exitPartial)
	if strings.Count(r.stderr, "Scan the site again.") != 1 {
		t.Errorf("want one warning about age: %s", r.stderr)
	}
	b, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := report.Decode(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "partial" || got.Advisories.Stale || !strings.Contains(r.stderr, "collection") || got.ComposerAdvisories != nil ||
		!reflect.DeepEqual(got.CoreChecksums, prev.CoreChecksums) || !reflect.DeepEqual(got.Plugins, prev.Plugins) ||
		!reflect.DeepEqual(got.Checks[:4], prev.Checks[:4]) || !reflect.DeepEqual(got.Checks[5], prev.Checks[5]) {
		t.Fatalf("wrong coverage: %+v, %s", got, r.stderr)
	}
	saved := writeFile(t, "again.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		for _, cmd := range [][]string{args, {"report", saved}} {
			out := runCmd(append(cmd, "--format="+format)...)
			top := strings.Join(strings.Fields(out.stdout), " ")
			for _, s := range []string{"Collected 2026-12-07 (8 days ago); compared with advisory data from 2026-12-15", "from the collection on 2026-12-07", "Composer packages were not checked", "stale collection"} {
				if !strings.Contains(top, s) {
					t.Errorf("%s lacks %q: %.520s", cmd[0], s, top)
				}
			}
			if strings.Contains(top, "after this scan") || strings.Contains(strings.ToLower(top), "partial scan") {
				t.Error("reported a comparison as a new scan")
			}
		}
	}
	fresh := rematchJSON(t, runCmd("rematch", saved, data, "--max-collection-age=8d", "--format=json"), exitOK)
	if fresh.Status != "complete" || fresh.CollectedAt != prev.CollectedAt || len(fresh.Findings) != 2 || fresh.Findings[1].UpdateAdvice == nil {
		t.Fatalf("at limit: %+v", fresh)
	}
}

func TestRematchFleet(t *testing.T) {
	scanSupported(t)
	old := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	for i, label := range []string{"one", "two"} {
		args := []string{sites + "/bedrock", "--label=" + label, "--format=json"}
		if i == 0 {
			args = append(args, "--advisories="+manyFindings(t, 0))
		}
		r := runCmd(append([]string{"scan"}, args...)...)
		if err := os.WriteFile(filepath.Join(old, label+"-scan.json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	data := "--advisories=" + manyFindings(t, 1)
	r := runCmd("rematch", old, data, "--out-dir="+out, "--format=json")
	var docs []json.RawMessage
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &docs) != nil || len(docs) != 2 {
		t.Fatalf("directory: %d %s", r.code, r.stderr)
	}
	for _, label := range []string{"one", "two"} {
		path := filepath.Join(out, label+".json")
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("output: %v %v", st, err)
		}
		d := runCmd("fleet", "diff", filepath.Join(old, label+"-scan.json"), path, "--format=json")
		var diff struct {
			New []model.Finding `json:"findings_new"`
		}
		if json.Unmarshal([]byte(d.stdout), &diff) != nil || len(diff.New) != 1 || diff.New[0].AdvisoryID != "id-00" {
			t.Errorf("file diff: %s %s", d.stderr, d.stdout)
		}
	}
	d := runCmd("fleet", "diff", old, out, "--format=json")
	var diff struct {
		Totals struct {
			New int `json:"findings_new"`
		} `json:"totals"`
	}
	if json.Unmarshal([]byte(d.stdout), &diff) != nil || diff.Totals.New != 2 {
		t.Errorf("fleet diff: %s %s", d.stderr, d.stdout)
	}
	for _, view := range [][]string{{"summary"}, {"findings"}, {"find", "wordpress", "--type=core"}} {
		r := runCmd(append(append([]string{"fleet"}, view...), out)...)
		if r.code != 0 || !strings.Contains(r.stdout, "one") || !strings.Contains(r.stdout, "two") {
			t.Errorf("%v: %+v", view, r)
		}
	}
}

func TestRematchDiffNeedsSameCollection(t *testing.T) {
	old := storedScan(t, bedrockNow, sites+"/bedrock")
	b, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	other := writeFile(t, "other.json", strings.Replace(string(b), "6.6.2", "6.8.2", 1))
	r := runCmd("rematch", other, "--advisories="+manyFindings(t, 1), "--format=json")
	got := rematchJSON(t, r, exitOK)
	if len(got.Findings) != 1 || deref(got.WordPress.Version) != "6.8.2" {
		t.Fatal("expected a finding for a different version")
	}
	after := writeFile(t, "after.json", r.stdout)
	d := runCmd("fleet", "diff", old, after, "--format=json")
	var diff struct {
		New []model.Finding `json:"findings_new"`
	}
	if json.Unmarshal([]byte(d.stdout), &diff) != nil || len(diff.New) != 0 {
		t.Errorf("compared findings from different lists: %s %s", d.stderr, d.stdout)
	}
}

func TestRematchRefusals(t *testing.T) {
	old := fleetDir + "/gallery-before.json"
	b, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{old}, 2},
		{[]string{writeFile(t, "future.json", strings.Replace(string(b), "2026-11-15", "2026-12-17", 1)), "--advisories=" + sample}, 4},
		{[]string{old, "--advisories=" + packageData}, 2},
		{[]string{old, "--advisories=" + sample, "--composer-advisories=" + sample}, 2},
		{[]string{old, "--advisories=" + sample, "--max-collection-age=0d"}, 2},
		{[]string{old, "--advisories=" + sample, "--core-checksums=x"}, 2},
		{[]string{old, "--advisories=" + sample, "--accepted=" + old}, 2},
		{[]string{old, "--advisories=" + sample, "--exploited=" + old}, 2},
		{[]string{writeFile(t, "large.json", strings.Repeat(" ", policy.MaxOutputBytes+1)), "--advisories=" + sample}, 4},
		{[]string{writeFile(t, "new.json", strings.Replace(string(b), `"1.0"`, `"1.4"`, 1)), "--advisories=" + sample}, 4},
		{[]string{writeFile(t, "bad.json", strings.Replace(string(b), "akismet/akismet.php", "../"+secret, 1)), "--advisories=" + sample}, 4},
		{[]string{writeFile(t, "bad.json", strings.Replace(string(b), "akismet/akismet.php", "unrelated/main.php", 1)), "--advisories=" + sample}, 4},
	} {
		r := runCmd(append([]string{"rematch"}, tc.args...)...)
		if r.code != tc.code || r.stdout != "" || strings.Contains(r.stderr, secret) {
			t.Errorf("want %d: %+v", tc.code, r)
		}
	}
}

func TestRematchOutput(t *testing.T) {
	scanSupported(t)
	old := storedScan(t, bedrockNow, sites+"/bedrock", "--label=../outside")
	data := "--advisories=" + manyFindings(t, 1)
	parent := t.TempDir()
	out := filepath.Join(parent, "out")
	args := []string{"rematch", old, data, "--out-dir=" + out}
	r := runCmd(args...)
	if r.code != 0 {
		t.Fatal(r.stderr)
	}
	p := filepath.Join(out, "outside.json")
	if r := runCmd("validate", p); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := runCmd(args...); r.code == 0 || r.stdout != "" {
		t.Error("reused a nonempty output directory")
	}
	if r := runCmd("rematch", out, data, "--out-dir="+out); r.code == 0 {
		t.Error("could overwrite input")
	}
	if err := os.WriteFile(filepath.Join(out, "z.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(parent, "second")
	if r := runCmd("rematch", out, data, "--out-dir="+second); r.code != 4 || r.stdout != "" {
		t.Errorf("bad directory: %+v", r)
	}
	if _, err := os.Stat(second); !os.IsNotExist(err) {
		t.Error("created output before validating all inputs")
	}
	if link := filepath.Join(parent, "link.json"); os.Symlink(old, link) == nil {
		if r := runCmd("rematch", link, data); r.code != 4 {
			t.Error("accepted a link")
		}
	}
}

func TestRematchEmptyPackages(t *testing.T) {
	old := storedScan(t, bedrockNow, sites+"/bedrock", "--include-composer")
	b, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := report.Decode(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	inv.Composer = []model.ComposerPackage{}
	data, err := report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, "empty.json", string(data))
	r := runCmd("rematch", p, "--advisories="+sample, "--composer-advisories="+packageData, "--format=json")
	got := rematchJSON(t, r, 0)
	if got.Composer == nil || got.ComposerAdvisories != nil || r.stderr != "" {
		t.Fatalf("claimed package coverage: %s", r.stderr)
	}
	bad := writeFile(t, "bad.json", "{")
	if r := runCmd("rematch", p, "--advisories="+sample, "--composer-advisories="+bad); r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "--composer-advisories") {
		t.Errorf("bad package data: %+v", r)
	}
}

func TestRematchStaleAndPartial(t *testing.T) {
	old := storedScan(t, bedrockNow.AddDate(0, 0, -12), sites+"/standard")
	r := runCmd("rematch", old, "--advisories="+sample, "--format=json")
	got := rematchJSON(t, r, 1)
	if !got.CollectionStale || len(got.Advisories.Undetermined) == 0 || deref(got.Checks[4].Reason) != "multiple" {
		t.Errorf("lost gap: %+v", got.Checks)
	}
	if !strings.Contains(report.CheckExplanation(got, got.Checks[4]), "stale collection") ||
		!strings.Contains(strings.Split(r.stderr, "\n")[0], "stale collection") {
		t.Errorf("missing reason in partial check: %s", r.stderr)
	}
	p := writeFile(t, "again.json", r.stdout)
	r = runCmd("fleet", "findings", p, "--fail-on=critical")
	if r.code != 5 || !strings.Contains(r.stdout+r.stderr, "stale collection") {
		t.Errorf("fleet did not warn: %d %s", r.code, r.stderr)
	}
}

// A rematch shows coverage and the work list as a scan of the same
// collection at matched_at would, and keeps optional_not_found.
func TestRematchCoverage(t *testing.T) {
	args := []string{sites + "/standard", "--include-composer=if-present", "--advisories=" + sample}
	// Collected before the data was fetched: the ages count from matched_at.
	old := storedScan(t, bedrockNow.AddDate(0, 0, -3), args[:2]...)
	r := runCmd("rematch", old, "--advisories="+sample, "--format=json")
	got := rematchJSON(t, r, exitPartial)
	if deref(got.Checks[3].Reason) != model.ReasonOptionalNotFound || got.Composer != nil {
		t.Fatalf("lost the optional Composer check: %+v", got.Checks[3])
	}
	saved := writeFile(t, "rematched.json", r.stdout)
	section := func(out, from, to string) string {
		i := strings.Index(out, from)
		j := strings.Index(out[i+1:], to)
		if i < 0 || j < 0 {
			t.Fatalf("no %q: %s", from, out)
		}
		return out[i : i+1+j]
	}
	for _, format := range []string{"text", "markdown"} {
		scan := runCmd(append([]string{"scan", "--format=" + format}, args...)...)
		from, to, work := "COVERAGE", "VULNERABILITIES", "Work list"
		if format == "markdown" {
			from, to, work = "### Coverage", "### Possible known vulnerabilities", "**Work list**"
		}
		for _, out := range []string{runCmd("rematch", old, "--advisories="+sample, "--format="+format).stdout, runCmd("report", saved, "--format="+format).stdout} {
			for _, part := range [][2]string{{from, to}, {work, "\n\n"}} {
				if a, b := section(scan.stdout, part[0], part[1]), section(out, part[0], part[1]); a != b {
					t.Errorf("%s: rematch differs from a scan:\n%s\n---\n%s", format, b, a)
				}
			}
		}
	}
	for _, file := range []string{saved, writeFile(t, "scan.json", runCmd(append([]string{"scan", "--format=json"}, args...)...).stdout)} {
		if r := runCmd("fleet", "findings", file, "--fail-on=incomplete"); r.code != 6 {
			t.Errorf("%s: exit %d, want 6: %s", file, r.code, r.stderr)
		}
	}
}

func TestRematchKeepsPartialCollection(t *testing.T) {
	old := storedScan(t, bedrockNow, sites+"/bedrock", "--include-composer", "--no-composer-dev", "--core-checksums=../../testdata/checksums/checksums-6.7.1-en_US.json")
	r := runCmd("rematch", old, "--advisories="+manyFindings(t, 0), "--format=json")
	got := rematchJSON(t, r, exitPartial)
	if !got.ComposerDevelopmentLeftOut || got.MismatchedChecksumVersion == nil || got.CoreChecksums != nil || got.Checks[5].Status != "partial" {
		t.Fatalf("file checks changed: %+v", got)
	}
	if r := runCmd("rematch", old, "--advisories="+sample); !strings.Contains(r.stdout, "at collection") || strings.Contains(r.stdout, " now.") {
		t.Errorf("reported a stored version as current: %.700s", r.stdout)
	}
}

func TestRematchRefusesDirectoryLinks(t *testing.T) {
	scanSupported(t)
	path := storedScan(t, bedrockNow, sites+"/bedrock")
	data := "--advisories=" + manyFindings(t, 1)
	for _, target := range []string{filepath.Dir(path), t.TempDir()} {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		args := []string{"rematch", link, data}
		if target != filepath.Dir(path) {
			args = []string{"rematch", path, data, "--out-dir=" + link}
		}
		if r := runCmd(args...); r.code < 2 || r.stdout != "" {
			t.Errorf("used directory link, exit %d", r.code)
		}
	}
}

func TestRematchDiffMissingAdvisories(t *testing.T) {
	scanSupported(t)
	before, after := t.TempDir(), t.TempDir()
	for _, name := range []string{"florist.json", "acme-shop.json"} {
		b, err := os.ReadFile(filepath.Join(fleetDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(before, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const data = "--advisories=../../testdata/advisories/sample-update-advice.json"
	if r := runCmd("rematch", before, data, "--out-dir="+after); r.code != 0 {
		t.Fatal(r.stderr)
	}
	old, fresh := filepath.Join(before, "acme-shop.json"), filepath.Join(after, "acme-shop.json")
	for _, pair := range [][2]string{{before, after}, {old, fresh}} {
		for _, format := range []string{"text", "markdown", "csv", "json"} {
			r := runCmd("fleet", "diff", pair[0], pair[1], "--format="+format)
			out := strings.ToLower(strings.Join(strings.Fields(r.stdout), " "))
			ok := r.code == 0
			switch format {
			case "json":
				var d struct {
					Resolved []model.Finding `json:"findings_resolved"`
					Gone     []model.Finding `json:"findings_no_longer_in_data"`
					Totals   struct {
						Resolved int `json:"findings_resolved"`
						Gone     int `json:"findings_no_longer_in_data"`
					} `json:"totals"`
				}
				ok = ok && json.Unmarshal([]byte(r.stdout), &d) == nil && len(d.Resolved)+d.Totals.Resolved == 0 && len(d.Gone)+d.Totals.Gone == 3 && strings.Contains(out, "wf-cf7-0001")
			case "csv":
				ok = ok && strings.Count(out, "finding_no_longer_in_data") == 3 && !strings.Contains(out, "finding_resolved")
			default:
				ok = ok && strings.Contains(out, "same collection") && strings.Contains(out, "no longer in the advisory data") && !strings.Contains(out, "resolved") && !strings.Contains(out, "the site has changed") && !strings.Contains(out, "compared scans")
			}
			if !ok {
				t.Errorf("%s: %s %.450s", format, r.stderr, r.stdout)
			}
		}
	}
	r := runCmd("fleet", "diff", before, after, "--new-only", "--format=json")
	if strings.Contains(r.stdout, "wf-cf7-0001") || !strings.Contains(strings.Join(strings.Fields(r.stdout), ""), `"findings_no_longer_in_data":3`) {
		t.Error("new-only must filter rows but keep totals")
	}
	r = runWith(map[string]string{"COLUMNS": "160"}, false, "fleet", "summary", after)
	if !strings.Contains(r.stdout, "2026-12-12 (2d)") || !strings.Contains(r.stdout, "10h") || !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), "when the comparison ran") {
		t.Errorf("summary ages: %s", r.stdout)
	}
}

func TestRematchDiffByCollection(t *testing.T) {
	old := storedScan(t, bedrockNow, sites+"/bedrock", "--label=store")
	match := func(path string, n int) string {
		r := runCmd("rematch", path, "--advisories="+manyFindings(t, n), "--format=json")
		rematchJSON(t, r, 0)
		return writeFile(t, "store.json", r.stdout)
	}
	first, second := match(old, 1), match(old, 0)
	other := storedScan(t, bedrockNow.Add(time.Minute), sites+"/bedrock", "--label=store", "--advisories="+sample)
	updated := storedScan(t, bedrockNow.Add(time.Minute), sites+"/standard", "--label=store", "--advisories="+sample)
	for _, tc := range []struct{ before, after, want string }{
		{first, second, "finding_no_longer_in_data"},
		{first, other, "finding_no_longer_in_data"},
		{first, updated, "finding_resolved"},
	} {
		r := runCmd("fleet", "diff", tc.before, tc.after, "--format=csv")
		if r.code != 0 || !strings.Contains(r.stdout, tc.want) {
			t.Errorf("want %s: %s %s", tc.want, r.stderr, r.stdout)
		}
	}
}

func TestRematchVersions(t *testing.T) {
	old := fleetDir + "/acme-shop.json"
	for range 2 {
		r := runCmd("rematch", old, "--advisories=../../testdata/advisories/sample-update-advice.json", "--format=json")
		inv := rematchJSON(t, r, 0)
		if inv.ScannerVersion != "0.1.0" || !strings.Contains(r.stdout, `"matched_by": "`+buildinfo.Version+`"`) || len(inv.Findings) == 0 || inv.Findings[0].UpdateAdvice == nil {
			t.Errorf("lost provenance or advice: %.310s", r.stdout)
		}
		old = writeFile(t, "again.json", r.stdout)
	}
	if r := runCmd("validate", old); r.code != 0 || !strings.Contains(r.stdout, "collected 2026-12-15 09:00 UTC, rematched 2026-12-15 10:00 UTC") {
		t.Errorf("validate: %+v", r)
	}
}

func TestRematchClockSkew(t *testing.T) {
	scanSupported(t)
	dir, out := t.TempDir(), t.TempDir()
	data := "--advisories=" + manyFindings(t, 1)
	for name, skew := range map[string]time.Duration{"a": 24*time.Hour + time.Second, "b": 20 * time.Second, "c": 24 * time.Hour} {
		r := runAt(bedrockNow.Add(skew), nil, false, "scan", sites+"/bedrock", "--label="+name, "--format=json")
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := runCmd("rematch", dir, data, "--out-dir="+out, "--format=json")
	var invs []model.Inventory
	files, err := os.ReadDir(out)
	if err != nil || r.code != 4 || !strings.Contains(r.stderr, "a.json") || !strings.Contains(r.stderr, "24 hours") ||
		json.Unmarshal([]byte(r.stdout), &invs) != nil || len(invs) != 2 || len(files) != 2 || files[0].Name() != "b.json" || files[1].Name() != "c.json" {
		t.Fatalf("skew: %d %v %v %s", r.code, err, files, r.stderr)
	}
	for i := range invs {
		if invs[i].MatchedAt != "2026-12-15T10:00:00Z" || invs[i].CollectionStale || report.Validate(&invs[i]) != nil {
			t.Errorf("invalid rematch: %+v", invs[i])
		}
	}
}

func TestRematchMaxAdvisoryAge(t *testing.T) {
	for _, age := range []string{"1h", "10h", "0d", "3651d"} {
		r := runCmd("rematch", fleetDir+"/florist.json", "--replace-advisories", "--advisories="+manyFindings(t, 1), "--max-advisory-age="+age, "--format=json")
		switch age {
		case "1h", "10h":
			got := rematchJSON(t, r, 0)
			if got.CollectionStale || got.Advisories.Stale != (age == "1h") {
				t.Errorf("wrong ages: %+v", got)
			}
		default:
			if r.code != 2 || r.stdout != "" {
				t.Errorf("accepted %s", age)
			}
		}
	}
}

func TestRematchLabels(t *testing.T) {
	data := "--advisories=" + manyFindings(t, 1)
	rules := "--accepted=" + acceptedFile(t, entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["store"]`))
	r := runCmd("rematch", storedScan(t, bedrockNow, sites+"/bedrock"), data, rules)
	if r.code != 0 || !strings.Contains(r.stderr, "inventory has no label") || strings.Contains(r.stderr, "--label") {
		t.Error(r.stderr)
	}
	dir := t.TempDir()
	for _, name := range []string{"a.json", "b.json"} {
		r := runCmd("scan", sites+"/bedrock", "--label=store", "--format=json")
		if err := os.WriteFile(filepath.Join(dir, name), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []result{runCmd("rematch", dir, data, "--out-dir="+t.TempDir()), runCmd("rematch", dir, data, rules)} {
		if r.stderr == "" || strings.Contains(r.stderr, "--sites-file") {
			t.Error(r.stderr)
		}
	}
}

func TestRematchOutputLimit(t *testing.T) {
	scanSupported(t)
	dir, out := t.TempDir(), t.TempDir()
	for _, name := range []string{"a", "b"} {
		r := runCmd("scan", sites+"/bedrock", "--label="+name, "--format=json")
		if name == "a" {
			r.stdout = strings.Replace(r.stdout, "6.6.2", "100.0", 1)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := runCmd("rematch", dir, "--advisories="+manyFindings(t, 15000), "--format=json", "--out-dir="+out)
	files, err := os.ReadDir(out)
	var docs []json.RawMessage
	if err != nil || r.code != 4 || !strings.Contains(r.stderr, "b.json") || !strings.Contains(r.stderr, "output limit") || !strings.Contains(r.stderr, "1 inventory") ||
		strings.Contains(r.stderr, "nothing was written") || json.Unmarshal([]byte(r.stdout), &docs) != nil || len(docs) != 1 || len(files) != 1 || files[0].Name() != "a.json" {
		t.Errorf("limit: %d %v %v %s %.50s", r.code, err, files, r.stderr, r.stdout)
	}
}

func TestRescanNarrowerDataset(t *testing.T) {
	scanSupported(t)
	now := bedrockNow
	wide, narrow := "--advisories="+manyFindings(t, 6), "--advisories="+manyFindings(t, 0)
	scan := func(when time.Time, data string) string {
		return storedScan(t, when, sites+"/bedrock", "--label=store", data)
	}
	first, last := scan(now, wide), scan(now.Add(time.Hour), narrow)
	r := runCmd("rematch", first, wide, "--format=json")
	rematchJSON(t, r, exitOK)
	for _, old := range []string{first, writeFile(t, "again.json", r.stdout)} {
		for _, pair := range [][2]string{{old, last}, {filepath.Dir(old), filepath.Dir(last)}} {
			args := []string{"fleet", "diff", pair[0], pair[1]}
			for _, format := range []string{"text", "markdown", "csv", "json"} {
				r := runCmd(append(args, "--format="+format)...)
				out := strings.ToLower(strings.Join(strings.Fields(r.stdout), " "))
				ok := r.code == 0 && strings.Contains(strings.Join(strings.Fields(out+" "+r.stderr), " "), "different advisory data")
				switch format {
				case "csv":
					ok = ok && strings.Count(out, "finding_no_longer_in_data") == 6 && !strings.Contains(out, "finding_resolved")
				case "json":
					ok = ok && strings.Contains(out, `"findings_resolved": []`) && strings.Contains(out, `"findings_no_longer_in_data": [`) && strings.Count(out, `"advisory_id"`) == 6 && !strings.Contains(out, `"same_collection": true`)
				default:
					ok = ok && strings.Contains(out, "no longer in the advisory data") && !strings.Contains(out, "6 resolved")
				}
				if !ok {
					t.Errorf("%s: %s %.450s", format, r.stderr, out)
				}
			}
			r := runCmd(append(args, "--new-only", "--fail-on=medium", "--format=json")...)
			if r.code != exitPartial || !strings.Contains(r.stderr, "no longer in the advisory data") || !strings.Contains(r.stderr, "store") ||
				!strings.Contains(r.stdout, `"findings_no_longer_in_data": 6`) || strings.Contains(r.stdout, "id-00") {
				t.Errorf("filtered diff: exit %d: %s %.480s", r.code, r.stderr, r.stdout)
			}
		}
	}
}

func TestRematchHeader(t *testing.T) {
	for _, tc := range []struct {
		skew time.Duration
		want string
	}{
		{20 * time.Second, "in the future by 1 h"},
		{24 * time.Hour, "in the future by 24 h"},
	} {
		old := storedScan(t, bedrockNow.Add(tc.skew), sites+"/bedrock")
		b, err := os.ReadFile(old)
		if err != nil {
			t.Fatal(err)
		}
		old = writeFile(t, "older.json", strings.Replace(string(b), buildinfo.Version, "0.1.0", 1))
		args := []string{"rematch", old, "--advisories=" + manyFindings(t, 1)}
		r := runCmd(append(args, "--format=json")...)
		rematchJSON(t, r, exitOK)
		saved := writeFile(t, "again.json", r.stdout)
		for _, cmd := range [][]string{args, {"report", saved}} {
			for _, format := range []string{"text", "markdown"} {
				r := runCmd(append(cmd, "--format="+format)...)
				out := strings.Join(strings.Fields(r.stdout), " ")
				if r.code != 0 || !strings.Contains(out, "collected by FleetRune 0.1.0, compared by FleetRune "+buildinfo.Version) ||
					!strings.Contains(out, "("+tc.want+"; check the clock)") || strings.Contains(out, "0 days ago") {
					t.Errorf("%s %s: %s %.500s", cmd[0], format, r.stderr, out)
				}
			}
		}
	}
}

func TestInconsistentScan(t *testing.T) {
	data := "--advisories=" + manyFindings(t, 1)
	scan := storedScan(t, bedrockNow, sites+"/standard", data, "--core-checksums=../../testdata/checksums/checksums-6.7.1-en_US.json")
	b, err := os.ReadFile(scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to, field string }{
		{buildinfo.Version, "0.1.0", "scanner_version"},
		{"2026-12-15T00:00:00Z", "2026-12-17T00:00:00Z", "advisories.fetched_at"},
	} {
		p := writeFile(t, "edited.json", strings.Replace(string(b), tc.from, tc.to, 1))
		for _, args := range [][]string{{"validate", p}, {"report", p}, {"fleet", "summary", p}, {"rematch", p, data}} {
			if r := runCmd(args...); r.code != exitFatal || !strings.Contains(r.stderr, tc.field) {
				t.Errorf("%s %s: exit %d: %s", args[0], tc.field, r.code, r.stderr)
			}
		}
	}
}

func TestScanFutureFetch(t *testing.T) {
	scanSupported(t)
	r := runAt(bedrockNow.Add(-48*time.Hour), nil, false, "scan", sites+"/standard", "--format=json",
		"--core-checksums=../../testdata/checksums/checksums-6.7.1-en_US.json", "--advisories="+manyFindings(t, 1))
	if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "24 hours") || strings.Contains(r.stderr, "internal error") {
		t.Errorf("exit %d: %s", r.code, r.stderr)
	}
}

func TestRematchNightly(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	old, out := filepath.Join(base, "old"), filepath.Join(base, "out")
	list := writeFile(t, "sites.txt", "alpha\t"+sites+"/standard\nbravo\t"+sites+"/bedrock\n")
	r := runCmd("scan-all", "--out="+old, "--sites-file="+list, "--include-composer=if-present",
		"--advisories="+sample, "--advisories="+packageData, "--releases="+releaseSample)
	if r.code > exitPartial {
		t.Fatal(r.stderr)
	}
	r = runCmd("rematch", old, "--out-dir="+out, "--advisories="+sample, "--composer-advisories="+packageData)
	if r.code > exitPartial || strings.Count(r.stdout, "\n") != 2 || !strings.Contains(r.stdout, "alpha") ||
		!strings.Contains(r.stdout, "bravo") || strings.Contains(r.stderr, "inventory lists none") {
		t.Errorf("rematch: %d %s %.250s", r.code, r.stderr, r.stdout)
	}
	d := runCmd("fleet", "diff", old, out, "--format=json")
	if d.code != 0 || strings.Count(d.stdout, `"same_collection": true`) != 2 || strings.Contains(d.stdout, "composer_no_longer_checked") {
		t.Errorf("diff: %d %s %.800s", d.code, d.stderr, d.stdout)
	}
}
