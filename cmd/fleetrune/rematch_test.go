package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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
	for i := range got.Findings {
		got.Findings[i].UpdateAdvice = nil // a scan can write 1.1
	}
	if !reflect.DeepEqual(got.Findings, want.Findings) || !strings.Contains(r.stdout, `"expired_acceptance": {`) {
		t.Error("findings differ from today's scan")
	}
	for _, prev := range []string{scan.stdout, r.stdout} {
		p := writeFile(t, "previous.json", prev)
		next := rematchJSON(t, runCmd("rematch", p, "--advisories="+manyFindings(t, 0), "--format=json"), exitOK)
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
		{[]string{writeFile(t, "future.json", strings.Replace(string(b), "2026-11-15", "2026-12-16", 1)), "--advisories=" + sample}, 4},
		{[]string{old, "--advisories=" + packageData}, 2},
		{[]string{old, "--advisories=" + sample, "--composer-advisories=" + sample}, 2},
		{[]string{old, "--advisories=" + sample, "--max-collection-age=0d"}, 2},
		{[]string{old, "--advisories=" + sample, "--core-checksums=x"}, 2},
		{[]string{old, "--advisories=" + sample, "--accepted=" + old}, 2},
		{[]string{old, "--advisories=" + sample, "--exploited=" + old}, 2},
		{[]string{writeFile(t, "large.json", strings.Repeat(" ", policy.MaxOutputBytes+1)), "--advisories=" + sample}, 4},
		{[]string{writeFile(t, "new.json", strings.Replace(string(b), `"1.0"`, `"1.3"`, 1)), "--advisories=" + sample}, 4},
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
	if got.Composer == nil || got.ComposerAdvisories != nil || !strings.Contains(r.stderr, "not checked") {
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
	p := writeFile(t, "again.json", r.stdout)
	r = runCmd("fleet", "findings", p, "--fail-on=critical")
	if r.code != 5 || !strings.Contains(r.stdout+r.stderr, "stale collection") {
		t.Errorf("fleet did not warn: %d %s", r.code, r.stderr)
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
