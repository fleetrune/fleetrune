package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
)

// seriesData has a vulnerability of WordPress 6.9.0 to 6.9.10, written as the
// Wordfence feed does, and one that ends before it.
func seriesData(t *testing.T) string {
	series := strings.Replace(coreRecord("series", "CVE-2026-71001", "high", "6.9.0", "6.9.10", `"6.9.11"`), `"to_inclusive":false`, `"to_inclusive":true`, 1)
	return dataset(t, series, coreRecord("before", "CVE-2026-71002", "critical", "6.0.0", "6.9.0", `"6.9.0"`))
}

// TestFirstReleaseIsChecked: WordPress calls the release 6.9 that the data calls
// 6.9.0. FleetRune 0.2.0 said that nothing was found.
func TestFirstReleaseIsChecked(t *testing.T) {
	data := seriesData(t)
	for _, version := range []string{"6.9", "6.9.0", "6.9.1", "6.9-src"} {
		dir := siteOf(t, version)
		for _, format := range []string{"text", "markdown", "json"} {
			r := runCmd("scan", dir, "--advisories="+data, "--format="+format, "--fail-on=high")
			if r.code != exitThreshold || !strings.Contains(r.stdout, "CVE-2026-71001") || strings.Contains(r.stdout, "CVE-2026-71002") {
				t.Errorf("WordPress %s, %s: exit code %d\n%s", version, format, r.code, r.stdout)
			}
			if format == "json" && strings.Count(r.stdout, `"installed_version": "`+version+`"`) != 1 {
				t.Errorf("%s is not written as on the site:\n%s", version, r.stdout)
			}
		}
	}
	if r := runCmd("scan", siteOf(t, "6.9-RC1"), "--advisories="+data); strings.Contains(r.stdout, "CVE-2026-71001") || !strings.Contains(r.stdout, "CVE-2026-71002") {
		t.Errorf("6.9-RC1 is older than 6.9:\n%s", r.stdout)
	}
}

// TestResultsWithMissedFindings: a file of 0.2.0 about such a release has nothing
// about the findings it misses, so every view says that they are missing, and a
// comparison with a new scan says why a site that did not change has new ones.
func TestResultsWithMissedFindings(t *testing.T) {
	now := runCmd("scan", siteOf(t, "6.9"), "--label=shop", "--advisories="+seriesData(t), "--format=json").stdout
	var inv map[string]any
	if err := json.Unmarshal([]byte(now), &inv); err != nil {
		t.Fatal(err)
	}
	inv["findings"], inv["scanner_version"], inv["collected_at"] = []any{}, "0.2.0", "2026-12-14T00:00:00Z"
	was, _ := json.Marshal(inv)
	folder := func(content string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "shop.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	older, newer := folder(string(was)), folder(now)
	old, new := filepath.Join(older, "shop.json"), filepath.Join(newer, "shop.json")
	if r := runCmd("validate", old); r.code != exitOK {
		t.Fatalf("%+v", r)
	}

	const missing, cause = "Vulnerabilities of WordPress can be missing here. This result is from FleetRune 0.2.0", "FleetRune 0.2.0 can miss vulnerabilities of WordPress 6.9, scan again"
	for _, c := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"report", old}, missing, exitOK},
		{[]string{"report", old, "--format=markdown"}, missing, exitOK},
		{[]string{"fleet", "summary", older}, cause, exitOK},
		{[]string{"fleet", "summary", older, "--format=markdown"}, cause, exitOK},
		{[]string{"fleet", "summary", older, "--format=json"}, cause, exitOK},
		{[]string{"fleet", "findings", older}, "Only partly checked (" + cause + "): shop.", exitOK},
		{[]string{"fleet", "findings", older, "--format=csv"}, cause, exitOK},
		{[]string{"fleet", "findings", older, "--fail-on=high"}, cause, exitPartial},
		// The same scan twice: nothing got worse.
		{[]string{"fleet", "diff", older, folder(strings.Replace(string(was), "2026-12-14T00", "2026-12-14T01", 1)), "--fail-on=high"}, "can miss vulnerabilities of a WordPress version such as 6.9", exitOK},
		{[]string{"fleet", "find", "akismet", older}, cause, exitOK},
		{[]string{"fleet", "find", "wordpress", older, "--type=core", "--format=markdown"}, cause, exitOK},
		{[]string{"fleet", "find", "wordpress", older, "--type=core", "--format=json"}, cause, exitOK},
		{[]string{"fleet", "find", "akismet", older, "--format=csv"}, cause, exitOK},
		{[]string{"fleet", "components", older}, cause, exitOK},
		{[]string{"fleet", "components", older, "--drift"}, cause, exitOK},
		{[]string{"fleet", "components", older, "--format=markdown"}, cause, exitOK},
		{[]string{"fleet", "components", older, "--format=json"}, cause, exitOK},
		{[]string{"fleet", "components", older, "--format=csv"}, cause, exitOK},
	} {
		r := runCmd(c.args...)
		if out := flatten(strings.ReplaceAll(r.stdout+r.stderr, `\`, "")); r.code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit code %d, want %d with %q:\n%s", c.args, r.code, c.code, c.want, out)
		}
	}
	for _, args := range [][]string{{"report", new}, {"fleet", "summary", newer}, {"fleet", "findings", newer}, {"fleet", "find", "wordpress", newer, "--type=core"}, {"fleet", "components", newer}} {
		if r := runCmd(args...); strings.Contains(flatten(r.stdout), "can miss vulnerabilities") || strings.Contains(flatten(r.stdout), "can be missing here") {
			t.Errorf("%v: a result of %s misses nothing:\n%s", args, buildinfo.Version, r.stdout)
		}
	}

	const note = "It missed vulnerabilities of them, so findings shown as new may have been there before"
	for _, args := range [][]string{{older, newer}, {older, newer, "--format=markdown"}, {older, newer, "--format=json"}, {older, newer, "--new-only", "--min-severity=high"}, {old, new}, {old, new, "--format=markdown"}} {
		r := runCmd(append([]string{"fleet", "diff", "--fail-on=high"}, args...)...)
		if out := flatten(strings.ReplaceAll(r.stdout+r.stderr, `\`, "")); r.code != exitThreshold || !strings.Contains(out, note) {
			t.Errorf("diff %v: exit code %d:\n%s", args, r.code, out)
		} else if strings.Contains(out, "or the advisory data has.") {
			t.Errorf("diff %v: the last line leaves out the cause that the note gives:\n%s", args, out)
		}
	}
	if r := runCmd("fleet", "diff", newer, folder(now)); r.code != exitOK || strings.Contains(flatten(r.stdout), "FleetRune 0.2.0") {
		t.Errorf("a note without a reason:\n%s", r.stdout)
	}
}

// TestWrongFindingIsGone: 0.2.0 reported for 6.9 what was fixed in 6.9.0. A
// comparison says why that is resolved although nothing changed.
func TestWrongFindingIsGone(t *testing.T) {
	data := seriesData(t)
	now := runCmd("scan", siteOf(t, "6.9"), "--label=shop", "--advisories="+data, "--format=json").stdout
	// What both scans find, and what only 0.2.0 does.
	wrong := runCmd("scan", siteOf(t, "6.8.1"), "--label=shop", "--advisories="+data, "--format=json").stdout
	list := func(s string) []any {
		var inv map[string]any
		if err := json.Unmarshal([]byte(s), &inv); err != nil {
			t.Fatal(err)
		}
		return inv["findings"].([]any)
	}
	gone := list(wrong)[0].(map[string]any)
	gone["installed_version"] = "6.9"
	var inv map[string]any
	if err := json.Unmarshal([]byte(now), &inv); err != nil {
		t.Fatal(err)
	}
	inv["findings"], inv["scanner_version"], inv["collected_at"] = append([]any{gone}, list(now)...), "0.2.0", "2026-12-14T00:00:00Z"
	was, _ := json.Marshal(inv)
	older, newer := t.TempDir(), t.TempDir()
	old, new := filepath.Join(older, "shop.json"), filepath.Join(newer, "shop.json")
	if os.WriteFile(old, was, 0o600) != nil || os.WriteFile(new, []byte(now), 0o600) != nil {
		t.Fatal("cannot write")
	}
	for _, args := range [][]string{{old, new}, {older, newer}, {older, newer, "--format=markdown"}, {older, newer, "--format=json"}} {
		r := runCmd(append([]string{"fleet", "diff"}, args...)...)
		out := flatten(strings.ReplaceAll(r.stdout+r.stderr, `\`, ""))
		if r.code != exitOK || !strings.Contains(out, "findings shown as resolved may have been wrong") || strings.Contains(out, "shown as new") {
			t.Errorf("%v: exit code %d:\n%s", args, r.code, out)
		}
	}
}
