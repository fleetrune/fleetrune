package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/report"
)

const releaseSample = "../../testdata/advisories/sample-releases.json"

func TestReleaseScan(t *testing.T) {
	scanSupported(t)
	run := func(format string) result {
		return runAt(at("2026-12-24", "00:00:00"), nil, false, "scan", sites+"/standard", "--releases="+releaseSample, "--format="+format)
	}
	r := run("json")
	if r.code != 0 || !strings.Contains(r.stderr, "release data") || strings.Contains(r.stdout, "/advisories/") {
		t.Fatal(r)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || inv.SchemaVersion != "1.2" {
		t.Fatal(err)
	}
	for _, s := range []string{"update_available", "newer_than_listed", "up_to_date", "not_checked_source", "not_listed", `"age": 777600`, `"file": "sample-releases.json"`} {
		if !strings.Contains(r.stdout, s) {
			t.Error(s)
		}
	}
	for _, f := range []string{"text", "markdown"} {
		out := run(f)
		flat := strings.Join(strings.Fields(out.stdout), " ")
		for _, s := range []string{"Compared with WordPress.org: 4", "Not in the directory: 5", "Not checked (own update source, must-use, uncertain): 4", "6.7.1 → 6.9", "requires WordPress 6.8", "PHP 8.1", "stale"} {
			if !strings.Contains(flat, s) {
				t.Errorf("%s lacks %s: %s", f, s, flat)
			}
		}
	}
	for _, bad := range []string{strings.Replace(r.stdout, "update_available", "up_to_date", 1), strings.Replace(r.stdout, "sample-releases.json", "../secret", 1), strings.Replace(r.stdout, "777600", "1", 1), strings.Replace(r.stdout, "not_checked_source", "not_listed", 1)} {
		if _, err := report.Decode(strings.NewReader(bad)); err == nil {
			t.Error("accepted inconsistent release comparison")
		}
	}
}

func TestReleaseIdentity(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wp-content/themes/agency-base/style.css"), []byte("Theme Name: Base\nUpdate URI: https://wordpress.org.example.org/SECRET\nVersion: 1.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := runCmd("scan", dir, "--releases="+releaseSample, "--format=json")
	if r.code != 0 || strings.Contains(r.stdout, "SECRET") || strings.Count(r.stdout, "not_checked_source") != 5 {
		t.Fatal(r)
	}
	inside := filepath.Join(dir, "releases.json")
	data, _ := os.ReadFile(releaseSample)
	if err := os.WriteFile(inside, data, 0600); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", dir, "--releases="+inside); r.code != 2 || !strings.Contains(r.stderr, "outside") {
		t.Fatal(r)
	}
	if r := runCmd("scan", dir, "--releases=missing", "--dry-run"); r.code != 0 || !strings.Contains(r.stdout, "missing") {
		t.Fatal(r)
	}
	if r := runCmd("scan", dir, "--max-release-age=0d", "--releases="+releaseSample); r.code != 2 {
		t.Fatal(r)
	}
}

func TestReleaseBatchOutside(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	root := filepath.Join(dir, "second")
	if err := os.CopyFS(root, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(releaseSample)
	if err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "releases.json")
	if err := os.WriteFile(inside, data, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "external.json")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	r := runCmd("scan-all", "--out="+out, "--releases="+link, sites+"/standard", root)
	if _, err := os.Stat(out); !os.IsNotExist(err) || r.code != 2 || !strings.Contains(r.stderr, "outside") {
		t.Fatalf("%v: %+v", err, r)
	}
}

func TestReleaseFleet(t *testing.T) {
	scanSupported(t)
	dir := filepath.Join(t.TempDir(), "results")
	r := runCmd("scan-all", "--out="+dir, "--releases="+releaseSample, sites+"/standard", sites+"/bedrock")
	if r.code != 0 || !strings.Contains(r.stdout, "Updates") {
		t.Fatal(r)
	}
	for _, format := range []string{"text", "md"} {
		out := runCmd("fleet", "summary", dir, "--format="+format)
		flat := strings.Join(strings.Fields(out.stdout), " ")
		if out.code != 0 || !strings.Contains(flat, "2 sites:") || strings.Index(flat, "Updates:") < strings.Index(flat, "2 sites:") {
			t.Error(format, flat)
		}
	}
	for _, format := range []string{"csv", "md", "json", "text"} {
		r := runCmd("fleet", "updates", dir, "--format="+format)
		if r.code != 0 || !strings.Contains(r.stdout, "6.9") || !strings.Contains(r.stdout, "standard") || !strings.Contains(r.stdout, "agency-tools") {
			t.Fatalf("%s: %+v", format, r)
		}
	}
}

func TestReleaseMissingAndMalformed(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version, want string
		code          int
	}{
		{"", "version_unknown", 0}, {"bad version", "not_comparable", 1}, {"6.9", "newer_than_listed", 0},
	} {
		if err := os.WriteFile(filepath.Join(dir, "wp-content/themes/agency-base/style.css"), []byte("Theme Name: Base\nUpdate URI: https://w.org/theme/agency-base\nVersion: "+tc.version+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		r := runAt(at("2026-12-24", "00:00:00"), nil, false, "scan", dir, "--releases="+releaseSample, "--max-release-age=10d", "--format=json")
		inv, err := report.Decode(strings.NewReader(r.stdout))
		if r.code != tc.code || err != nil || inv.ReleaseData.Stale || inv.Themes[0].Release.State != tc.want {
			t.Fatalf("%q: code %d, %v, %s", tc.version, r.code, err, r.stderr)
		}
	}
}

func TestIncompleteReleaseDirectory(t *testing.T) {
	scanSupported(t)
	data, err := os.ReadFile(releaseSample)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(data), `"complete":true,"records":4,"directory":{"results":4`,
		`"complete":false,"records":99,"directory":{"results":100`, 1)

	s = strings.Replace(s, `"complete":true,"records":1,"directory":{"results":1`,
		`"complete":false,"records":999,"directory":{"results":1000`, 1)
	for kind, n := range map[string]int{"plugins": 95, "themes": 998} {
		var rows strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&rows, `"extra%d":{"latest":"1","requires_wp":null,"requires_php":null,"tested":null,"last_updated":null},`, i)
		}
		key := `"` + kind + `":{`
		s = strings.Replace(s, key, key+rows.String(), 1)
	}
	path := writeFile(t, "releases.json", s)
	run := func(args ...string) result { return runAt(at("2026-12-16", "00:00:00"), nil, false, args...) }
	r := run("scan", sites+"/standard", "--releases="+path, "--format=json")
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || r.code != 0 {
		t.Fatal(r.code, err, r.stderr)
	}
	if r.stderr != "" {
		t.Error(r.stderr)
	}
	var missing, matched, theme bool
	for _, p := range inv.Plugins {
		if p.Release.State == "not_comparable" {
			t.Error("unlisted plugin counted as not comparable")
		}
		missing = missing || p.Release.State == "not_listed" && p.Release.Latest == nil
		matched = matched || p.Release.State == "update_available"
	}
	for _, th := range inv.Themes {
		theme = theme || th.Release.State == "not_listed" && th.Release.Latest == nil
	}
	if !missing || !matched || !theme {
		t.Error("wrong coverage for plugins or themes")
	}
	for _, bad := range []string{
		strings.Replace(r.stdout, `"records": 99,`, `"records": 98,`, 1),
		strings.Replace(r.stdout, `"results": 1000`, `"results": 998`, 1),
		strings.Replace(r.stdout, `"results": 1000`, `"results": 150001`, 1),
		strings.NewReplacer(`"records": 999`, `"records": 150000`, `"results": 1000`, `"results": 150000`).Replace(r.stdout),
	} {
		if _, err := report.Decode(strings.NewReader(bad)); err == nil {
			t.Error("accepted invalid directory counts")
		}
	}
	saved := writeFile(t, "inventory.json", r.stdout)
	dir := filepath.Join(t.TempDir(), "out")
	for _, out := range []result{
		run("scan", sites+"/standard", "--releases="+path),
		run("report", saved, "--format=markdown"),
		run("scan-all", "--out="+dir, "--releases="+path, sites+"/standard", sites+"/bedrock"),
		run("fleet", "updates", dir),
	} {
		flat := strings.Join(strings.Fields(out.stdout), " ")
		if out.code != 0 || out.stderr != "" || strings.Count(flat, "99.0% of the plugin directory") != 1 || strings.Count(flat, "99.9% of the theme directory") != 1 {
			t.Errorf("%d: %s: %s", out.code, out.stderr, flat)
		}
	}
}

func TestReleaseAge(t *testing.T) {
	scanSupported(t)
	for _, format := range []string{"text", "markdown", "json"} {
		run := func(date string) result {
			return runAt(at(date, "00:00:00"), nil, false, "scan", sites+"/standard", "--releases="+releaseSample, "--format="+format)
		}
		fresh, stale := run("2026-12-22"), run("2026-12-24")
		if fresh.code != 0 || fresh.stderr != "" || stale.code != 0 || strings.Count(stale.stderr, "release data is older than the allowed age") != 1 {
			t.Errorf("%s: fresh %d %q, stale %d %q", format, fresh.code, fresh.stderr, stale.code, stale.stderr)
		}
		if format == "json" {
			continue
		}
		if !strings.Contains(strings.Join(strings.Fields(fresh.stdout), " "), "generated 2026-12-15 00:00 UTC (7 days before this scan)") || strings.Contains(fresh.stdout, "older than the allowed age") {
			t.Error(format, "wrong generation time or age at the limit")
		}
		prefix := "! "
		if format == "markdown" {
			prefix = "> **Warning:** "
		}
		for _, s := range []string{prefix + "The release data was older than the allowed age", "Compared with release data from 2026-12-15 00:00 UTC, 9 days old — newer releases may be missing", "6.7.1 → 6.9"} {
			if !strings.Contains(strings.Join(strings.Fields(stale.stdout), " "), s) {
				t.Error(format, "missing", s)
			}
		}
	}
}

func TestReleaseCoreBranch(t *testing.T) {
	scanSupported(t)
	data, err := os.ReadFile(releaseSample)
	if err != nil {
		t.Fatal(err)
	}
	file := writeFile(t, "data.json", strings.Replace(string(data), `"branches":{`, `"branches":{"6.7":"6.7.13",`, 1))
	scan := func(format string) result {
		return runCmd("scan", sites+"/standard", "--releases="+file, "--format="+format)
	}
	r := scan("json")
	if r.code != 0 || strings.Count(r.stdout, `"branch_latest": "6.7.13"`) != 1 || !strings.Contains(r.stdout, `"latest": "6.9"`) {
		t.Errorf("wrong core versions: %d %s", r.code, r.stderr)
	}
	for _, v := range []string{"6.8.13", "6.7-RC", "7.0", ""} {
		if _, err := report.Decode(strings.NewReader(strings.Replace(r.stdout, "6.7.13", v, 1))); err == nil {
			t.Errorf("accepted branch %q", v)
		}
	}
	for _, format := range []string{"text", "markdown"} {
		if !strings.Contains(strings.Join(strings.Fields(scan(format).stdout), " "), "WordPress 6.7.1: 6.7.13 is the newest 6.7 release; 6.9 is the newest release") {
			t.Error(format, "missing branch comparison")
		}
	}
}

func TestReleaseUncertainIdentity(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	for name, header := range map[string]string{
		"plugins/agency-tools.php":           "Plugin Name: Local\n",
		"themes/group/agency-base/style.css": "Theme Name: Nested\n",
		"themes/agency-base/style.css":       "Theme Name: Child\nTemplate: other\n",
	} {
		path := filepath.Join(dir, "wp-content", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(header+"Version: 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(format string) result {
		return runCmd("scan", dir, "--releases="+releaseSample, "--format="+format)
	}
	r := scan("json")
	doc, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || r.code != 0 {
		t.Fatal(err, r.stderr)
	}
	var reports []string
	for _, format := range []string{"text", "markdown"} {
		out := scan(format)
		if out.code != 0 {
			t.Fatal(out.stderr)
		}
		reports = append(reports, strings.Join(strings.Fields(out.stdout), " "))
	}
	reasons := map[string]string{
		"agency-tools.php":                  "identity uncertain: single-file plugin",
		"agency-tools/agency-tools-cli.php": "identity uncertain: extra plugin entry",
		"agency-base":                       "identity uncertain: child theme",
		"group/agency-base":                 "identity uncertain: nested theme",
	}
	for item := range doc.Installations() {
		id := item.Slug
		if item.EntryID != nil {
			id = *item.EntryID
		}
		x := item.Release
		if reason := reasons[id]; reason != "" {
			if x.State != "not_checked_source" || deref(x.Reason) != reason || x.Latest != nil || x.RequiresWP != nil || x.RequiresPHP != nil {
				t.Error(id, x)
			}
			delete(reasons, id)
			if id == "agency-tools/agency-tools-cli.php" {
				reason = "second plugin file of agency-tools (compared above)"
			}
			for _, flat := range reports {
				if !strings.Contains(flat, id+" ("+item.Type+"): "+reason) {
					t.Error(id, reason)
				}
			}
		} else if id == "hello.php" || id == "agency-tools/agency-tools.php" {
			if x.Latest == nil || x.Reason != nil {
				t.Error(id, x)
			}
		}
	}
	if len(reasons) != 0 {
		t.Error("missing entries", reasons)
	}
	for _, bad := range []string{"SECRET", "identity uncertain: child theme"} {
		if _, err := report.Decode(strings.NewReader(strings.Replace(r.stdout, "identity uncertain: single-file plugin", bad, 1))); err == nil {
			t.Error("accepted wrong reason")
		}
	}
}

func TestReleaseInput(t *testing.T) {
	scanSupported(t)
	data, err := os.ReadFile(releaseSample)
	if err != nil {
		t.Fatal(err)
	}
	for _, date := range []string{"0001-01-01T00:00:00Z", "2002-12-31T23:59:59Z", "2003-01-01T00:00:00Z", "2026-12-16T10:00:00Z", "2026-12-16T10:00:01Z"} {
		path := writeFile(t, "data.json", strings.Replace(string(data), "2026-12-15T00:00:00Z", date, 1))
		valid := date >= "2003" && date <= "2026-12-16T10:00:00Z"
		r := runCmd("scan", sites+"/standard", "--releases="+path)
		if valid && r.code != 0 || !valid && (r.code != 2 || r.stdout != "") {
			t.Errorf("%s: exit %d %s", date, r.code, r.stderr)
		}
	}
	for _, s := range []string{string(data), strings.Replace(strings.Replace(string(data), `"format":"fleetrune-releases",`, "", 1), `"themes":{`, `"format":"fleetrune-releases","themes":{`, 1)} {
		r := runCmd("scan", sites+"/standard", "--advisories="+writeFile(t, "data.json", s))
		if r.code != 2 || !strings.Contains(r.stderr, "--releases=FILE") || strings.Contains(r.stderr, "--exploited=FILE") {
			t.Error(r.stderr)
		}
	}
}

func TestReleaseMainFile(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	for name, header := range map[string]string{
		"agency-loader/start.php":     "Plugin Name: Start\nVersion: 1",
		"agency-loader/shim.php":      "Plugin Name: Shim\nVersion: 1",
		"Hello-Dolly/hello-dolly.php": "Plugin Name: Tools\nVersion: 1",
		"Hello-Dolly/uninstall.php":   "<?php\n/**\n * Plugin Name: Tools\n */",
		"Hello-Dolly/late.php":        strings.Repeat(" ", 8192) + "\n * Plugin Name: Late",
	} {
		path := filepath.Join(dir, "wp-content/plugins", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(header), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const note = "main file unknown: several plugin entries in this folder"
	for _, format := range []string{"text", "markdown", "json"} {
		r := runCmd("scan", dir, "--releases="+releaseSample, "--format="+format)
		flat := strings.Join(strings.Fields(r.stdout), " ")
		if r.code != 0 || strings.Count(flat, note) != 2 || strings.Contains(flat, "late.php") {
			t.Errorf("%s: exit %d, notes %d, %s", format, r.code, strings.Count(flat, note), r.stderr)
		}
		if format != "json" {
			continue
		}
		inv, err := report.Decode(strings.NewReader(r.stdout))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			"agency-loader/start.php":     "update_available",
			"agency-loader/shim.php":      "update_available",
			"Hello-Dolly/hello-dolly.php": "update_available",
			"Hello-Dolly/uninstall.php":   "not_checked_source",
		}
		for _, p := range inv.Plugins {
			if state, ok := want[p.EntryID]; ok && p.Release.State == state {
				delete(want, p.EntryID)
			}
		}
		if len(want) > 0 {
			t.Error(want)
		}
		for _, bad := range []string{strings.Replace(r.stdout, note, "unknown", 1), strings.Replace(r.stdout, `"note": "`+note+`",`, "", 1)} {
			if _, err := report.Decode(strings.NewReader(bad)); err == nil {
				t.Error("accepted wrong or missing note")
			}
		}
	}
}

// A rematch compares advisories only. The release comparison describes the
// release file at collection time and stays exactly as collected.
func TestRematchKeepsReleases(t *testing.T) {
	stored := storedScan(t, at("2026-12-15", "09:00:00"), sites+"/standard", "--releases="+releaseSample, "--advisories="+sample, "--max-advisory-age=3650d")
	before, err := os.ReadFile(stored)
	if err != nil {
		t.Fatal(err)
	}
	old, err := report.Decode(strings.NewReader(string(before)))
	if err != nil || old.ReleaseData == nil {
		t.Fatalf("no release data: %v", err)
	}
	r := runCmd("rematch", stored, "--advisories="+sample, "--max-advisory-age=3650d", "--format=json")
	got := rematchJSON(t, r, exitPartial) // a must-use plugin without a version
	if !reflect.DeepEqual(got.ReleaseData, old.ReleaseData) || !reflect.DeepEqual(got.WordPress.Release, old.WordPress.Release) {
		t.Fatalf("release data changed: %+v", got.ReleaseData)
	}
	for i := range old.Plugins {
		if !reflect.DeepEqual(got.Plugins[i].Release, old.Plugins[i].Release) {
			t.Errorf("plugin %s: %+v", old.Plugins[i].Slug, got.Plugins[i].Release)
		}
	}
	for i := range old.Themes {
		if !reflect.DeepEqual(got.Themes[i].Release, old.Themes[i].Release) {
			t.Errorf("theme %s: %+v", old.Themes[i].Slug, got.Themes[i].Release)
		}
	}
	if got.ReleaseData.Age != 32400 {
		t.Errorf("age no longer counts to collected_at: %d", got.ReleaseData.Age)
	}
	text := runCmd("rematch", stored, "--advisories="+sample, "--max-advisory-age=3650d")
	if flat := strings.Join(strings.Fields(text.stdout), " "); !strings.Contains(flat, "6.7.1 → 6.9") {
		t.Errorf("rematch report lacks the stored updates: %s", flat)
	}
	if r := runCmd("rematch", stored, "--advisories="+sample, "--releases="+releaseSample); r.code != exitUsage {
		t.Errorf("rematch took a release file: %+v", r)
	}
}

// Release comparisons are no vulnerability check: they never count as a
// coverage gap, whatever their state.
func TestReleasesOutsideCoverage(t *testing.T) {
	scanSupported(t)
	when := at("2026-12-24", "00:00:00")
	args := []string{"scan", sites + "/bedrock", "--advisories=" + sample, "--max-advisory-age=3650d", "--fail-on=incomplete", "--format=json"}
	plain := runAt(when, nil, false, args...)
	with := runAt(when, nil, false, append(args, "--releases="+releaseSample)...)
	if plain.code != exitOK || with.code != exitOK || strings.Contains(with.stderr, "--fail-on=incomplete") {
		t.Fatalf("exit %d without and %d with release data: %s", plain.code, with.code, with.stderr)
	}
	for _, s := range []string{`"state": "not_listed"`, `"state": "not_checked_source"`, `"state": "update_available"`, `"stale": true`} {
		if !strings.Contains(with.stdout, s) {
			t.Errorf("the scan lacks %s, so the test proves nothing", s)
		}
	}
}

func TestReleaseComparedEntry(t *testing.T) {
	scanSupported(t)
	data, err := os.ReadFile(releaseSample)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(data), "\"latest\":\"2.1\"", "\"latest\":\"2.0.0\"", 1)
	s = strings.Replace(s, "v4.2.0", "4.3.0", 1)
	s = strings.Replace(s, "\"branches\":{", "\"branches\":{\"6.7\":\"6.7.13\",", 1)
	for _, format := range []string{"text", "markdown"} {
		r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--releases="+writeFile(t, "data.json", s), "--format="+format)
		has(t, format, r.stdout, "second plugin file of agency-tools (compared with WordPress.org)", "4.2.1 clears the known findings", "6.7.2 clears the known findings")
		if strings.Contains(r.stdout, "compared above") {
			t.Errorf("%s: no agency-tools update above", format)
		}
	}
}

func TestUpdatesDefault(t *testing.T) {
	scanSupported(t)
	dir := filepath.Join(t.TempDir(), "out")
	if r := runCmd("scan-all", "--out="+dir, "--releases="+releaseSample, sites+"/standard", sites+"/bedrock"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	for _, format := range []string{"text", "md"} {
		r := runCmd("fleet", "updates", dir, "--format="+format)
		if r.code != 0 || !strings.Contains(r.stdout, "3 updates on 2 sites") || strings.Count(r.stdout, "agency-tools") != 1 ||
			strings.Contains(r.stdout, "acme-premium") || !strings.Contains(r.stdout, "--all") {
			t.Errorf("%s: %s %s", format, r.stdout, r.stderr)
		}
		all := runCmd("fleet", "updates", dir, "--format="+format, "--all")
		if all.code != 0 || !strings.Contains(all.stdout, "acme-premium") || strings.Count(all.stdout, "agency-tools") != 1 {
			t.Errorf("all: %s %s", all.stdout, all.stderr)
		}
		_, agency, _ := strings.Cut(all.stdout, "agency-tools")
		agency, _, _ = strings.Cut(agency, "plugin ")
		if strings.Count(agency, "2.0.0 (1)") != 1 {
			t.Errorf("repeated extra entry: %s", all.stdout)
		}
		if format == "text" {
			for _, line := range strings.Split(r.stdout+all.stdout, "\n") {
				if len([]rune(line)) > 100 {
					t.Errorf("long line: %s", line)
				}
			}
		}
	}
}

func TestUpdatesExports(t *testing.T) {
	scanSupported(t)
	dir := filepath.Join(t.TempDir(), "out")
	if r := runCmd("scan-all", "--out="+dir, "--releases="+releaseSample, sites+"/standard"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	for _, format := range []string{"json", "csv"} {
		r := runCmd("fleet", "updates", dir, "--format="+format)
		all := runCmd("fleet", "updates", dir, "--format="+format, "--all")
		if r.code != 0 || !strings.Contains(r.stdout, "agency-tools") || strings.Contains(r.stdout, "acme-premium") ||
			all.code != 0 || !strings.Contains(all.stdout, "acme-premium") {
			t.Errorf("%s: %s %s", format, r.stdout, all.stderr)
		}
	}
}

func TestUpdatesSince(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	old, now := filepath.Join(dir, "old"), filepath.Join(dir, "now")
	for _, out := range []string{old, now} {
		args := []string{"scan-all", "--out=" + out, "--releases=" + releaseSample, sites + "/bedrock"}
		if out == now {
			args = append(args, sites+"/standard")
		}
		if r := runCmd(args...); r.code != 0 {
			t.Fatal(r.stderr)
		}
	}
	r := runCmd("fleet", "updates", now, "--since="+old)
	if r.code != 5 || !strings.Contains(r.stdout, "new since the previous run") ||
		strings.Count(r.stdout, "standard*") != 2 || strings.Contains(r.stdout, "bedrock*") {
		t.Errorf("new site: %d %s %s", r.code, r.stdout, r.stderr)
	}
	if r := runCmd("fleet", "updates", now, "--since="+now); r.code != 0 || strings.Contains(r.stdout, "new since the previous run") {
		t.Errorf("unchanged: %+v", r)
	}
	if r := runCmd("fleet", "updates", now, "--since="+sites+"/standard/missing"); r.code != exitFatal {
		t.Errorf("missing directory: %+v", r)
	}
}

func TestUpdatesFreshness(t *testing.T) {
	scanSupported(t)
	scan := func(label, limit string) string {
		t.Helper()
		r := runAt(at("2026-12-24", "00:00:00"), nil, false, "scan", sites+"/bedrock", "--label="+label,
			"--releases="+releaseSample, "--max-release-age="+limit, "--format=json")
		if r.code != 0 {
			t.Fatal(r.stderr)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, label+".json"), []byte(r.stdout), 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	fresh, stale := scan("shop", "10d"), scan("news", "7d")
	empty := t.TempDir()
	const warning = "news: not counted: release data is stale (2026-12-15, 9 days)"
	for _, tc := range []struct {
		name string
		dirs []string
		old  string
		code int
		want string
		warn bool
	}{
		{"fresh", []string{fresh}, empty, 5, "1 update on 1 site", false},
		{"stale", []string{stale}, empty, 3, "0 confirmed updates (release data stale). 1 update from stale data not counted.", true},
		{"mixed", []string{fresh, stale}, scan("other", "10d"), 5, "shop*", true},
		{"unchanged", []string{fresh}, fresh, 0, "1 update on 1 site", false},
		{"confirmed after stale", []string{fresh}, scan("shop", "7d"), 5, "shop*", false},
		{"unchanged and stale", []string{fresh, stale}, fresh, 3, "1 confirmed update on 1 site. 1 update from stale data not counted.", true},
	} {
		for _, format := range []string{"text", "markdown"} {
			args := append([]string{"fleet", "updates", "--since=" + tc.old, "--format=" + format}, tc.dirs...)
			r := runCmd(args...)
			out := strings.Join(strings.Fields(strings.ReplaceAll(r.stdout, "\\", "")), " ")
			if r.code != tc.code || !strings.Contains(out, tc.want) || strings.Contains(out, warning) != tc.warn ||
				strings.Contains(out, "news*") || !strings.Contains(out, "6.9") {
				t.Errorf("%s %s: %d %s %s", tc.name, format, r.code, r.stdout, r.stderr)
			}
		}
	}
	for _, view := range []string{"updates", "summary"} {
		r := runCmd("fleet", view, fresh, stale)
		if r.code != 0 || !strings.Contains(r.stdout, "2 updates on 2 sites") || !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), "stale release data: news") || strings.Contains(r.stdout, "not counted") {
			t.Errorf("%s: %+v", view, r)
		}
	}
}
