package main

import (
	"fmt"
	"os"
	"path/filepath"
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
		for _, s := range []string{"Release data known for 5 of 13", "6.7.1 → 6.9", "requires WordPress 6.8", "PHP 8.1", "stale"} {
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
	if r.code != 0 || strings.Contains(r.stdout, "SECRET") || strings.Count(r.stdout, "not_checked_source") != 4 {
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
	var rows strings.Builder
	for i := 0; i < 95; i++ {
		fmt.Fprintf(&rows, `"extra%d":{"latest":"1","requires_wp":null,"requires_php":null,"tested":null,"last_updated":null},`, i)
	}
	path := writeFile(t, "releases.json", strings.Replace(s, `"plugins":{`, `"plugins":{`+rows.String(), 1))
	r := runCmd("scan", sites+"/standard", "--releases="+path, "--format=json")
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || r.code != 0 || !strings.Contains(r.stderr, "99 of 100") {
		t.Fatal(r.code, err, r.stderr)
	}
	var missing, matched bool
	for _, p := range inv.Plugins {
		if p.Release.State == "not_listed" {
			t.Fatal("claimed missing from an incomplete directory")
		}
		missing = missing || p.Release.State == "not_comparable" && p.Release.Latest == nil
		matched = matched || p.Release.State == "update_available"
	}
	if !missing || !matched || !strings.Contains(r.stdout, "not_listed") {
		t.Fatal("wrong coverage for plugins or themes")
	}
	r = runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "out"), "--releases="+path, sites+"/standard", sites+"/bedrock")
	if r.code != 0 || strings.Count(r.stderr, "99 of 100") != 1 {
		t.Fatal(r.code, r.stderr)
	}
}
