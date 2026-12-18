package main

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/policy"
)

const sums = "../../testdata/checksums/checksums-6.7.1-en_US.json"
const emptyMD5 = "d41d8cd98f00b204e9800998ecf8427e"

func TestCoreChecksums(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct {
		site, flag string
		code       int
		want       string
	}{
		{"standard", "", 0, `"schema_version": "1.0"`},
		{"standard", "--core-checksums=" + sums, 0, `"compared": 1`},
		{"bedrock", "--core-checksums=" + sums, 1, `"reason": "version_mismatch"`},
	} {
		args := []string{"scan", sites + "/" + tc.site, "--format=json"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		r := runCmd(args...)
		if r.code != tc.code || !strings.Contains(r.stdout, tc.want) || strings.Contains(r.stdout, "core_checksums") != (tc.flag != "") {
			t.Fatalf("%v: %d %s%s", args, r.code, r.stderr, r.stdout)
		}
	}
	r := runCmd("scan", sites+"/standard", "--core-checksums="+sums, "--advisories="+sample, "--format=json", "--fail-on=high")
	if r.code != 5 || !strings.Contains(r.stdout, `"schema_version": "1.2"`) || !strings.Contains(r.stdout, `"update_advice": {`) {
		t.Fatalf("with advisories: %d %s", r.code, r.stderr)
	}
}

func TestCoreChecksumReports(t *testing.T) {
	dir := siteOf(t, "6.9")
	path := tempFile(t, "data.json", `{"checksums":{"6.9.0":{"wp-includes/version.php":"`+emptyMD5+`","wp-login.php":"`+emptyMD5+`"}}}`)
	r := runCmd("scan", dir, "--core-checksums="+path, "--format=json")
	if r.code != 1 || !strings.Contains(r.stdout, `"findings": null`) || !strings.Contains(r.stdout, `"different": 1`) || !strings.Contains(r.stdout, `"missing": 1`) {
		t.Fatalf("code %d: %s%s", r.code, r.stderr, r.stdout)
	}
	// This dataset has no critical finding. Differences and missing files
	// still give exit 1 when a threshold for findings is in force.
	const advice = "../../testdata/advisories/sample-update-advice.json"
	checked := runCmd("scan", dir, "--core-checksums="+path, "--advisories="+advice, "--fail-on=critical")
	if checked.code != exitPartial {
		t.Fatalf("with --fail-on: %d %s", checked.code, checked.stderr)
	}
	saved := tempFile(t, "inventory.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		scan := runCmd("scan", dir, "--core-checksums="+path, "--format="+format)
		report := runCmd("report", saved, "--format="+format)
		if scan.code != 1 || report.code != 0 || report.stdout != scan.stdout {
			t.Errorf("%s: %+v %+v", format, scan, report)
		}
		flat := strings.Join(strings.Fields(strings.ReplaceAll(scan.stdout, "\\", "")), " ")
		for _, part := range []string{
			"differs from the published checksum",
			"wp-includes/version.php",
			"wp-login.php",
			"clean copy",
			"reinstall core",
		} {
			if !strings.Contains(flat, part) {
				t.Errorf("%s lacks %q: %s", format, part, flat)
			}
		}
	}
	if view := runCmd("fleet", "summary", saved, "--format=json"); !strings.Contains(view.stdout, "core_checksums") {
		t.Errorf("summary: %+v", view)
	}
	for _, format := range []string{"text", "markdown"} {
		if view := runCmd("fleet", "summary", saved, "--format="+format); !strings.Contains(view.stdout, "Core checksums") {
			t.Errorf("no checksum warning in %s", format)
		}
	}
	for _, change := range [][2]string{
		{`"different": 1`, `"different": 0`},
		{`"missing": 1`, `"missing": 10001`},
		{"wp-login.php", "wp-config.php"},
		{"wp-login.php", "wp-includes/version.php"},
		{"wp-login.php", "../secret.php"},
		{`"version": "6.9.0"`, `"version": "6.8"`},
		{`"schema_version": "1.2"`, `"schema_version": "1.1"`},
	} {
		bad := tempFile(t, "bad.json", strings.Replace(r.stdout, change[0], change[1], 1))
		if got := runCmd("validate", bad); got.code != 4 {
			t.Errorf("%q accepted: %+v", change, got)
		}
	}
}

func TestChecksumRefusals(t *testing.T) {
	dir := siteOf(t, "6.7.1")
	path := filepath.Join(dir, "checksums-6.7.1.json")
	if err := os.WriteFile(path, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{
		"", path,
		tempFile(t, "bad.json", secret),
		tempFile(t, "plain.json", `{"checksums":{"index.php":"`+emptyMD5+`"}}`),
	} {
		r := runCmd("scan", dir, "--core-checksums="+file)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, secret) || !strings.Contains(r.stderr, "--core-checksums") {
			t.Errorf("%+v", r)
		}
	}
	out := filepath.Join(t.TempDir(), "out")
	list := tempFile(t, "sites", "one\t"+sites+"/standard\t--core-checksums="+path+"\ntwo\t"+dir+"\n")
	r := runCmd("scan-all", "--sites-file="+list, "--out="+out)
	if _, err := os.Stat(out); !os.IsNotExist(err) || r.code != 2 || !strings.Contains(r.stderr, "outside") {
		t.Fatalf("inside another site: %+v", r)
	}
	r = runCmd("scan", dir, "--dry-run", "--core-checksums=absent.json")
	if r.code != 0 || !strings.Contains(r.stdout, "wp-admin/") || !strings.Contains(r.stdout, "absent.json") {
		t.Errorf("dry run: %+v", r)
	}
}

func TestSiteChecksums(t *testing.T) {
	scanSupported(t)
	path := tempFile(t, "checksums-6.6.2.json", `{"checksums":{"wp-includes/version.php":"`+emptyMD5+`"}}`)
	out := filepath.Join(t.TempDir(), "out")
	list := tempFile(t, "sites", "one\t"+sites+"/standard\ntwo\t"+sites+"/bedrock\t--content-dir=web/app --core-checksums="+path+"\n")
	r := runCmd("scan-all", "--out="+out, "--sites-file="+list, "--core-checksums="+sums)
	if r.code != 1 {
		t.Fatalf("%+v", r)
	}
	for name, n := range map[string]int{"one": 0, "two": 1} {
		b, err := os.ReadFile(filepath.Join(out, name+".json"))
		var inv struct {
			Result struct{ Compared, Different int } `json:"core_checksums"`
		}
		if err != nil || json.Unmarshal(b, &inv) != nil || inv.Result.Compared != 1 || inv.Result.Different != n {
			t.Errorf("%s: %v %s", name, err, b)
		}
	}
}

func TestSiteChecksumLimit(t *testing.T) {
	scanSupported(t)
	var sitesFile strings.Builder
	for i := 0; i <= policy.MaxChecksumFiles; i++ {
		fmt.Fprintf(&sitesFile, "demo%d\t%s/standard\t--core-checksums=6.%d.json\n", i, sites, i)
	}
	list := tempFile(t, "sites", sitesFile.String())
	out := filepath.Join(t.TempDir(), "out")
	r := runCmd("scan-all", "--sites-file="+list, "--dry-run", "--out="+out)
	if r.code != 2 || !strings.Contains(r.stderr, "different --core-checksums") {
		t.Fatalf("%+v", r)
	}
}

func TestChecksumHostileSite(t *testing.T) {
	dir := siteOf(t, "6.9")
	outside := tempFile(t, "secret.php", secret)
	for _, p := range []string{"wp-login.php", "wp-admin/link"} {
		if err := os.Symlink(outside, filepath.Join(dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	big := filepath.Join(dir, "wp-includes/large.php")
	if err := os.WriteFile(big, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, 1<<32); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, reason string }{
		{"wp-login.php", "symlink_skipped"},
		{"wp-admin/link/index.php", "symlink_skipped"},
		{"wp-includes/large.php", "limit_reached"},
	} {
		file := tempFile(t, "6.9.json", `{"checksums":{"`+tc.path+`":"`+emptyMD5+`"}}`)
		r := runCmd("scan", dir, "--core-checksums="+file, "--format=json")
		if r.code != 1 || !strings.Contains(r.stdout, `"compared": 0`) || !strings.Contains(r.stdout, tc.reason) || strings.Contains(r.stdout+r.stderr, secret) {
			t.Errorf("%s: %d %s", tc.path, r.code, r.stderr)
		}
	}
}

// Run with GODEBUG=fips140=only. Refuse the option before reading the site
// when the Go runtime does not permit the published algorithm.
func TestMD5Unavailable(t *testing.T) {
	if _, err := md5.New().Write(nil); err == nil {
		t.Skip("MD5 is available")
	}
	r := runCmd("scan", sites+"/standard", "--core-checksums="+sums)
	if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "MD5 is disabled") {
		t.Fatalf("%+v", r)
	}
}

func TestChecksumSymlinkInput(t *testing.T) {
	scanSupported(t)
	file := filepath.Join(t.TempDir(), "6.7.1.json")
	target, err := filepath.Abs(sums)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", sites+"/standard", "--core-checksums="+file); r.code != 2 || r.stdout != "" {
		t.Errorf("%+v", r)
	}
}
