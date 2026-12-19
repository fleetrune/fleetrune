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
	if r.code != 5 || !strings.Contains(r.stdout, `"schema_version": "1.2"`) || !strings.Contains(r.stdout, `"update_advice": {`) ||
		!strings.Contains(r.stdout, `"composer_development_left_out": false`) {
		t.Fatalf("with advisories: %d %s", r.code, r.stderr)
	}
}

// TestCoreChecksumsWithoutDevelopment: --core-checksums and --no-composer-dev
// both call for 1.2 and fill their own fields of the one file.
func TestCoreChecksumsWithoutDevelopment(t *testing.T) {
	scanSupported(t)
	core := sites + "/bedrock/web/wp/wp-includes/version.php"
	data, err := os.ReadFile(core)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "checksums-6.6.2.json")
	if err := os.WriteFile(file, fmt.Appendf(nil, `{"checksums":{"wp-includes/version.php":"%x"}}`, md5.Sum(data)), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCmd("scan", sites+"/bedrock", "--include-composer", "--no-composer-dev", "--core-checksums="+file, "--format=json")
	var inv struct {
		SchemaVersion string `json:"schema_version"`
		LeftOut       bool   `json:"composer_development_left_out"`
		Core          *struct {
			Compared int `json:"compared"`
		} `json:"core_checksums"`
		Composer []struct {
			Group string `json:"group"`
		} `json:"composer"`
		Checks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &inv); err != nil || r.code != 0 {
		t.Fatalf("exit %d, %v\n%s", r.code, err, r.stderr)
	}
	if inv.SchemaVersion != "1.2" || !inv.LeftOut || inv.Core == nil || inv.Core.Compared != 1 || len(inv.Checks) != 6 || inv.Checks[5].Status != "ok" {
		t.Errorf("both options: %s", r.stdout)
	}
	for _, p := range inv.Composer {
		if p.Group == "development" {
			t.Errorf("development package listed: %s", r.stdout)
		}
	}
	for _, f := range []string{"text", "markdown"} {
		out := runCmd("scan", sites+"/bedrock", "--include-composer", "--no-composer-dev", "--core-checksums="+file, "--format="+f, "--no-color").stdout
		if !strings.Contains(out, "--no-composer-dev") || !strings.Contains(out, "Compared 1 of 1 listed files") {
			t.Errorf("%s:\n%s", f, out)
		}
	}
}

func TestCoreChecksumReports(t *testing.T) {
	dir := siteOf(t, "6.9")
	if err := os.WriteFile(filepath.Join(dir, "index.php"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	version, err := os.ReadFile(filepath.Join(dir, policy.CoreVersionFile))
	if err != nil {
		t.Fatal(err)
	}
	path := tempFile(t, "data.json", fmt.Sprintf(`{"checksums":{"6.9.0":{"wp-includes/version.php":"%x","index.php":"%s","wp-login.php":"%s"}}}`, md5.Sum(version), emptyMD5, emptyMD5))
	r := runCmd("scan", dir, "--core-checksums="+path, "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, `"findings": null`) || !strings.Contains(r.stdout, `"different": 1`) || !strings.Contains(r.stdout, `"missing": 1`) {
		t.Fatalf("code %d: %s%s", r.code, r.stderr, r.stdout)
	}
	// This dataset has no critical finding. Differences and missing files
	// alone do not trip a threshold for findings.
	const advice = "../../testdata/advisories/sample-update-advice.json"
	checked := runCmd("scan", dir, "--core-checksums="+path, "--advisories="+advice, "--fail-on=critical")
	if checked.code != exitOK {
		t.Fatalf("with --fail-on: %d %s", checked.code, checked.stderr)
	}
	saved := tempFile(t, "inventory.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		scan := runCmd("scan", dir, "--core-checksums="+path, "--format="+format)
		report := runCmd("report", saved, "--format="+format)
		if scan.code != 0 || strings.Contains(scan.stdout, "PARTIAL SCAN") || report.code != 0 || report.stdout != scan.stdout {
			t.Errorf("%s: %+v %+v", format, scan, report)
		}
		flat := strings.Join(strings.Fields(strings.ReplaceAll(scan.stdout, "\\", "")), " ")
		for _, part := range []string{
			"differs from the checksum in the supplied file",
			"index.php",
			"wp-login.php",
			"clean copy",
			"reinstall core",
		} {
			if !strings.Contains(flat, part) {
				t.Errorf("%s lacks %q: %s", format, part, flat)
			}
		}
	}
	if view := runCmd("fleet", "summary", saved, "--format=json"); !strings.Contains(view.stdout, `"sites_with_core_differences": 1`) {
		t.Errorf("summary: %+v", view)
	}
	for _, format := range []string{"text", "markdown"} {
		if view := runCmd("fleet", "summary", saved, "--format="+format); !strings.Contains(flatten(view.stdout), "Core files differ or are missing on 1 site") {
			t.Errorf("no checksum warning in %s", format)
		}
	}
	for _, change := range [][2]string{
		{`"different": 1`, `"different": 0`},
		{`"missing": 1`, `"missing": 10001`},
		{"wp-login.php", "wp-config.php"},
		{"wp-login.php", "index.php"},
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

func TestChecksumReportPathLimit(t *testing.T) {
	dir := siteOf(t, "6.9")
	paths := map[string]string{}
	for prefix, n := range map[string]int{"changed": 20, "missing": 21, "excluded": 23} {
		for i := 1; i <= n; i++ {
			path := fmt.Sprintf("wp-admin/%s%d.php", prefix, i)
			switch prefix {
			case "changed":
				if err := os.WriteFile(filepath.Join(dir, path), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "excluded":
				path += ".xyz"
			}
			paths[path] = emptyMD5
		}
	}
	b, _ := json.Marshal(paths)
	flag := "--core-checksums=" + tempFile(t, "6.9.json", `{"checksums":`+string(b)+"}")
	r := runCmd("scan", dir, flag, "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, "missing21.php") || !strings.Contains(r.stdout, "excluded23.php.xyz") {
		t.Fatalf("incomplete JSON: %d %s", r.code, r.stderr)
	}
	saved := tempFile(t, "one.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		scan := runCmd("scan", dir, flag, "--format="+format)
		report := runCmd("report", saved, "--format="+format)
		if scan.code != 0 || report.code != 0 || report.stdout != scan.stdout {
			t.Errorf("%s: scan and report differ: %s %s", format, scan.stderr, report.stderr)
		}
		out := flatten(strings.ReplaceAll(scan.stdout, "\\", ""))
		for _, prefix := range []string{"changed", "missing", "excluded"} {
			if strings.Count(out, "wp-admin/"+prefix) != 20 || !strings.Contains(out, prefix+"20.php") ||
				strings.Contains(out, prefix+"21.php") || strings.Index(out, prefix+"2.php") > strings.Index(out, prefix+"10.php") {
				t.Errorf("%s: expected the first 20 %s paths in natural order", format, prefix)
			}
		}
		if strings.Count(out, " more not shown") != 2 || !strings.Contains(out, "1 more not shown") || !strings.Contains(out, "3 more not shown") {
			t.Errorf("%s: missing omitted path counts", format)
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
	if r.code != 1 || !strings.Contains(r.stdout, "release_mismatch") {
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
		if strings.Contains(r.stderr, "See ") || tc.reason == "limit_reached" && (!strings.Contains(r.stdout, `"too_large": 1`) || !strings.Contains(r.stdout, tc.path)) {
			t.Errorf("%s: %s %s", tc.path, r.stdout, r.stderr)
		}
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
	if r := runCmd("scan", sites+"/standard", "--core-checksums="+file); r.code != 0 || !strings.Contains(r.stdout, "CORE FILES") {
		t.Errorf("%+v", r)
	}
}

func TestChecksumGate(t *testing.T) {
	scanSupported(t)
	file := tempFile(t, "checksums-6.7.1.json", `{"checksums":{"wp-includes/version.php":"`+emptyMD5+`","index.php":"`+emptyMD5+`"}}`)
	for _, tc := range []struct {
		gate string
		code int
	}{{"", 1}, {"checksums", 5}, {"high,checksums", 2}, {"checksums,checksums", 2}} {
		args := []string{"scan", sites + "/standard", "--core-checksums=" + file, "--format=json"}
		if tc.gate != "" {
			args = append(args, "--fail-on="+tc.gate)
		}
		r := runCmd(args...)
		if r.code != tc.code || tc.code != 2 && (!strings.Contains(r.stdout, `"reason": "release_mismatch"`) || !strings.Contains(r.stdout, `"different": 2`) || !strings.Contains(r.stdout, `"status": "partial"`)) {
			t.Errorf("%s: %d %s", tc.gate, r.code, r.stderr)
		}
	}
	r := runCmd("scan", sites+"/standard", "--core-checksums="+file)
	if !strings.Contains(flatten(r.stdout), "version.php differs from the supplied file") || !strings.Contains(r.stdout, "PARTIAL SCAN") || !strings.Contains(r.stdout, "index.php") {
		t.Errorf("%s", r.stdout)
	}
	if r := runCmd("scan", sites+"/standard", "--core-checksums="+file, "--advisories="+sample, "--fail-on=checksums,critical"); r.code != 5 {
		t.Errorf("%+v", r)
	}
}

func TestChecksumDirectory(t *testing.T) {
	dir := siteOf(t, "6.9")
	v := filepath.Join(dir, policy.CoreVersionFile)
	data := []byte("<?php /* $wp_local_package = 'sv_SE'; */ $wp_version = '6.9'; $wp_local_package = 'fi';")
	if err := os.WriteFile(v, data, 0600); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(d, name)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	wrong := write("checksums-6.9-sv_SE.json", `{"checksums":{"wp-includes/version.php":"`+emptyMD5+`"}}`)
	write("checksums-6.9-fi.json", fmt.Sprintf(`{"checksums":{"wp-includes/version.php":"%x"}}`, md5.Sum(data)))
	write("other.json", "unrelated")
	write("checksums-6.7.1.json", `{"6.7.1":{"wp-login.php":"`+emptyMD5+`"}}`)
	for _, tc := range []struct {
		site, path, want string
		code             int
	}{
		{dir, wrong, `"reason": "locale_mismatch"`, 1},
		{dir, d, `"compared": 1`, 0},
		{sites + "/bedrock", d, `"reason": "no_checksums_for_version"`, 1},
	} {
		r := runCmd("scan", tc.site, "--core-checksums="+tc.path, "--format=json", "--fail-on=checksums")
		if r.code != tc.code || !strings.Contains(r.stdout, tc.want) {
			t.Errorf("%s: %d %s", tc.want, r.code, r.stderr)
		}
	}
	r := runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "out"), dir, sites+"/standard", sites+"/bedrock", "--core-checksums="+d, "--fail-on=checksums")
	if r.code != 5 || !strings.Contains(r.stdout, "1 missing") {
		t.Errorf("%+v", r)
	}
	if err := os.Symlink(v, filepath.Join(d, "checksums-unsafe.json")); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", dir, "--core-checksums="+d); r.code != 2 || !strings.Contains(r.stderr, "outside") || !strings.Contains(r.stderr, "checksums-unsafe.json") {
		t.Errorf("%+v", r)
	}
	if r := runCmd("scan", dir, "--core-checksums="+write("checksums-6.9 (1).json", `{"checksums":{"index.php":"`+emptyMD5+`"}}`)); r.code != 2 || !strings.Contains(r.stderr, "checksums-VERSION.json") {
		t.Errorf("%+v", r)
	}

}

func TestChecksumFleetChanges(t *testing.T) {
	dir := siteOf(t, "6.9")
	scan := func(n int) string {
		paths := map[string]string{}
		for i := 1; i <= n; i++ {
			paths[fmt.Sprintf("wp-admin/%d.php", i)] = emptyMD5
		}
		b, _ := json.Marshal(paths)
		file := tempFile(t, "6.9.json", `{"checksums":`+string(b)+"}")
		r := runCmd("scan", dir, "--label=one", "--format=json", "--core-checksums="+file)
		if r.code != 0 {
			t.Fatalf("scan: %d %s", r.code, r.stderr)
		}
		if n > 20 && strings.Contains(r.stdout, `"missing": 21`) && (!strings.Contains(r.stdout, "wp-admin/21.php") ||
			!strings.Contains(r.stdout, "wp-admin/2.php") || strings.Index(r.stdout, "wp-admin/2.php") > strings.Index(r.stdout, "wp-admin/10.php")) {
			t.Fatal("missing paths beyond 20 or wrong natural order")
		}
		return tempFile(t, "one.json", r.stdout)
	}
	clean := runCmd("scan", sites+"/standard", "--format=json", "--core-checksums="+sums)
	if r := runCmd("fleet", "summary", tempFile(t, "clean.json", clean.stdout)); !strings.Contains(flatten(r.stdout), "0 sites with different or missing core files") {
		t.Errorf("missing count: %+v", r)
	}
	before := scan(20)
	after := scan(21)
	for _, format := range []string{"json", "csv", "markdown", "text"} {
		for _, args := range [][]string{{before, after}, {filepath.Dir(before), filepath.Dir(after), "--new-only"}} {
			r := runCmd(append([]string{"fleet", "diff", "--format=" + format, "--fail-on=checksums"}, args...)...)
			if format == "text" && len(args) == 3 && !strings.Contains(flatten(r.stdout), "Core files checked on 1 site") {
				t.Errorf("no core coverage in %s", r.stdout)
			}
			if r.code != 5 || !strings.Contains(strings.ToLower(r.stdout), "missing") {
				t.Errorf("%+v", r)
			}
		}
	}
	if r := runCmd("fleet", "findings", after, "--fail-on=checksums"); r.code != 5 || !strings.Contains(r.stdout, "one") {
		t.Errorf("%+v", r)
	}
	if r := runCmd("fleet", "summary", after, "--format=csv"); !strings.Contains(r.stdout, "sites_with_core_differences") {
		t.Errorf("%+v", r)
	}
	if err := os.WriteFile(filepath.Join(dir, "wp-admin/2.php"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	fixed := scan(21)
	for _, tc := range []struct {
		old, now string
		code     int
		resolved bool
	}{{after, before, 0, false}, {after, fixed, 0, true}, {fixed, after, 5, false}} {
		r := runCmd("fleet", "diff", tc.old, tc.now, "--fail-on=checksums")
		if r.code != tc.code || strings.Contains(r.stdout, "resolved") != tc.resolved {
			t.Errorf("%+v", r)
		}
	}
}

func TestChecksumBriefCoverage(t *testing.T) {
	scanSupported(t)
	file := tempFile(t, "6.6.2.json", `{"checksums":{"wp-admin/absent.php":"`+emptyMD5+`"}}`)
	r := runCmd("scan", sites+"/bedrock", "--core-checksums="+file, "--advisories="+sample, "--format=json")
	if r.code != 0 {
		t.Fatal(r.stderr)
	}
	b := runCmd("fleet", "brief", tempFile(t, "one.json", r.stdout), "--format=json")
	if b.code != 0 || !strings.Contains(b.stdout, `"incomplete_checks": []`) || strings.Contains(b.stdout, "absent.php") {
		t.Fatalf("%+v", b)
	}
}

func TestChecksumNotRun(t *testing.T) {
	dir := siteOf(t, "6.7.2")
	de := tempFile(t, "checksums-6.7.2-de_DE.json", `{"checksums":{"wp-includes/version.php":"`+emptyMD5+`"}}`)
	en := tempFile(t, "checksums-6.7.2-en_US.json", `{"checksums":{"wp-login.php":"`+emptyMD5+`"}}`)
	before := runCmd("scan", dir, "--core-checksums="+en, "--label=demo", "--format=json")
	if before.code != 0 {
		t.Fatal(before.stderr)
	}
	old := tempFile(t, "demo.json", before.stdout)
	for _, tc := range []struct{ path, reason, want string }{
		{sums, "version_mismatch", "6.7.1"},
		{t.TempDir(), "no_checksums_for_version", "6.7.2"},
		{de, "locale_mismatch", "locale"},
		{filepath.Dir(de), "locale_mismatch", "locale"},
	} {
		flag := "--core-checksums=" + tc.path
		r := runCmd("scan", dir, flag, "--label=demo", "--format=json", "--fail-on=checksums")
		if r.code != 1 || !strings.Contains(r.stdout, `"status": "partial"`) || !strings.Contains(r.stdout, tc.reason) || !strings.Contains(r.stdout, `"core_checksums": null`) {
			t.Errorf("%s: %d %s", tc.reason, r.code, r.stderr)
			continue
		}
		now := tempFile(t, "demo.json", r.stdout)
		for _, format := range []string{"text", "markdown"} {
			scan := runCmd("scan", dir, flag, "--label=demo", "--format="+format)
			report := runCmd("report", now, "--format="+format)
			if scan.code != 1 || report.stdout != scan.stdout || !strings.Contains(scan.stdout, tc.want) || strings.Count(strings.ToLower(scan.stdout), "fetch") != 1 {
				t.Errorf("%s: %+v %+v", tc.reason, scan, report)
			}
		}
		for _, view := range []string{"findings", "summary"} {
			v := runCmd("fleet", view, now)
			if !strings.Contains(v.stdout, "demo") || !strings.Contains(strings.ToLower(v.stdout), "core") || !strings.Contains(strings.ToLower(v.stdout), "partly") {
				t.Errorf("%s: %+v", view, v)
			}
		}
		if v := runCmd("fleet", "findings", now, "--fail-on=checksums"); v.code != 1 {
			t.Errorf("findings: %+v", v)
		}
		// In CSV there may be no finding rows. The warning still names
		// the site and the lost check on stderr.
		for _, args := range [][]string{{"findings", now}, {"diff", filepath.Dir(old), filepath.Dir(now), "--new-only"}} {
			v := runCmd(append([]string{"fleet", args[0], "--format=csv", "--fail-on=checksums"}, args[1:]...)...)
			if v.code != 1 || !strings.Contains(v.stderr, "demo") || !strings.Contains(v.stderr, tc.reason) {
				t.Errorf("CSV: %d %s", v.code, v.stderr)
			}
		}
		for _, args := range [][]string{{old, now}, {filepath.Dir(old), filepath.Dir(now), "--new-only"}} {
			v := runCmd(append([]string{"fleet", "diff", "--fail-on=checksums"}, args...)...)
			if v.code != 1 || !strings.Contains(v.stdout+v.stderr, tc.reason) {
				t.Errorf("diff: %+v", v)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(de), filepath.Base(en)), []byte(`{"checksums":{"wp-login.php":"`+emptyMD5+`"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", dir, "--core-checksums="+filepath.Dir(de)); r.code != 0 || !strings.Contains(r.stdout, "wp-login.php") {
		t.Errorf("implicit en_US: %+v", r)
	}
}

func TestChecksumExclusions(t *testing.T) {
	dir := siteOf(t, "6.9")
	paths := map[string]string{"wp-login.php": emptyMD5, "wp-includes/other.xyz": emptyMD5, "wp-includes/js/dist/vendor/a.js": emptyMD5}
	for i := 0; i < 842; i++ {
		paths[fmt.Sprintf("wp-content/themes/%d.php", i)] = emptyMD5
	}
	b, _ := json.Marshal(paths)
	file := tempFile(t, "6.9.json", `{"checksums":`+string(b)+"}")
	r := runCmd("scan", dir, "--core-checksums="+file)
	out := flatten(r.stdout)
	if r.code != 0 || !strings.Contains(out, "wp-includes/other.xyz was not compared") || strings.Contains(out, "vendor/a.js") || strings.Contains(out, "themes/0.php") || !strings.Contains(out, "843 listed files were not compared") || !strings.Contains(out, "wp-login.php is missing") || strings.Index(out, "wp-login.php is missing") > strings.Index(out, "843 listed") {
		t.Errorf("%s", out)
	}
	for _, path := range []string{"bad", "wp-content/themes/a.php", "wp-includes/js/vendor/a.js"} {
		bad := tempFile(t, "checksums-6.9.json", `{"checksums":{"`+path+`":"`+emptyMD5+`"}}`)
		for _, p := range []string{bad, filepath.Dir(bad)} {
			v := runCmd("scan", dir, "--core-checksums="+p)
			if v.code != 2 || !strings.Contains(v.stderr, filepath.Base(bad)) || !strings.Contains(v.stderr, "core path") || strings.Contains(v.stderr, filepath.Dir(bad)) {
				t.Errorf("%q: %d %s", path, v.code, v.stderr)
			}
		}
	}
}

func TestChecksumCleanCoverage(t *testing.T) {
	dir := siteOf(t, "6.9")
	scan := func(path string) string {
		file := tempFile(t, "6.9.json", `{"checksums":{"`+path+`":"`+emptyMD5+`"}}`)
		r := runCmd("scan", dir, "--core-checksums="+file, "--format=json")
		if r.code != 0 || strings.Contains(r.stdout, "path_results") || !strings.Contains(r.stdout, `"all_examined": true`) || strings.Contains(r.stdout, `"compared": 1`) && strings.Contains(r.stdout, path) {
			t.Errorf("unexpected comparison for %s: %s", path, r.stderr)
		}
		return tempFile(t, "one.json", r.stdout)
	}
	old := scan("wp-login.php")
	for _, path := range []string{"wp-mail.php", "wp-login.php"} {
		if err := os.WriteFile(filepath.Join(dir, path), nil, 0600); err != nil {
			t.Fatal(err)
		}
		r := runCmd("fleet", "diff", old, scan(path), "--fail-on=checksums")
		if r.code != 0 || strings.Contains(r.stdout, "resolved") != (path == "wp-login.php") {
			t.Errorf("%s: %+v", path, r)
		}
	}
}

// A plus in a source build still separates parts in a scan.
func TestChecksumSourceBuild(t *testing.T) {
	dir := siteOf(t, "6.9+0-src")
	file := tempFile(t, "6.9.json", `{"checksums":{"wp-login.php":"`+emptyMD5+`"}}`)
	r := runCmd("scan", dir, "--core-checksums="+file, "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, `"missing": 1`) {
		t.Errorf("source build: %d %s", r.code, r.stderr)
	}
}
