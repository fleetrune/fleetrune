package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailOnIncomplete(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	for _, tc := range []struct {
		flags []string
		code  int
		why   string
	}{
		{nil, 6, "not checked"},
		{[]string{wp}, 0, ""},
		{[]string{wp, "--include-composer", packages}, 0, ""},
		{[]string{wp, "--include-composer"}, 6, "Composer"},
		{[]string{wp, "--core-checksums=" + sums}, 6, "core checksums"},
		{[]string{wp, "--max-advisory-age=30m"}, 6, "stale"},
	} {
		args := append([]string{"scan", s.dir, "--format=json"}, tc.flags...)
		plain := runCmd(args...)
		strict := runCmd(append(args, "--fail-on=incomplete")...)
		if strict.code != tc.code || !strings.Contains(strict.stderr, tc.why) || strict.stdout == "" || strict.stdout != plain.stdout {
			t.Errorf("%v: exit %d, want %d with unchanged JSON and %q: %s", tc.flags, strict.code, tc.code, tc.why, strict.stderr)
		}
	}
	s.must(os.Remove(s.path("composer.lock")))
	if r := runCmd("scan", s.dir, wp, "--include-composer", "--fail-on=incomplete"); r.code != 6 || !strings.Contains(r.stderr, "Composer") {
		t.Errorf("missing lock: %d %s", r.code, r.stderr)
	}
	s.write("wp-content/plugins/bar/bar.php", "<?php\n/*\nPlugin Name: Bar\n*/\n")
	for _, tc := range []struct {
		level string
		code  int
	}{{"high", 0}, {"high,incomplete", 6}, {"incomplete,medium", 5}, {"incomplete,incomplete", 2}} {
		if r := runCmd("scan", s.dir, wp, "--fail-on="+tc.level); r.code != tc.code {
			t.Errorf("%s: %d %s", tc.level, r.code, r.stderr)
		}
	}
	for _, format := range []string{"text", "md"} {
		file := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp)
		for _, r := range []result{runCmd("scan", s.dir, wp, "--format="+format), runCmd("report", file, "--format="+format)} {
			if r.code != 0 || !strings.Contains(r.stdout, "3 of 4") || !strings.Contains(r.stdout, "unknown: bar") {
				t.Errorf("%s: coverage missing, exit %d %s", format, r.code, r.stderr)
			}
		}
	}
}

func TestIncompleteFleet(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	dir := t.TempDir()
	s.write("wp-content/plugins/bar/bar.php", "<?php\n/*\nPlugin Name: Bar\n*/\n")
	for _, tc := range []struct {
		level string
		code  int
	}{{"incomplete", 6}, {"high,incomplete", 6}, {"incomplete,medium", 5}} {
		for _, args := range [][]string{{"scan-all", "--out=" + dir, wp, s.dir}, {"fleet", "findings", dir, "--min-severity=critical", "--format=json"}} {
			if r := runCmd(append(args, "--fail-on="+tc.level)...); r.code != tc.code || !strings.Contains(r.stderr, "unknown version") {
				t.Errorf("%v %s: %d %s", args, tc.level, r.code, r.stderr)
			}
		}
	}
	for _, args := range [][]string{{"fleet", "findings", dir, "--min-severity=incomplete"}, {"fleet", "diff", dir, dir, "--fail-on=incomplete"}} {
		if r := runCmd(args...); r.code != 2 {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
}

func TestIncompleteSourceAge(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	for _, opt := range []string{packages, "--exploited=" + exploitedData} {
		key, file, _ := strings.Cut(opt, "=")
		b, err := os.ReadFile(file)
		s.must(err)
		old := strings.ReplaceAll(strings.ReplaceAll(string(b), "2026-12-15", "2026-10-15"), "2026-12-14", "2026-10-14")
		args := []string{wp, "--include-composer", key + "=" + writeFile(t, "old.json", old)}
		if key == "--exploited" {
			args = append(args, packages)
		}
		file = s.scan(filepath.Join(t.TempDir(), "stale.json"), args...)
		for _, cmd := range [][]string{append([]string{"scan", s.dir}, args...), {"fleet", "findings", file}} {
			for _, tc := range []struct {
				level string
				want  int
			}{{"high", 0}, {"high,incomplete", 6}, {"medium,incomplete", 5}} {
				r := runCmd(append(cmd, "--fail-on="+tc.level)...)
				if r.code != tc.want || tc.want == 6 && !strings.Contains(r.stderr, "stale") {
					t.Errorf("%s %s %s: exit %d: %s", key, cmd[0], tc.level, r.code, r.stderr)
				}
			}
		}
	}
}

func TestIncompleteScanAllPrecedence(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	for _, tc := range []struct {
		level string
		want  int
	}{{"incomplete", 4}, {"incomplete,medium", 5}} {
		r := runCmd("scan-all", "--out="+t.TempDir(), "--fail-on="+tc.level, wp, "--core-checksums="+sums, s.dir, sites+"/not-wordpress")
		if r.code != tc.want {
			t.Errorf("%s: exit %d: %s", tc.level, r.code, r.stderr)
		}
	}
}

func TestIncompleteHelp(t *testing.T) {
	for _, topic := range []string{"scan", "scan-all", "fleet", "exit-codes", "ci"} {
		if r := runCmd("help", topic); !strings.Contains(r.stdout, "--fail-on=incomplete") || !strings.Contains(r.stdout, "6") {
			t.Errorf("%s: missing strict mode", topic)
		}
	}
}

func TestCoverageMissingSoftware(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	s.write("composer.lock", `{"packages":[{"name":"wpackagist-plugin/foo","version":"1.0"},{"name":"wpackagist-theme/astra","version":"1.0"}]}`)
	s.must(os.Remove(s.path("wp-content/plugins/foo/foo.php")))
	s.must(os.Remove(s.path("wp-content/themes/astra/style.css")))
	const why = "named in composer.lock but not found on disk"
	file := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp, packages, "--include-composer")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"scan", s.dir, wp, packages, "--include-composer", "--fail-on=incomplete"}, 6, why},
		{[]string{"report", file, "--format=md"}, 0, why},
		{[]string{"fleet", "findings", file, "--fail-on=incomplete"}, 6, "wpackagist-plugin/foo"},
		{[]string{"fleet", "summary", file}, 0, "1 site with gaps"},
		{[]string{"fleet", "brief", file, "--format=md"}, 0, "1 site with gaps"},
		{[]string{"fleet", "brief", file, "--format=json"}, 0, "1 site with gaps"},
	} {
		r := runCmd(tc.args...)
		out := strings.Join(strings.Fields(r.stdout+" "+r.stderr), " ")
		if r.code != tc.code || !strings.Contains(out, tc.want) || tc.args[1] == "brief" && strings.Contains(out, "wpackagist-") {
			t.Errorf("%v: exit %d, want %d and %q: %s", tc.args, r.code, tc.code, tc.want, r.stderr)
		}
	}
}

func TestOptionalComposer(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	const optional = "--include-composer=if-present"
	const strict = "--fail-on=incomplete"
	for _, lock := range []struct {
		body string
		code int
	}{{"", 0}, {gapLock("1.0.0"), 0}, {"{", 6}} {
		if lock.body == "" {
			s.must(os.Remove(s.path("composer.lock")))
		} else {
			s.write("composer.lock", lock.body)
		}
		dir := t.TempDir()
		for _, args := range [][]string{
			{"scan", s.dir, wp, packages, optional, strict},
			{"scan-all", "--out=" + dir, s.dir, wp, packages, optional, strict},
			{"fleet", "findings", dir, strict},
		} {
			r := runCmd(args...)
			if r.code != lock.code || lock.code == 0 && strings.Contains(r.stdout, "Coverage:") {
				t.Errorf("%v: exit %d, want %d: %s", args, r.code, lock.code, r.stderr)
			}
		}
	}
}

func TestCoverageMustUse(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	s.write("wp-content/mu-plugins/loader.php", "<?php\n/*\nPlugin Name: Loader\n*/\n")
	r := runCmd("scan", s.dir, wp, "--fail-on=incomplete")
	if r.code != 0 || !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), "1 must-use plugin has no version header") || !strings.Contains(r.stdout, "loader (must-use plugin)") {
		t.Errorf("exit %d: %s\n%s", r.code, r.stderr, r.stdout)
	}
	file := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp)
	for _, args := range [][]string{
		{"fleet", "findings", file, "--fail-on=incomplete"},
		{"fleet", "summary", file}, {"fleet", "summary", file, "--format=md"},
		{"fleet", "brief", file, "--format=md"}, {"fleet", "brief", file, "--format=json"},
	} {
		r := runCmd(args...)
		if r.code != 0 || strings.Contains(r.stdout+r.stderr, "Coverage: 1 of 1") {
			t.Errorf("%v: exit %d, unexpected coverage: %s", args, r.code, r.stderr)
		}
	}
}

func TestCoverageOptionalLink(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	s.link("composer.lock")
	r := runCmd("scan", s.dir, wp, packages, "--include-composer=if-present", "--fail-on=incomplete", "--format=json")
	if r.code != 6 || !strings.Contains(r.stdout, "symlink_skipped") || strings.Contains(r.stdout, "optional_not_found") {
		t.Errorf("refused lockfile: exit %d: %s", r.code, r.stderr)
	}
}

func TestCoverageSiteNames(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	s.write("wp-content/plugins/bar/bar.php", "<?php\n/*\nPlugin Name: Bar\n*/\n")
	dir := t.TempDir()
	for _, suffix := range []string{"a", "b"} {
		label := strings.Repeat("x", 61) + suffix
		s.scan(filepath.Join(dir, suffix+".json"), wp, "--label="+label)
	}
	r := runCmd("fleet", "findings", dir, "--fail-on=incomplete")
	if r.code != 6 || !strings.Contains(r.stderr, "xa: ") || !strings.Contains(r.stderr, "xb: ") {
		t.Errorf("indistinguishable gaps: %d %s", r.code, r.stderr)
	}
}

// A record for another version still says something about the slug.
// A missing record says nothing about risk or the completeness of a scan.
func TestNoAdvisoryRecords(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, packages := gapData(t)
	s.write("wp-content/plugins/foo/foo.php", "Plugin Name: Foo\nVersion: 3.0\n")
	s.write("wp-content/plugins/bar/second.php", "Plugin Name: Second\nVersion: 1.0\n")
	s.write("wp-content/mu-plugins/private.php", "Plugin Name: Private\nVersion: 1.0\n")
	for _, format := range []string{"text", "md"} {
		r := runCmd("scan", s.dir, wp, "--format="+format, "--plugin-coverage", "--fail-on=incomplete")
		if r.code != 0 || !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), "Plugin slugs with no advisory record (2): bar, private") {
			t.Errorf("%s: exit %d\n%s", format, r.code, r.stdout+r.stderr)
		}
	}
	for _, args := range [][]string{{"--plugin-coverage"}, {wp, "--format=json", "--plugin-coverage"}} {
		if r := runCmd(append([]string{"scan", s.dir}, args...)...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	for _, args := range [][]string{{wp}, {packages, "--include-composer", "--plugin-coverage"}} {
		r := runCmd(append([]string{"scan", s.dir}, args...)...)
		if strings.Contains(r.stdout, "no advisory record") {
			t.Errorf("no WordPress dataset: %s", r.stdout)
		}
	}
	file := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp)
	if r := runCmd("report", file); r.code != 0 || strings.Contains(r.stdout, "no advisory record") {
		t.Errorf("saved findings cannot establish slug coverage: %s", r.stdout)
	}
}

func TestPluginCoverageAlias(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	data, err := os.ReadFile(strings.TrimPrefix(wp, "--advisories="))
	s.must(err)
	s.must(os.RemoveAll(s.path("wp-content/plugins/bar")))
	s.write("wp-content/plugins/hello.php", "Plugin Name: Hello\nVersion: 3.0\n")
	data = []byte(strings.NewReplacer(`"foo"`, `"FOO"`, `"theme"`, `"plugin"`, `"astra"`, `"hello-dolly"`).Replace(string(data)))
	wp = "--advisories=" + writeFile(t, "alias.json", string(data))
	if r := runCmd("scan", s.dir, wp, "--plugin-coverage"); r.code != 0 || !strings.Contains(r.stdout, "Plugin slugs with no advisory record (0)") {
		t.Errorf("alias and case: %d %s", r.code, r.stdout)
	}
}

func TestPluginCoverageReleases(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	s.write("wp-content/plugins/agency-tools/agency-tools.php", "Plugin Name: Tools\nVersion: 1.0\n")
	s.write("wp-content/themes/custom/style.css", "Theme Name: Custom\nVersion: 1.0\n")
	plain := runCmd("scan", s.dir, wp, "--plugin-coverage")
	if plain.code != 0 || !strings.Contains(plain.stdout, "--releases") || !strings.Contains(plain.stdout, "Theme slugs with no advisory record (1): custom") || strings.Contains(plain.stdout, "Check with the publishers") {
		t.Errorf("without releases: %s", plain.stdout)
	}
	for _, cmd := range [][]string{{"scan", s.dir}, {"scan", s.dir, "--format=md"}, {"scan-all", s.dir, "--out=" + t.TempDir()}} {
		r := runCmd(append(cmd, wp, "--plugin-coverage", "--releases="+releaseSample)...)
		out := strings.Join(strings.Fields(r.stdout), " ")
		if r.code != 0 || !strings.Contains(out, "Missing from the public directory and advisory data (2): plugin bar, theme custom") || strings.Contains(out, "plugin agency-tools, plugin bar") {
			t.Errorf("%s: %d %s %s", cmd[0], r.code, out, r.stderr)
		}
	}
}

func TestLocalPluginCoverage(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	s.write("wp-content/plugins/foo/foo.php", "Plugin Name: Foo\nUpdate URI: https://example.org/foo\nVersion: 1.0\n")
	s.write("wp-content/plugins/bar/bar.php", "Plugin Name: Bar\nUpdate URI: https://example.org/bar\nVersion: 1.0\n")
	s.write("wp-content/themes/foo/style.css", "Theme Name: Foo\nVersion: 1.0\n")
	r := runCmd("scan", s.dir, wp, "--plugin-coverage", "--releases="+releaseSample)
	out := strings.Join(strings.Fields(r.stdout), " ")
	for _, want := range []string{"Custom update source and no advisory record (1): plugin bar", "Missing from the public directory and advisory data (1): theme foo"} {
		if r.code != 0 || !strings.Contains(out, want) {
			t.Errorf("missing %s: %s", want, out)
		}
	}
	if r := runCmd("scan", s.dir, wp, "--format=json"); r.code != 0 || !strings.Contains(r.stdout, `"confidence": "low"`) {
		t.Error("a local dataset cannot prove product identity", r)
	}
}
