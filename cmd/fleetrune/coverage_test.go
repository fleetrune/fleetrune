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
