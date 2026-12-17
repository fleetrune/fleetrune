package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gapSite is a WordPress directory that a test can damage between two scans.
type gapSite struct {
	t   *testing.T
	dir string
}

// The advisory data of these tests: foo 1.0, astra 1.0 and acme/lib 1.0.0 have
// a finding each.
const gapNow = "2026-12-15T09:00:00Z"

func newGapSite(t *testing.T) gapSite {
	t.Helper()
	s := gapSite{t, t.TempDir()}
	s.write("wp-includes/version.php", "<?php\n$wp_version = '6.8';\n")
	s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\nVersion: 1.0\n*/\n")
	s.write("wp-content/plugins/bar/bar.php", "<?php\n/*\nPlugin Name: Bar\nVersion: 1.0\n*/\n")
	s.write("wp-content/themes/astra/style.css", "/*\nTheme Name: Astra\nVersion: 1.0\n*/\n")
	s.write("composer.lock", gapLock("1.0.0"))
	return s
}

func gapLock(version string) string {
	return `{"packages":[{"name":"acme/lib","version":"` + version + `"},{"name":"acme/other","version":"1.0.0"}],"packages-dev":[]}`
}

func (s gapSite) path(rel string) string { return filepath.Join(s.dir, filepath.FromSlash(rel)) }

func (s gapSite) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s gapSite) write(rel, text string) {
	s.t.Helper()
	s.must(os.MkdirAll(filepath.Dir(s.path(rel)), 0o755))
	s.must(os.WriteFile(s.path(rel), []byte(text), 0o644))
}

// shut takes away the right to read a folder, until the test ends.
func (s gapSite) shut(rel string) {
	s.t.Helper()
	if os.Geteuid() == 0 {
		s.t.Skip("root can read every folder")
	}
	s.must(os.Chmod(s.path(rel), 0))
	s.t.Cleanup(func() { _ = os.Chmod(s.path(rel), 0o755) })
}

// link replaces a folder by a symbolic link to where it was moved.
func (s gapSite) link(rel string) {
	s.t.Helper()
	to := s.path("elsewhere-" + filepath.Base(rel))
	s.must(os.Rename(s.path(rel), to))
	s.must(os.Symlink(to, s.path(rel)))
}

// gapData writes the two datasets and returns the flags that use them.
func gapData(t *testing.T) (wordpress, packages string) {
	t.Helper()
	rec := func(id, typ, slug, to, more string) string {
		return fmt.Sprintf(`{"id":%q,"type":%q,"slug":%q,"title":"T","cve":null,"cvss":null,"severity":"medium","affected":[{"from":"","from_inclusive":false,"to":%q,"to_inclusive":false}],"fixed_versions":[%q],"reference":""%s}`,
			id, typ, slug, to, to, more)
	}
	data := func(version, covers string, recs ...string) string {
		return "--advisories=" + writeFile(t, "ds.json", `{"format":"fleetrune-advisories","version":"`+version+`",`+covers+`"source":"x","feed_updated_at":null,"fetched_at":"`+gapNow+
			`","attribution":"x","records":[`+strings.Join(recs, ",")+`]}`)
	}
	return data("1.0", "", rec("W-1", "plugin", "foo", "2.0", ""), rec("W-2", "theme", "astra", "2.0", "")),
		data("1.1", `"covers":"composer",`, rec("G-1", "composer", "acme/lib", "2.0.0", `,"other_cves":[],"affected_versions":[],"incomplete":false,"malicious":false`))
}

// scan saves an inventory of the site.
func (s gapSite) scan(path string, args ...string) string {
	s.t.Helper()
	r := runCmd(append([]string{"scan", s.dir, "--label=shop", "--format=json"}, args...)...)
	if r.stdout == "" {
		s.t.Fatalf("scan: %+v", r)
	}
	s.must(os.MkdirAll(filepath.Dir(path), 0o700))
	s.must(os.WriteFile(path, []byte(r.stdout), 0o600))
	return path
}

// TestDiffNeverResolvedWithoutProof scans a real directory, damages it and
// scans again: the finding of the damaged part is never called resolved.
func TestDiffNeverResolvedWithoutProof(t *testing.T) {
	scanSupported(t)
	wp, packages := gapData(t)
	for _, tc := range []struct {
		name, slug string
		damage     func(s gapSite)
	}{
		{"plugins folder not readable", "foo", func(s gapSite) { s.shut("wp-content/plugins") }},
		{"plugin folder not readable", "foo", func(s gapSite) { s.shut("wp-content/plugins/foo") }},
		{"plugin replaced by a link", "foo", func(s gapSite) { s.link("wp-content/plugins/foo") }},
		{"plugins folder replaced by a link", "foo", func(s gapSite) { s.link("wp-content/plugins") }},
		{"plugin without a version", "foo", func(s gapSite) {
			s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\n*/\n")
		}},
		{"theme replaced by a link", "astra", func(s gapSite) { s.link("wp-content/themes/astra") }},
		{"package on a branch", "acme/lib", func(s gapSite) { s.write("composer.lock", gapLock("dev-main")) }},
		{"composer.lock broken", "acme/lib", func(s gapSite) { s.write("composer.lock", "{broken") }},
		{"composer.lock missing", "acme/lib", func(s gapSite) { s.must(os.Remove(s.path("composer.lock"))) }},
		{"composer.lock a link", "acme/lib", func(s gapSite) { s.link("composer.lock") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, out := newGapSite(t), t.TempDir()
			flags := []string{wp, packages, "--include-composer"}
			before := s.scan(filepath.Join(out, "old", "shop.json"), flags...)
			tc.damage(s)
			after := s.scan(filepath.Join(out, "new", "shop.json"), flags...)

			r := runCmd("fleet", "diff", before, after, "--format=json")
			var d struct {
				Resolved    []struct{ Slug string } `json:"findings_resolved"`
				Unconfirmed []struct{ Slug string } `json:"findings_unconfirmed"`
			}
			if err := json.Unmarshal([]byte(r.stdout), &d); err != nil {
				t.Fatal(err)
			}
			if len(d.Resolved) != 0 || len(d.Unconfirmed) != 1 || d.Unconfirmed[0].Slug != tc.slug {
				t.Errorf("%+v", d)
			}
			// Nor is the second scan a pass for a job that fails on new findings.
			for _, args := range [][]string{{before, after}, {filepath.Dir(before), filepath.Dir(after)}} {
				if r := runCmd(append([]string{"fleet", "diff", "--fail-on=low"}, args...)...); r.code != exitPartial || !strings.Contains(r.stderr, ": shop") {
					t.Errorf("--fail-on: exit %d, stderr %q", r.code, r.stderr)
				}
			}
		})
	}
}
