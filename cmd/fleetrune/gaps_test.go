package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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

// TestNothingFoundIsNotNotChecked: "nothing found" and "not checked" never look
// the same. Each cause hides a vulnerable component from the scan, or a site
// from the view; each command has to say so in each format: text and Markdown
// in the view, CSV and JSON in the data or on stderr. The same commands say
// nothing of the kind about a site that was really updated.
func TestNothingFoundIsNotNotChecked(t *testing.T) {
	scanSupported(t)
	wp, packages := gapData(t)
	list := "--exploited=" + writeFile(t, "kev.json", `{"format":"fleetrune-exploited","version":"1.0","source":"cisa-kev","released_at":"`+gapNow+`","fetched_at":"`+gapNow+
		`","entries":[{"cve":"CVE-2020-0001","date_added":"2026-01-01","ransomware":false}]}`)
	all := []string{wp, packages, list, "--include-composer"}

	const none = "-" // the command does not answer this question, or shows the component as it is
	commands := []struct {
		name string
		args func(old, now string) []string // the folders with the two scans
	}{
		{"summary", func(_, now string) []string { return []string{"summary", now} }},
		{"find", func(_, now string) []string { return []string{"find", "foo", now} }},
		{"find theme", func(_, now string) []string { return []string{"find", "astra", now, "--type=theme"} }},
		{"find package", func(_, now string) []string { return []string{"find", "acme/lib", now} }},
		{"find any", func(_, now string) []string { return []string{"find", "*o*", now, "--type=any"} }},
		{"components", func(_, now string) []string { return []string{"components", now} }},
		{"drift", func(_, now string) []string { return []string{"components", now, "--drift"} }},
		{"findings", func(_, now string) []string { return []string{"findings", now} }},
		{"critical", func(_, now string) []string { return []string{"findings", now, "--min-severity=critical"} }},
		{"exploited", func(_, now string) []string { return []string{"findings", now, "--min-severity=exploited"} }},
		{"gate", func(_, now string) []string { return []string{"findings", now, "--fail-on=critical"} }},
		{"diff files", func(old, now string) []string { return []string{"diff", old + "/shop.json", now + "/shop.json"} }},
		{"diff", func(old, now string) []string { return []string{"diff", old, now} }},
		{"diff new", func(old, now string) []string { return []string{"diff", old, now, "--new-only"} }},
		{"diff gate", func(old, now string) []string { return []string{"diff", old, now, "--new-only", "--fail-on=critical"} }},
	}
	type wants map[string]string // by command; "a|b" is either
	// with is w with the same answer for several commands.
	with := func(w wants, text string, names ...string) wants {
		for _, n := range names {
			w[n] = text
		}
		return w
	}
	findings, diffs := []string{"findings", "critical", "exploited", "gate"}, []string{"diff", "diff new", "diff gate"}
	// others answers for the commands that are not named in w.
	others := func(w wants, text string) wants {
		for _, c := range commands {
			if w[c.name] == "" {
				w[c.name] = text
			}
		}
		return w
	}
	// partial is what a partial scan says about findings.
	partial := func(cause string, w wants) wants {
		w = with(with(w, "nly partly checked ("+cause, findings...), "nly partly checked now ("+cause, diffs...)
		w["summary"], w["diff files"] = `Partial scans: 1|Partial scans:** 1|,partial,|"status": "partial"`, "could not check the component"
		return w
	}
	const noPlugins, noThemes, noPackages = "because its plugin list is missing: shop", "because its theme list is missing: shop", "because its Composer package list is missing: shop"
	somePlugins, someThemes := "The plugin list of 1 site is incomplete (symlink_skipped)", "The theme list of 1 site is incomplete (symlink_skipped)"

	causes := []struct {
		name  string
		flags []string
		hide  func(s gapSite, now string)
		// Exit codes of findings --fail-on, diff --fail-on and the others.
		gate, diffGate, other int
		want                  wants // nil: nothing is hidden
	}{
		{"updated", all, func(s gapSite, _ string) {
			s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\nVersion: 2.0\n*/\n")
			s.write("wp-content/themes/astra/style.css", "/*\nTheme Name: Astra\nVersion: 2.0\n*/\n")
			s.write("composer.lock", gapLock("2.0.0"))
		}, exitOK, exitOK, exitOK, nil},
		{"plugins not readable", all, func(s gapSite, _ string) { s.shut("wp-content/plugins") }, exitPartial, exitPartial, exitOK,
			partial("plugins check: unreadable", wants{"find": noPlugins, "find theme": none, "find package": none, "find any": noPlugins, "components": noPlugins, "drift": noPlugins})},
		{"plugin is a link", all, func(s gapSite, _ string) { s.link("wp-content/plugins/foo") }, exitPartial, exitPartial, exitOK,
			partial("plugins check: symlink_skipped", wants{"find": somePlugins, "find theme": none, "find package": none, "find any": somePlugins, "components": somePlugins, "drift": somePlugins})},
		{"plugin without version", all, func(s gapSite, _ string) {
			s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\n*/\n")
		}, exitPartial, exitPartial, exitOK, partial("foo (plugin) has no usable version", wants{
			"find": `version unknown: check by hand|"undetermined": true|,true,false,`, "find theme": none, "find package": none,
			"find any": `version unknown: check by hand|"undetermined": true|,true,false,`, "components": `unknown (1)|"version": null|plugin,foo,1,1,,1,`, "drift": none})},
		{"theme is a link", all, func(s gapSite, _ string) { s.link("wp-content/themes/astra") }, exitPartial, exitPartial, exitOK,
			partial("themes check: symlink_skipped", wants{"find": none, "find theme": someThemes, "find package": none, "find any": someThemes, "components": someThemes, "drift": someThemes})},
		{"composer.lock broken", all, func(s gapSite, _ string) { s.write("composer.lock", "{broken") }, exitPartial, exitPartial, exitOK,
			partial("composer check: malformed", wants{"find": none, "find theme": none, "find package": noPackages, "find any": noPackages, "components": none, "drift": none})},
		{"composer.lock gone", all, func(s gapSite, _ string) { s.must(os.Remove(s.path("composer.lock"))) }, exitOK, exitPartial, exitOK,
			// Only the old scan knows that there were packages.
			others(with(wants{"find package": noPackages, "diff files": "could not check the component"}, "omposer packages no longer checked: shop", diffs...), none)},
		{"no advisory data", []string{"--include-composer"}, func(gapSite, string) {}, exitPartial, exitPartial, exitOK,
			others(with(with(wants{"summary": `none was checked|"findings": null|shop,shop.json,6.8,2,1,,,,`, "diff files": "Findings were not compared"},
				"ot checked for vulnerabilities now: shop", diffs...), "ot checked for vulnerabilities: shop", findings...), none)},
		{"only packages checked", []string{packages, list, "--include-composer"}, func(gapSite, string) {}, exitPartial, exitPartial, exitOK,
			others(with(with(wants{"summary": "nothing else was|" + `"dataset_fetched_at": null` + "|,partial,", "diff files": "Only findings about Composer packages were compared"},
				"nly Composer packages checked now, not core, plugins and themes: shop", diffs...), "nly Composer packages checked, not core, plugins and themes: shop", findings...), none)},
		{"packages not checked", []string{wp, list, "--include-composer"}, func(gapSite, string) {}, exitPartial, exitPartial, exitOK,
			others(with(with(wants{"summary": "listed but not checked for vulnerabilities: shop|" + `"composer_listed_not_checked": true` + "|,true,0,,,,,,,\r\n", "diff files": "only one of the scans checked them"},
				"omposer packages listed but not checked now: shop", diffs...), "omposer packages listed but not checked", findings...), none)},
		{"packages not listed", []string{wp, list}, func(gapSite, string) {}, exitOK, exitPartial, exitOK,
			// For findings it is how this fleet is scanned; the diff knows better.
			others(with(wants{"find package": noPackages, "find any": noPackages, "diff files": "only one of the scans checked them"}, "omposer packages no longer checked: shop", diffs...), none)},
		{"no list of exploited vulnerabilities", []string{wp, packages, "--include-composer"}, func(gapSite, string) {}, exitOK, exitOK, exitOK,
			others(with(wants{"exploited": "No site was compared with the list of known exploited vulnerabilities", "diff files": "ran without --exploited, so it does not say"},
				"Scanned now without --exploited", diffs...), none)},
		{"a filter", all, func(gapSite, string) {}, exitOK, exitOK, exitOK,
			others(wants{"critical": "3 other open findings are not shown because of --min-severity=critical", "exploited": "3 other open findings are not shown because of --min-severity=exploited"}, none)},
		{"another site not loaded", all, func(s gapSite, now string) {
			s.must(os.WriteFile(filepath.Join(now, "other.json"), []byte("{"), 0o600))
		}, exitPartial, exitPartial, exitPartial, others(wants{"diff files": none}, "skipped other.json: not valid JSON")},
		{"another site is a link", all, func(s gapSite, now string) {
			s.must(os.Symlink(filepath.Join(now, "shop.json"), filepath.Join(now, "other.json")))
		}, exitOK, exitOK, exitOK, others(wants{"diff files": none}, "not read: other.json (a symbolic link)")},
	}

	// No format may use words like these about a site that was checked, apart
	// from the names of fields and columns, a count of 0 and the legend.
	doubt := regexp.MustCompile(`(?i)partly|partial|incomplete|missing|not checked|not compared|could not|no longer checked|not read|skipped|not scanned now|not shown`)
	known := regexp.MustCompile(`"[a-z_]+":|^(site|component_type|severity|change),[a-z_,]+|(Partial scans|[Nn]ot checked for vulnerabilities):\W*0|0 partial|"?-"? means not available: .*fleetrune report FILE|"-" means not available: the list could not be read`)
	for _, c := range causes {
		t.Run(c.name, func(t *testing.T) {
			s, out := newGapSite(t), t.TempDir()
			old, now := filepath.Join(out, "old"), filepath.Join(out, "now")
			s.scan(filepath.Join(old, "shop.json"), all...)
			s.must(os.MkdirAll(now, 0o700))
			c.hide(s, now)
			s.scan(filepath.Join(now, "shop.json"), c.flags...)
			for _, cmd := range commands {
				want, ok := c.want[cmd.name]
				if c.want != nil && !ok {
					t.Errorf("%s: the table says nothing", cmd.name)
				}
				code := map[string]int{"gate": c.gate, "diff gate": c.diffGate, "diff files": exitOK}[cmd.name]
				if !strings.Contains(cmd.name, "gate") && cmd.name != "diff files" {
					code = c.other
				}
				for _, format := range []string{"text", "markdown", "csv", "json"} {
					r := runCmd(append(append([]string{"fleet"}, cmd.args(old, now)...), "--format="+format)...)
					if r.code != code {
						t.Errorf("%s as %s: exit %d, want %d; stderr %q", cmd.name, format, r.code, code, r.stderr)
					}
					said := r.stdout + r.stderr
					if format != "csv" {
						said = flatten(strings.ReplaceAll(said, `\`, ""))
					}
					switch {
					case c.want == nil:
						if d := doubt.FindString(known.ReplaceAllString(said, "")); d != "" {
							t.Errorf("%s as %s says %q about a site that was checked:\n%s", cmd.name, format, d, said)
						}
					case want != none && !slices.ContainsFunc(strings.Split(want, "|"), func(w string) bool { return strings.Contains(said, w) }):
						t.Errorf("%s as %s does not say %q:\n%s", cmd.name, format, want, said)
					}
				}
			}
		})
	}
}

// TestFindNoteForCSV: a CSV with only a header does not say why, so a note does.
func TestFindNoteForCSV(t *testing.T) {
	wp, _ := gapData(t)
	s := newGapSite(t)
	inv := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp) // without Composer packages
	for _, c := range []struct {
		args []string
		note string
	}{
		{[]string{"nosuch"}, "no match in 1 inventory"},
		{[]string{"foo", "--version=<0.5"}, "no match in 1 inventory; 1 site has it in another version"},
		{[]string{"acme/lib", "--type=composer"}, "no inventory has the list that was asked for, so this says nothing"},
	} {
		r := runCmd(append(append([]string{"fleet", "find"}, c.args...), inv, "--format=csv")...)
		if r.code != exitOK || !strings.HasSuffix(r.stderr, "fleetrune: note: "+c.note+"\n") {
			t.Errorf("%v: exit %d, stderr %q", c.args, r.code, r.stderr)
		}
	}
}

// TestDiffFilterOnStderr: with two folders too, CSV and JSON say on stderr
// which filter was used, and what it leaves out.
func TestDiffFilterOnStderr(t *testing.T) {
	wp, _ := gapData(t)
	s, dir := newGapSite(t), t.TempDir()
	s.scan(filepath.Join(dir, "old", "shop.json"))
	s.scan(filepath.Join(dir, "new", "shop.json"), wp)
	// The old scan had no data, so nothing can be compared; a site only in NEW
	// makes its two medium findings new.
	b, err := os.ReadFile(filepath.Join(dir, "new", "shop.json"))
	s.must(err)
	s.must(os.WriteFile(filepath.Join(dir, "new", "extra.json"), []byte(strings.Replace(string(b), `"label": "shop"`, `"label": "extra"`, 1)), 0o600))
	for _, f := range []string{"csv", "json"} {
		r := runCmd("fleet", "diff", filepath.Join(dir, "old"), filepath.Join(dir, "new"), "--min-severity=high", "--new-only", "--format="+f)
		const want = "fleetrune: note: 2 other findings that need attention are left out because of --min-severity=high; what got better, what was accepted and changes of components are left out because of --new-only.\n"
		if !strings.Contains(r.stderr, want) {
			t.Errorf("%s: exit %d, stderr %q", f, r.code, r.stderr)
		}
		// With --fail-on, which names the site too, it is there only once.
		for _, more := range [][]string{nil, {"--fail-on=high"}} {
			r := runCmd(append([]string{"fleet", "diff", filepath.Join(dir, "old"), filepath.Join(dir, "new"), "--format=" + f}, more...)...)
			if n := strings.Count(r.stderr, "shop"); n != 1 {
				t.Errorf("%s %v: the site is named %d times: %q", f, more, n, r.stderr)
			}
		}
	}
}

// TestDiffOneJudgement: two files, two files with a filter and two folders
// agree on what is resolved and what could not be checked now, also when an
// unrelated gap is in both scans. Such a gap is no reason to fail, and hides
// none.
func TestDiffOneJudgement(t *testing.T) {
	scanSupported(t)
	wp, packages := gapData(t)
	for _, tc := range []struct {
		name     string
		resolved bool
		change   func(s gapSite)
	}{
		{"plugin removed", true, func(s gapSite) { s.must(os.RemoveAll(s.path("wp-content/plugins/foo"))) }},
		{"theme removed", true, func(s gapSite) { s.must(os.RemoveAll(s.path("wp-content/themes/astra"))) }},
		{"package removed", true, func(s gapSite) { s.write("composer.lock", `{"packages":[]}`) }},
		{"plugin updated", true, func(s gapSite) {
			s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\nVersion: 2.0\n*/\n")
		}},
		{"plugin with an odd version", false, func(s gapSite) {
			s.write("wp-content/plugins/foo/foo.php", "<?php\n/*\nPlugin Name: Foo\nVersion: latest\n*/\n")
		}},
		{"plugin a link", false, func(s gapSite) { s.link("wp-content/plugins/foo") }},
		{"plugin file a link", false, func(s gapSite) { s.link("wp-content/plugins/foo/foo.php") }},
		{"plugin file not readable", false, func(s gapSite) { s.shut("wp-content/plugins/foo/foo.php") }},
		{"theme file not readable", false, func(s gapSite) { s.shut("wp-content/themes/astra/style.css") }},
		{"theme without headers", false, func(s gapSite) { s.write("wp-content/themes/astra/style.css", "a{}") }},
		{"composer.lock broken", false, func(s gapSite) { s.write("composer.lock", "{") }},
		{"composer.lock gone", false, func(s gapSite) { s.must(os.Remove(s.path("composer.lock"))) }},
	} {
		for _, gap := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, gap in both %v", tc.name, gap), func(t *testing.T) {
				s, dir := newGapSite(t), t.TempDir()
				if gap {
					s.write("wp-content/plugins/odd/odd.php", "<?php\n/*\nPlugin Name: Odd\nVersion: latest\n*/\n")
					s.write("wp-content/themes/odd/style.css", "/*\nTheme Name: Odd\nVersion: latest\n*/\n")
				}
				flags := []string{wp, packages, "--include-composer"}
				before := s.scan(filepath.Join(dir, "old", "shop.json"), flags...)
				tc.change(s)
				after := s.scan(filepath.Join(dir, "new", "shop.json"), flags...)

				resolved, unsure, code := 1, 0, exitOK
				if !tc.resolved {
					resolved, unsure, code = 0, 1, exitPartial
				}
				var two struct {
					Resolved    []any `json:"findings_resolved"`
					Unconfirmed []any `json:"findings_unconfirmed"`
				}
				s.must(json.Unmarshal([]byte(runCmd("fleet", "diff", before, after, "--format=json").stdout), &two))
				if len(two.Resolved) != resolved || len(two.Unconfirmed) != unsure {
					t.Errorf("two files: %d resolved, %d unconfirmed", len(two.Resolved), len(two.Unconfirmed))
				}
				for _, args := range [][]string{{before, after}, {filepath.Dir(before), filepath.Dir(after)}} {
					r := runCmd(append([]string{"fleet", "diff", "--new-only", "--fail-on=low", "--format=json"}, args...)...)
					var d struct {
						Totals struct {
							Resolved int `json:"findings_resolved"`
							Unsure   int `json:"findings_not_checked_now"`
							Less     int `json:"sites_checked_less"`
						} `json:"totals"`
					}
					s.must(json.Unmarshal([]byte(r.stdout), &d))
					if r.code != code || d.Totals.Resolved != resolved || d.Totals.Unsure != unsure || d.Totals.Less != unsure {
						t.Errorf("%s: exit %d, %+v, stderr %q", filepath.Base(args[0]), r.code, d.Totals, r.stderr)
					}
					// The gap of both scans is named all the same.
					if gap != strings.Contains(r.stderr, "as in the old scan") && !strings.Contains(r.stderr, "only partly checked now") {
						t.Errorf("%s: the old gap: %q", filepath.Base(args[0]), r.stderr)
					}
				}
			})
		}
	}
}

func TestUnreadableDirectory(t *testing.T) {
	scanSupported(t)
	for _, name := range []string{"themes", "plugins", "mu-plugins"} {
		t.Run(name, func(t *testing.T) {
			s := newGapSite(t)
			dir := "wp-content/" + name
			s.must(os.MkdirAll(s.path(dir), 0755))
			s.shut(dir)
			r := runCmd("scan", s.dir, "--format=json")
			if r.code != exitPartial || !strings.Contains(r.stdout, `"schema_version": "1.2"`) || !strings.Contains(r.stdout, `"reason_detail": "`+dir+`"`) {
				t.Errorf("missing reason detail: %d %s", r.code, r.stderr)
			}
			saved := writeFile(t, "stored.json", r.stdout)
			gaps := runCmd("fleet", "findings", saved, "--fail-on=incomplete")
			if gaps.code != 6 || !strings.Contains(gaps.stderr, "(unreadable): "+dir) {
				t.Error(gaps.stderr)
			}
			for _, format := range []string{"text", "markdown"} {
				out := runCmd("report", saved, "--format="+format)
				flat := strings.Join(strings.Fields(out.stdout), " ")
				if !strings.Contains(flat, dir) || !strings.Contains(flat, "permissions") || !strings.Contains(flat, "site's user") {
					t.Errorf("%s: %.600s", format, flat)
				}
			}
			bad := strings.Replace(r.stdout, dir, "../secret", 1)
			if runCmd("validate", writeFile(t, "bad.json", bad)).code == 0 {
				t.Error("accepted a path outside the site")
			}
		})
	}
}
