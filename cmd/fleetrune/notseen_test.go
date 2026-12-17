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

type seenChange struct {
	Slug string `json:"slug"`
}

// seenLists are the component lists of one site in the JSON of fleet diff.
type seenLists struct {
	Added     []seenChange `json:"added"`
	Removed   []seenChange `json:"removed"`
	NotSeen   []seenChange `json:"not_seen_now"`
	NotBefore []seenChange `json:"not_known_before"`
}

func (l seenLists) String() string {
	join := func(cs []seenChange) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Slug)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	return fmt.Sprintf("added[%s] removed[%s] unseen[%s] unknown[%s]", join(l.Added), join(l.Removed), join(l.NotSeen), join(l.NotBefore))
}

// TestDiffNotSeenIsNotRemoved: a component is removed only when the new list
// could show that it is gone, and added only when the old list could show that
// it was not there. Each case is compared both ways, as files and as folders.
func TestDiffNotSeenIsNotRemoved(t *testing.T) {
	scanSupported(t)
	wp, packages := gapData(t)
	for _, tc := range []struct {
		name   string
		change func(s gapSite)
		gone   string // components that are not in the second scan
		proven bool
		row    bool   // a row for each component
		line   string // or one line for the whole list
		back   string // and the other way round
	}{
		{"plugin removed", func(s gapSite) { s.must(os.RemoveAll(s.path("wp-content/plugins/foo"))) }, "foo", true, true, "", ""},
		{"theme removed", func(s gapSite) { s.must(os.RemoveAll(s.path("wp-content/themes/astra"))) }, "astra", true, true, "", ""},
		{"package removed", func(s gapSite) { s.write("composer.lock", `{"packages":[{"name":"acme/other","version":"1.0.0"}]}`) }, "acme/lib", true, true, "", ""},
		{"plugin removed, another with an odd version", func(s gapSite) {
			s.must(os.RemoveAll(s.path("wp-content/plugins/foo")))
			s.write("wp-content/plugins/bar/bar.php", "<?php\n/*\nPlugin Name: Bar\nVersion: latest\n*/\n")
		}, "foo", true, true, "", ""},
		{"plugin a link", func(s gapSite) { s.link("wp-content/plugins/foo") }, "foo", false, true, "", ""},
		{"plugin not readable", func(s gapSite) { s.shut("wp-content/plugins/foo") }, "foo", false, true, "", ""},
		{"theme a link", func(s gapSite) { s.link("wp-content/themes/astra") }, "astra", false, true, "", ""},
		{"plugins folder not readable", func(s gapSite) { s.shut("wp-content/plugins") }, "bar,foo", false, false,
			`The plugin list could not be read now (unreadable), so 2 plugins of the %s scan were not seen.`,
			`The plugin list could not be read before (unreadable), so 2 plugins of the %s scan were not known then.`},
		{"plugins folder a link", func(s gapSite) { s.link("wp-content/plugins") }, "bar,foo", false, false,
			`The plugin list could not be read now (symlink_skipped), so 2 plugins of the %s scan were not seen.`,
			`The plugin list could not be read before (symlink_skipped), so 2 plugins of the %s scan were not known then.`},
		{"themes folder not readable", func(s gapSite) { s.shut("wp-content/themes") }, "astra", false, false,
			`The theme list could not be read now (unreadable), so 1 theme of the %s scan was not seen.`,
			`The theme list could not be read before (unreadable), so 1 theme of the %s scan was not known then.`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := newGapSite(t), t.TempDir()
			flags := []string{wp, packages, "--include-composer"}
			full := s.scan(filepath.Join(dir, "full", "shop.json"), flags...)
			tc.change(s)
			less := s.scan(filepath.Join(dir, "less", "shop.json"), flags...)
			for _, way := range []string{"now", "before"} {
				before, after, line := full, less, tc.line
				want := fmt.Sprintf("added[] removed[%s] unseen[] unknown[]", tc.gone)
				word, kind, old, now := "removed", "removed", `"before"`, "old"
				if !tc.proven {
					want = fmt.Sprintf("added[] removed[] unseen[%s] unknown[]", tc.gone)
					word, kind = "not seen now", "not_seen_now"
				}
				if way == "before" {
					before, after, line = less, full, tc.back
					want = fmt.Sprintf("added[%s] removed[] unseen[] unknown[]", tc.gone)
					word, kind, old, now = "added", "added", `"after"`, "new"
					if !tc.proven {
						want = fmt.Sprintf("added[] removed[] unseen[] unknown[%s]", tc.gone)
						word, kind = "not known before", "not_known_before"
					}
				}
				for _, files := range [][]string{{before, after}, {filepath.Dir(before), filepath.Dir(after)}} {
					name := way + " " + filepath.Base(files[0])
					run := func(f string) result { return runCmd("fleet", "diff", files[0], files[1], "--format="+f) }

					var got seenLists
					r := run("json")
					if filepath.Ext(files[0]) == ".json" {
						s.must(json.Unmarshal([]byte(r.stdout), &got))
					} else {
						old = now
						var d struct {
							Sites  []seenLists `json:"sites"`
							Totals struct {
								Changes int `json:"component_changes"`
								Unseen  int `json:"components_not_seen_now"`
								Unknown int `json:"components_not_known_before"`
							} `json:"totals"`
						}
						s.must(json.Unmarshal([]byte(r.stdout), &d))
						got = d.Sites[0]
						if d.Totals.Unseen != len(got.NotSeen) || d.Totals.Unknown != len(got.NotBefore) || !tc.proven && d.Totals.Changes != 0 {
							t.Errorf("%s: totals %+v", name, d.Totals)
						}
					}
					if got.String() != want {
						t.Errorf("%s:\n got %s\nwant %s", name, got, want)
					}

					csv := run("csv").stdout
					for _, c := range strings.Split(tc.gone, ",") {
						if !regexp.MustCompile(`(?m)^(shop,)?` + kind + `,[a-z]+,` + regexp.QuoteMeta(c) + `,`).MatchString(csv) {
							t.Errorf("%s: no CSV row %s for %s:\n%s", name, kind, c, csv)
						}
					}
					if !tc.proven && regexp.MustCompile(`(?m)^(shop,)?(added|removed),`).MatchString(csv) {
						t.Errorf("%s: CSV:\n%s", name, csv)
					}

					for _, f := range []string{"text", "markdown"} {
						out := run(f).stdout
						flat := strings.ReplaceAll(strings.Join(strings.Fields(out), " "), `\`, "")
						for _, wrong := range []string{"removed", "added"} {
							if wrong != word && regexp.MustCompile(`(?im)^(  |#+ |\| )`+wrong+`\b`).MatchString(out) {
								t.Errorf("%s %s: says %s:\n%s", name, f, wrong, out)
							}
						}
						if tc.row && !strings.Contains(strings.ToLower(flat), word) || tc.row && !strings.Contains(flat, strings.Split(tc.gone, ",")[0]) {
							t.Errorf("%s %s: no row %q:\n%s", name, f, word, out)
						}
						if line != "" && !strings.Contains(flat, fmt.Sprintf(line, old)) {
							t.Errorf("%s %s: lacks %q:\n%s", name, f, fmt.Sprintf(line, old), out)
						}
						if line != "" && strings.Contains(flat, "plugin bar") {
							t.Errorf("%s %s: a row for each plugin:\n%s", name, f, out)
						}
						if !tc.proven && strings.Contains(flat, "No component changes") {
							t.Errorf("%s %s: says that nothing changed:\n%s", name, f, out)
						}
					}
				}
			}
		})
	}
}

// TestDiffOneLinkForAnother: one plugin becomes a link while another link goes
// away. The count of links is the same, but the new list cannot say what became
// of the plugin, so less was checked.
func TestDiffOneLinkForAnother(t *testing.T) {
	scanSupported(t)
	wp, _ := gapData(t)
	s, dir := newGapSite(t), t.TempDir()
	s.write("wp-content/plugins/linked/linked.php", "<?php\n/*\nPlugin Name: L\nVersion: 1.0\n*/\n")
	s.link("wp-content/plugins/linked")
	before := s.scan(filepath.Join(dir, "old", "shop.json"), wp)
	same := s.scan(filepath.Join(dir, "same", "shop.json"), wp)
	s.must(os.Remove(s.path("wp-content/plugins/linked")))
	s.link("wp-content/plugins/bar") // has no finding
	after := s.scan(filepath.Join(dir, "new", "shop.json"), wp)
	for _, folder := range []bool{false, true} {
		args := func(b, a string) []string {
			if folder {
				b, a = filepath.Dir(b), filepath.Dir(a)
			}
			return []string{"fleet", "diff", "--fail-on=low", b, a}
		}
		r := runCmd(args(before, after)...)
		if r.code != exitPartial || !strings.Contains(r.stderr, "bar (plugin) is not in the incomplete list") {
			t.Errorf("folder %v: exit %d, stderr %q", folder, r.code, r.stderr)
		}
		if r := runCmd(args(before, same)...); r.code != exitOK {
			t.Errorf("folder %v: the same link: exit %d, stderr %q", folder, r.code, r.stderr)
		}
	}
}
