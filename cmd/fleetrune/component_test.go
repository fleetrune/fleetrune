package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/report"
)

const componentsDir = "../../testdata/components"

func TestComponentScan(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct {
		dir, slug, typ, version string
		extra                   []string
	}{
		{"acme-theme", "acme-theme", "theme", "1.3", []string{"--advisories=" + packageData}},
		{"forms", "acme-forms", "plugin", "2.3.1", []string{"--slug=acme-forms"}},
	} {
		args := append([]string{"scan", "--component", componentsDir + "/" + tc.dir, "--advisories=" + wordpress, "--fail-on=incomplete", "--client=team"}, tc.extra...)
		r := runCmd(append(args, "--format=json")...)
		if r.code != 0 {
			t.Fatal(r)
		}
		inv, err := report.Decode(strings.NewReader(r.stdout))
		if err != nil {
			t.Fatal(err)
		}
		if inv.SchemaVersion != "1.4" || inv.Status != "complete" || inv.Checks[0].Status != "skipped" ||
			len(inv.Plugins)+len(inv.Themes) != 1 || len(inv.Advisories.Undetermined) != 0 || len(inv.Findings) == 0 {
			t.Fatal(r.stdout)
		}
		if f := inv.Findings[0]; f.ComponentType != tc.typ || f.Slug != tc.slug || f.InstalledVersion != tc.version {
			t.Fatal(r.stdout)
		}
		if tc.typ == "theme" && (len(inv.Composer) != 1 || len(inv.Findings) != 2 || inv.Findings[1].ComponentType != "composer") {
			t.Fatal(r.stdout)
		}
		if tc.typ == "plugin" && (inv.Plugins[0].EntryID != "acme-forms/start.php" || inv.Composer != nil) {
			t.Fatal(r.stdout)
		}
		for _, format := range []string{"text", "markdown"} {
			if view := runCmd(append(args, "--format="+format)...); view.code != 0 || !strings.Contains(view.stdout, "Component") || strings.Contains(view.stdout, "WordPress version unknown") {
				t.Fatal(view)
			}
		}
		if _, err := report.Decode(strings.NewReader(strings.Replace(r.stdout, `"schema_version": "1.4"`, `"schema_version": "1.3"`, 1))); err == nil {
			t.Error("component in 1.3")
		}
	}
}

func TestComponentRefusals(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("wp-CONFIG.php", "Plugin Name: Secret\nVersion: 1.0")
	run := func(args ...string) result {
		return runCmd(append([]string{"scan", "--component", dir, "--slug=demo"}, args...)...)
	}
	if r := run(); r.code != 3 {
		t.Error(r)
	}
	put("style.css", "Theme Name: Demo\nVersion: 1.0")
	if r := run(); r.code != 0 {
		t.Error(r)
	}
	put("other.php", "Plugin Name: Second\nVersion: 1.0")
	if r := run(); r.code != 3 {
		t.Error(r)
	}
	for _, args := range [][]string{{dir, "--slug=test"}, {"--component", dir, "--slug=../x"}, {"--component", dir, "--core-dir=."}, {"--component", sites + "/standard", "--slug=demo", "--core-checksums=x"}} {
		if r := runCmd(append([]string{"scan"}, args...)...); r.code != exitUsage {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := runCmd("scan", "--component", sites+"/standard"); r.code != 3 {
		t.Error(r)
	}
	if r := runCmd("scan", "--component", "missing", "--dry-run"); r.code != 0 || !strings.Contains(r.stdout, "*.php") || !strings.Contains(r.stdout, "style.css") || strings.Contains(r.stdout, "wp-content/plugins") {
		t.Error(r)
	}
	link := filepath.Join(t.TempDir(), "start.php")
	if err := os.Symlink(filepath.Join(dir, "other.php"), link); err != nil {
		t.Skip(err)
	}
	if r := runCmd("scan", "--component", filepath.Dir(link), "--slug=test"); r.code != 3 || strings.Contains(r.stdout, "Second") {
		t.Fatal(r)
	}
}

func TestComponentScope(t *testing.T) {
	scanSupported(t)
	dir := componentsDir + "/forms"
	r := runCmd("scan", "--component", dir, "--advisories="+wordpress, "--format=json")
	if r.code != exitPartial {
		t.Fatal(r)
	}
	file := writeFile(t, "component.json", r.stdout)
	if view := runCmd("fleet", "summary", file, "--format=json"); view.code != 0 || !strings.Contains(view.stdout, `"core_versions": []`) {
		t.Error(view)
	}
	if view := runCmd("rematch", file, "--advisories="+wordpress, "--format=json"); view.code != exitPartial || !strings.Contains(view.stdout, `"component": true`) || !strings.Contains(view.stderr, "guess") {
		t.Error(view)
	}
	if view := runCmd("scan", "--component", dir, "--advisories="+dir+"/start.php"); view.code != exitUsage || !strings.Contains(view.stderr, "outside") {
		t.Error(view)
	}
	if r := runCmd("scan", dir); r.code != exitLayout {
		t.Error(r)
	}
}

func TestComponentCoverage(t *testing.T) {
	scanSupported(t)
	for _, name := range []string{"forms", "acme-theme"} {
		r := runAt(bedrockNow, nil, false, "scan", "--component", componentsDir+"/"+name, "--slug=sample",
			"--advisories="+wordpress, "--plugin-coverage", "--format=json")
		if r.code != exitOK {
			t.Fatal(r)
		}
		file := writeFile(t, name+".json", r.stdout)
		view := runCmd("report", file)
		if view.code != exitOK || !strings.Contains(view.stdout, "no advisory record (1): sample") || strings.Contains(view.stdout, "Add --releases") {
			t.Errorf("%s: wrong coverage or suggested --releases", name)
		}
		list := runCmd("fleet", "coverage", file, "--format=json")
		if list.code != exitOK || !strings.Contains(list.stdout, `"not_checked": []`) || !strings.Contains(list.stdout, `"slug": "sample"`) {
			t.Error(list)
		}
	}
}

func TestComponentSlug(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct {
		folder, file, header, flag, slug, source string
		code                                     int
	}{
		{"theme-repo", "style.css", "Theme Name: Base\nVersion: 4.2.0\n * Text Domain: agency-base */", "", "agency-base", "header", 5},
		{"plugin-repo", "main.php", "Plugin Name: Forms\nVersion: 2.3.1\rtext domain: acme-forms", "", "acme-forms", "header", 5},
		{"agency-base", "style.css", "Theme Name: Base\nVersion: 5.0\nText Domain: agency-base", "", "agency-base", "header", 0},
		{"other", "style.css", "Theme Name: Base\nVersion: 4.2.0\nText Domain: agency-base", "fixed", "fixed", "flag", 0},
		{"repo", "style.css", "Theme Name: Base\nVersion: 4.2.0", "", "repo", "folder", 6},
		{"repo", "main.php", "Plugin Name: Forms\nVersion: 2.3.1\nText Domain: ../secret", "", "repo", "folder", 6},
		{"bad folder", "main.php", "Plugin Name: Forms\nVersion: 2.3.1\nText Domain: acme-forms", "", "acme-forms", "header", 5},
	} {
		t.Run(tc.folder, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), tc.folder)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.header), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"scan", "--component", dir, "--advisories=" + wordpress, "--fail-on=low,incomplete", "--format=json"}
			if tc.flag != "" {
				args = append(args, "--slug="+tc.flag)
			}
			r := runCmd(args...)
			if r.code != tc.code || !strings.Contains(r.stdout, `"slug_source": "`+tc.source+`"`) || !strings.Contains(r.stdout, `"slug": "`+tc.slug+`"`) {
				t.Fatalf("exit %d, want %d with %s from %s: %s", r.code, tc.code, tc.slug, tc.source, r.stderr)
			}
			if tc.file == "main.php" && !strings.Contains(r.stdout, `"entry_id": "`+tc.slug+`/main.php"`) {
				t.Error(r.stdout)
			}
			if strings.Contains(r.stderr, "secret") || strings.Contains(r.stderr, dir) {
				t.Error(r.stderr)
			}
			switch {
			case tc.source == "folder":
				if strings.Count(r.stderr, "guess") != 1 {
					t.Error(r.stderr)
				}
				for _, want := range []string{"warning:", "guess", "folder name", "--slug"} {
					if !strings.Contains(r.stderr, want) {
						t.Errorf("missing %q: %s", want, r.stderr)
					}
				}
				file := writeFile(t, "scan.json", r.stdout)
				if view := runCmd("report", file, "--format=markdown"); !strings.Contains(view.stdout, "guess") {
					t.Error(view.stdout)
				}
				if view := runCmd("fleet", "findings", file, "--fail-on=incomplete"); view.code != 6 {
					t.Error(view)
				}
			case tc.source == "header" && tc.folder != tc.slug:
				for _, want := range []string{"note:", "Text Domain", tc.folder, tc.slug} {
					if !strings.Contains(r.stderr, want) {
						t.Errorf("missing %q: %s", want, r.stderr)
					}
				}
			default:
				if strings.Contains(r.stderr, "Text Domain") || strings.Contains(r.stderr, "guess") {
					t.Error(r.stderr)
				}
			}
		})
	}
}

func TestSlugSourceValidation(t *testing.T) {
	scanSupported(t)
	r := runCmd("scan", "--component", componentsDir+"/forms", "--format=json")
	const field = `"slug_source": "folder"`
	if !strings.Contains(r.stdout, field) || !strings.Contains(r.stderr, "guess") || r.code != exitPartial {
		t.Fatal("missing slug source or warning", r.stderr)
	}
	for _, doc := range []string{
		strings.Replace(r.stdout, field, `"slug_source": "other"`, 1),
		strings.Replace(r.stdout, ",\n    "+field, "", 1),
		strings.Replace(runCmd("scan", sites+"/standard", "--client=group", "--format=json").stdout, `"wordpress": {`, `"wordpress": {`+field+",", 1),
	} {
		if _, err := report.Decode(strings.NewReader(doc)); err == nil {
			t.Error("accepted invalid slug source")
		}
	}
}

func TestComponentHelp(t *testing.T) {
	for topic, words := range map[string][]string{
		"scan":   {"Text Domain", "guess", "incomplete"},
		"ci":     {"COMPONENT_SLUG", "FLEETRUNE_REF"},
		"accept": {"--exploited=FILE", "--advisories=FILE", "--from-report", "--accept-exploited"},
	} {
		r := runCmd("help", topic)
		for _, word := range words {
			if r.code != 0 || !strings.Contains(r.stdout, word) {
				t.Errorf("help %s lacks %q", topic, word)
			}
		}
	}
}

func TestGuessedSlugPartial(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct {
		name, file, header, check string
		code                      int
	}{
		{"repo", "style.css", "Theme Name: Base\nVersion: 4.2.0", "themes", exitPartial},
		{"acme-forms", "main.php", "Plugin Name: Forms\nVersion: 1.2.0", "plugins", exitThreshold},
	} {
		dir := filepath.Join(t.TempDir(), tc.name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.header), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"scan", "--component", dir, "--advisories=" + wordpress, "--exploited=" + exploitedData, "--format=json"}
		both := 6
		if tc.code == exitThreshold {
			both = exitThreshold
		}
		for gate, want := range map[string]int{"high,exploited": tc.code, "incomplete": 6, "high,exploited,incomplete": both} {
			r := runCmd(append(args, "--fail-on="+gate)...)
			inv, err := report.Decode(strings.NewReader(r.stdout))
			if err != nil || r.code != want || inv.Status != "partial" || strings.Count(r.stderr, "guess") != 1 {
				t.Errorf("%s %s: exit %d, want %d, %v: %s", tc.name, gate, r.code, want, err, r.stderr)
				continue
			}
			for _, c := range inv.Checks {
				if c.ID == tc.check && (c.Status != "partial" || deref(c.Reason) != "slug_guess") {
					t.Error(c)
				}
			}
			if gaps := report.CoverageGaps(inv); len(gaps) != 1 || !strings.Contains(gaps[0], "guess") {
				t.Error(gaps)
			}
		}
	}
}

func TestComponentReportScope(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct{ dir, kind string }{{"forms", "plugin"}, {"acme-theme", "theme"}} {
		for _, dataset := range []string{wordpress, packageData} {
			args := []string{"scan", "--component", componentsDir + "/" + tc.dir, "--slug=sample", "--advisories=" + dataset}
			r := runAt(bedrockNow, nil, true, append(args, "--format=json")...)
			want := exitOK
			if dataset == packageData {
				want = exitPartial
			}
			if r.code != want || strings.Contains(r.stderr, "WordPress unknown") {
				t.Errorf("%s: %d %s", tc.dir, r.code, r.stderr)
			}
			path := writeFile(t, "repo.json", r.stdout)
			for _, extra := range []string{"--format=text", "--format=markdown", "--audience=client"} {
				view := runCmd("report", path, extra)
				out := strings.Join(strings.Fields(view.stdout), " ")
				if view.code != 0 || !strings.Contains(strings.ToLower(out), tc.kind) {
					t.Errorf("%s %s: %d %s", tc.dir, extra, view.code, view.stderr)
				}
				for _, bad := range []string{"WordPress core", "Website", "the site", "The site", "Activation:", "Renamed plugin", "optional check was not requested", "version was unknown", "WordPress, plugins and themes", "Updates available are unknown"} {
					if strings.Contains(out, bad) {
						t.Errorf("%s %s: found %q", tc.dir, extra, bad)
					}
				}
				if dataset == wordpress && !strings.Contains(out, "proof the "+tc.kind+" is secure") {
					t.Errorf("%s %s: missing limit", tc.dir, extra)
				}
			}
		}
	}
}
