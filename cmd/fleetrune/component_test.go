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
	if r.code != 0 {
		t.Fatal(r)
	}
	file := writeFile(t, "component.json", r.stdout)
	if view := runCmd("fleet", "summary", file, "--format=json"); view.code != 0 || !strings.Contains(view.stdout, `"core_versions": []`) {
		t.Error(view)
	}
	if view := runCmd("rematch", file, "--advisories="+wordpress, "--format=json"); view.code != 0 || !strings.Contains(view.stdout, `"component": true`) {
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
