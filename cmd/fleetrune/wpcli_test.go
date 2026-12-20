package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

const wpList = `{"plugins":[{"name":"acme-premium","status":"inactive","update":"available","version":"3.1","update_version":"3.2","auto_update":"off"},{"name":"agency-tools","status":"active-network"},{"name":"object-cache.php","status":"dropin"}],"themes":[{"name":"agency-child","status":"active"},{"name":"agency-base","status":"inactive"}]}`

func TestWPCLI(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct {
		name, input string
		want        map[string]bool
	}{
		{"both", wpList, map[string]bool{"acme-premium": false, "agency-tools": true, "agency-child": true, "agency-base": false}},
		{"plugins", `[{"name":"hello","status":"inactive"},{"name":"agency-loader","status":"must-use"}]`, map[string]bool{"hello": false}},
		{"themes", `[{"name":"agency-base","status":"parent"}]`, map[string]bool{"agency-base": true}},
		{"names", "hello\r\nagency-tools\r\n", map[string]bool{"hello": true, "agency-tools": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := tempFile(t, "list", tc.input)
			r := runCmd("scan", sites+"/standard", "--wp-cli="+file, "--format=json")
			var inv model.Inventory
			if r.code != 0 || json.Unmarshal([]byte(r.stdout), &inv) != nil || inv.SchemaVersion != "1.2" || len(inv.Plugins) != 9 || len(inv.Themes) != 3 {
				t.Fatalf("scan: %d %s %s", r.code, r.stderr, r.stdout)
			}
			check := func(slug string, active *bool) {
				want, ok := tc.want[slug]
				if (active != nil) != ok || active != nil && *active != want {
					t.Errorf("%s: active %v, want %v (known %v)", slug, active, want, ok)
				}
			}
			for _, p := range inv.Plugins {
				if p.Kind == model.PluginMustUse {
					tc.want[p.Slug] = true
				}
				check(p.Slug, p.Active)
			}
			for _, th := range inv.Themes {
				check(th.Slug, th.Active)
			}
		})
	}
	args := []string{"scan", sites + "/subdir", "--core-dir=wp", "--content-dir=content", "--format=json"}
	plain := runCmd(args...)
	r := runCmd(append(args, "--wp-cli="+tempFile(t, "empty", "[]"))...)
	if plain.code != 0 || !strings.Contains(plain.stdout, `"schema_version": "1.0"`) || r.stdout != plain.stdout {
		t.Errorf("no marks: %d %s %s", r.code, r.stderr, plain.stderr)
	}
}

func TestWPCLIRefusals(t *testing.T) {
	scanSupported(t)
	for _, input := range []string{"", " ", "null", "{}", "[] []", "[null]", "[{}]", "hello\n../bad", "hello\nhello", "hello\x00", "\xff",
		`{"plugins":null}`, `{"plugins":[],"other":[]}`, `{"plugins":[],"plugins":[]}`,
		`[{"name":"x","status":"made-up"}]`, `[{"name":"x","status":false}]`, `[{"name":"x","name":"y","status":"active"}]`,
		`[{"name":"x","status":"active","other":{}}]`, `[{"name":"x","status":"active"},{"name":"x","status":"inactive"}]`,
		`[{"name":"../secret","status":"inactive"}]`, strings.Repeat(" ", (2<<20)+1) + "[]"} {
		r := runCmd("scan", sites+"/standard", "--wp-cli="+tempFile(t, "private", input))
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "--wp-cli") || strings.Contains(r.stderr, "secret") {
			t.Fatalf("length %d: %+v", len(input), r)
		}
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(tempFile(t, "list", "[]"), link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "--format=json", dir, link, sites + "/standard/wp-includes/version.php"} {
		r := runCmd("scan", sites+"/standard", "--wp-cli="+path)
		if r.code != exitUsage || r.stdout != "" {
			t.Errorf("%s: %+v", path, r)
		}
	}
	if r := runCmd("scan", sites+"/standard", "--dry-run", "--wp-cli=missing"); r.code != 0 || !strings.Contains(r.stdout, "missing") {
		t.Error(r)
	}
}

func TestWPCLIReports(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/standard", "--wp-cli=" + tempFile(t, "list", wpList), "--advisories=" + sample, "--releases=" + releaseSample, "--fail-on=critical"}
	r := runCmd(append(args, "--format=json")...)
	if r.code != exitThreshold {
		t.Fatal(r)
	}
	file := tempFile(t, "shop.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		for _, cmd := range [][]string{args, {"report", file}, {"fleet", "findings", file, "--inactive", "--by=site"}} {
			r := runCmd(append(cmd, "--format="+format)...)
			out := strings.Join(strings.Fields(r.stdout), " ")
			if !strings.Contains(out, "(plugin, inactive)") || strings.Count(out, "inactive") < 2 || !strings.Contains(out, "Delete it if not needed") || strings.Contains(out, "whether each plugin or theme is active is not known") {
				t.Errorf("%s: %v: %s %s", format, cmd, r.stderr, out)
			}
		}
	}
	for _, cmd := range [][]string{{"findings"}, {"components"}, {"find", "*"}, {"updates", "--all"}} {
		for _, tc := range []struct{ flag, want, other string }{{"--inactive", "acme-premium", "agency-tools"}, {"--active", "agency-tools", "acme-premium"}} {
			r := runCmd(append(append([]string{"fleet"}, cmd...), file, tc.flag, "--format=json")...)
			if r.code != 0 || !strings.Contains(r.stdout, tc.want) || strings.Contains(r.stdout, tc.other) || strings.Contains(r.stdout, `"slug": "hello"`) {
				t.Errorf("%v %s: %+v", cmd, tc.flag, r)
			}
		}
	}
	if r := runCmd("fleet", "findings", file, "--active", "--inactive"); r.code != exitUsage {
		t.Error(r)
	}
	if r := runCmd("fleet", "findings", file, "--active", "--fail-on=critical"); r.code != exitThreshold || strings.Contains(r.stdout, "acme-premium") {
		t.Error(r)
	}
	if r := runCmd("rematch", file, "--advisories="+sample, "--format=json"); r.code != 1 || !strings.Contains(r.stdout, `"active": false`) {
		t.Error(r.stderr)
	}
}

func TestWPCLIScanAll(t *testing.T) {
	scanSupported(t)
	out := filepath.Join(t.TempDir(), "out")
	root := t.TempDir()
	list := filepath.Join(root, "list")
	if err := os.WriteFile(list, []byte(wpList), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(second string) result {
		path := tempFile(t, "sites.txt", "shop\t"+sites+"/standard\t--wp-cli="+list+"\nother\t"+second+"\n")
		return runCmd("scan-all", "--out="+out, "--sites-file="+path)
	}
	if r := run(root); r.code != exitUsage || !strings.Contains(r.stderr, "outside") {
		t.Error(r)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("created output on invalid input")
	}
	if r := run(sites + "/standard"); r.code != 0 {
		t.Fatal(r)
	}
	for _, name := range []string{"shop", "other"} {
		data, err := os.ReadFile(filepath.Join(out, name+".json"))
		if err != nil || strings.Contains(string(data), `"active": false`) != (name == "shop") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWPCLIOutside(t *testing.T) {
	scanSupported(t)
	root := t.TempDir()
	export := tempFile(t, "list", "[]")
	if err := os.Symlink(filepath.Dir(export), filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan", root, "--wp-cli="+filepath.Join(root, "outside", "list")); r.code != exitUsage || !strings.Contains(r.stderr, "outside") {
		t.Error(r)
	}
	dir := filepath.Join(filepath.Dir(export), "one", "two")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "nested")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "nested") + "/../../list"
	if r := runCmd("scan", root, "--wp-cli="+path); r.code != exitUsage || !strings.Contains(r.stderr, "outside") {
		t.Error(r)
	}
	if r := runCmd("scan", sites+"/standard", "--wp-cli="+export, "--wp-cli="+export); r.code != exitUsage {
		t.Error("accepted a repeated list")
	}
}
