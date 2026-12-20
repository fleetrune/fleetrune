package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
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
			if r.code != 0 || json.Unmarshal([]byte(r.stdout), &inv) != nil || inv.SchemaVersion != "1.4" || len(inv.Plugins) != 9 || len(inv.Themes) != 3 {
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
	if plain.code != 0 || !strings.Contains(plain.stdout, `"schema_version": "1.0"`) || r.code != 0 || !strings.Contains(r.stdout, `"schema_version": "1.4"`) || !strings.Contains(r.stdout, `"warning": null`) || strings.Count(r.stdout, `"active": null`) != 3 {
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

func TestInventory12Unchanged(t *testing.T) {
	scanSupported(t)
	// Output of v0.4.0 with collected_at set to the test clock.
	original, err := os.ReadFile("testdata/subdir-v1.2.json")
	if err != nil {
		t.Fatal(err)
	}
	// Only the scanner version changes between builds.
	want := strings.Replace(string(original), `"scanner_version": "0.4.0-dev"`, `"scanner_version": "`+buildinfo.Version+`"`, 1)
	args := []string{"scan", sites + "/subdir", "--core-dir=wp", "--content-dir=content", "--include-composer=if-present", "--format=json"}
	if r := runCmd(args...); r.code != 0 || r.stdout != want {
		t.Fatalf("1.2 changed: %+v", r)
	}
	if r := runCmd(append(args, "--wp-cli="+tempFile(t, "empty", "[]"))...); r.code != 0 || !strings.Contains(r.stdout, `"schema_version": "1.4"`) || !strings.Contains(r.stdout, `"reason": "optional_not_found"`) || strings.Count(r.stdout, `"active": null`) != 3 {
		t.Error(r)
	}
	inactive := "--wp-cli=" + tempFile(t, "list", `[{"name":"hello","status":"inactive"}]`)
	if r := runCmd(append(args, inactive)...); r.code != 0 || !strings.Contains(r.stdout, `"schema_version": "1.4"`) || !strings.Contains(r.stdout, `"active": false`) {
		t.Fatal(r)
	}
}

func TestClientActivation(t *testing.T) {
	scanSupported(t)
	list := tempFile(t, "sites.txt", "shop\t"+sites+"/standard\t--client=north --wp-cli="+tempFile(t, "list", wpList)+"\n")
	dir := filepath.Join(t.TempDir(), "out")
	if r := runCmd("scan-all", "--sites-file="+list, "--out="+dir, "--advisories="+sample, "--releases="+releaseSample); r.code != 1 {
		t.Fatal(r)
	}
	file := filepath.Join(dir, "shop.json")
	r := runCmd("rematch", file, "--advisories="+sample, "--format=json")
	if r.code != 1 || !strings.Contains(r.stdout, `"schema_version": "1.4"`) || !strings.Contains(r.stdout, `"client": "north"`) || !strings.Contains(r.stdout, `"active": false`) {
		t.Fatal(r)
	}
	for _, format := range []string{"csv", "markdown"} {
		for _, view := range []string{"findings", "updates"} {
			args := []string{"fleet", view, file, "--client=north", "--by=client", "--inactive", "--format=" + format}
			if view == "updates" {
				args = append(args, "--all")
			}
			r := runCmd(args...)
			if r.code != 0 || !strings.Contains(r.stdout, "acme-premium") || strings.Contains(r.stdout, "agency-tools") || !strings.Contains(r.stdout, "north") {
				t.Errorf("%s %s: %+v", view, format, r)
			}
		}
	}
	if r := runCmd("fleet", "brief", file); r.code != 0 || strings.Contains(r.stdout, "north") || strings.Contains(r.stdout, `"active"`) {
		t.Error(r)
	}
	if r := runCmd("fleet", "diff", file, file, "--format=markdown"); r.code != 0 {
		t.Error(r)
	}
}

func FuzzSiteOptions(f *testing.F) {
	f.Add("--client=north --wp-cli=lists/shop.json")
	f.Add("--wp-cli=/one --wp-cli=/two")
	f.Add("--core-dir=wp --content-dir=content --client=../x")
	f.Fuzz(func(t *testing.T, text string) {
		var site siteArg
		if site.siteOptions(text) != nil {
			return
		}
		for _, option := range strings.Fields(text) {
			var duplicate siteArg
			if duplicate.siteOptions(text+" "+option) == nil {
				t.Fatal("accepted a repeated site option")
			}
		}
		if site.client != "" && !report.ValidClient(site.client) {
			t.Fatal("invalid client")
		}
		if strings.HasPrefix(site.wpCLIPath, "-") || tilde(site.wpCLIPath) {
			t.Fatal("invalid list path")
		}
	})
}

func TestWPCLIDiagnostics(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct{ input, want string }{
		{"", "empty"},
		{"[\n{\"name\":\"x\",\"status\":", "row 1: status: truncated JSON"},
		{`[{"name":"x","status":"secret"}]`, "row 1: status: unknown"},
		{`[{"name":"x","status":"inactive","secret":false}]`, "row 1: unexpected column"},
		{`{"themes":[{"name":"x","status":"active"},{"name":"x","status":"parent"}]}`, "themes row 2: name: duplicate"},
		{"hello\nhello", "line 2: name: duplicate"},
		{"PHP Warning: secret\n[]", "PHP warning"},
		{"Notice: secret\n[]", "PHP notice"},
	} {
		r := runCmd("scan", sites+"/standard", "--wp-cli="+tempFile(t, "list", tc.input))
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) || strings.Contains(r.stderr, "secret") ||
			strings.HasPrefix(tc.want, "PHP") && (!strings.Contains(r.stderr, "--skip-plugins --skip-themes") || !strings.Contains(r.stderr, "stderr")) {
			t.Errorf("%q: %+v", tc.want, r)
		}
	}
}

func TestWPCLIPHPHint(t *testing.T) {
	scanSupported(t)
	folders := newGapSite(t).dir
	for _, tc := range []struct {
		site, input string
		hint        bool
	}{
		{sites + "/standard", "hello.php", true},
		{folders, `[{"name":"foo.php","status":"active"}]`, true},
		{sites + "/standard", "other.php", true},
		{folders, "other.php", false},
		{sites + "/standard", "gone", false},
		{sites + "/standard", `{"themes":[{"name":"hello.php","status":"active"}]}`, false},
	} {
		r := runCmd("scan", tc.site, "--wp-cli="+tempFile(t, "list", tc.input), "--format=json")
		if r.code != 0 || !strings.Contains(r.stderr, "1 name did not match a plugin or theme") || strings.Contains(r.stderr, "drop .php") != tc.hint {
			t.Errorf("%s %s: %d %s", tc.site, tc.input, r.code, r.stderr)
		}
		var inv model.Inventory
		if err := json.Unmarshal([]byte(r.stdout), &inv); err != nil {
			t.Fatal(err)
		}
		for _, p := range inv.Plugins {
			if p.Kind == model.PluginStandard && p.Active != nil {
				t.Errorf("%s marked %s", tc.input, p.Slug)
			}
		}
	}
}

func TestWPCLIUnmatched(t *testing.T) {
	scanSupported(t)
	list := tempFile(t, "list", "gone6\nhello\ngone5\ngone4\ngone3\ngone2\ngone1\n")
	file := tempFile(t, "sites", "shop\t"+sites+"/standard\t--wp-cli="+list+"\n")
	for _, args := range [][]string{
		{"scan", sites + "/standard", "--wp-cli=" + list, "--format=json"},
		{"scan-all", "--sites-file=" + file, "--out=" + t.TempDir()},
	} {
		r := runCmd(args...)
		if r.code != 0 || !strings.Contains(r.stderr, "6 names") || !strings.Contains(r.stderr, "gone1, gone2, gone3, gone4, gone5") || strings.Contains(r.stderr, "gone6") {
			t.Errorf("%s: %d %s", args[0], r.code, r.stderr)
		}
	}
}

func TestComponentSiteCount(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	list := tempFile(t, "sites", "shop\t"+sites+"/standard\t--client=north --wp-cli="+tempFile(t, "list", wpList)+"\nother\t"+sites+"/bedrock\t--client=south\n")
	if r := runCmd("scan-all", "--sites-file="+list, "--out="+dir); r.code != 0 {
		t.Fatal(r)
	}
	for _, flag := range []string{"--inactive", "--active", "--client=north"} {
		r := runCmd("fleet", "components", dir, flag)
		if r.code != 0 || !strings.Contains(r.stdout, "on 1 site") {
			t.Errorf("%s: %+v", flag, r)
		}
	}
}
