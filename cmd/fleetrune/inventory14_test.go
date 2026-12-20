package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
)

func TestInventory13Unchanged(t *testing.T) {
	scanSupported(t)
	// Output at b762cdb, with collected_at set to the test clock.
	original, err := os.ReadFile("testdata/subdir-v1.3.json")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(string(original), "0.5.0-dev", buildinfo.Version, 1)
	r := runCmd("scan", sites+"/subdir", "--core-dir=wp", "--content-dir=content", "--client=north", "--format=json")
	if r.code != 0 || r.stdout != want {
		t.Fatalf("1.3 changed: %+v", r)
	}
}

func TestSavedPluginCoverage(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	s.write("wp-content/themes/custom/style.css", "Theme Name: Custom\nVersion: 1.0\n")
	for _, release := range []bool{false, true} {
		args := []string{"scan", s.dir, wp, "--plugin-coverage", "--format=json"}
		if release {
			args = append(args, "--releases="+releaseSample)
		}
		r := runCmd(args...)
		var doc struct {
			Version  string `json:"schema_version"`
			Coverage struct {
				Plugins, Themes []string
				NotListed       *struct{ Plugins, Themes []string } `json:"not_listed"`
			} `json:"plugin_coverage"`
		}
		c := &doc.Coverage
		if r.code != 0 || json.Unmarshal([]byte(r.stdout), &doc) != nil || doc.Version != "1.4" || strings.Join(c.Plugins, ",") != "bar" || strings.Join(c.Themes, ",") != "custom" || (c.NotListed != nil) != release {
			t.Fatalf("saved coverage: %+v %s", doc, r.stderr)
		}
		if release && (strings.Join(c.NotListed.Plugins, ",") != "bar" || strings.Join(c.NotListed.Themes, ",") != "custom") {
			t.Errorf("not listed: %+v", c.NotListed)
		}
		file := tempFile(t, "shop.json", r.stdout)
		if got := runCmd("report", file); got.code != 0 || !strings.Contains(got.stdout, "bar") || !strings.Contains(got.stdout, "advisory record") {
			t.Error(got)
		}
		checkClient(t, runCmd("report", file, "--audience=client"), "The vulnerability list had no records for 1 plugin and 1 theme.")
		if release {
			got := runCmd("fleet", "coverage", file, "--format=md")
			if got.code != 0 || !strings.Contains(got.stdout, "not found in the release data") {
				t.Error(got)
			}
		}
		for _, change := range [][2]string{{`"1.4"`, `"1.3"`}, {`"bar"`, `"missing"`}, {`"bar"`, `"bar","bar"`}, {`"bar"`, `"foo"`}} {
			before, after, _ := strings.Cut(r.stdout, `"plugin_coverage":`)
			bad := before + `"plugin_coverage":` + strings.Replace(after, change[0], change[1], 1)
			if change[0] == `"1.4"` {
				bad = strings.Replace(r.stdout, change[0], change[1], 1)
			}
			if got := runCmd("validate", tempFile(t, "bad.json", bad)); got.code == 0 {
				t.Errorf("accepted %v", change)
			}
		}
	}
}

func TestFleetCoverage(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	list := tempFile(t, "sites", "shop\t"+s.dir+"\t--client=north --plugin-coverage\nblog\t"+s.dir+"\t--client=south\n")
	for _, extra := range [][]string{nil, {"--verbose"}} {
		args := []string{"scan-all", wp, "--dry-run", "--out=" + t.TempDir(), "--sites-file=" + list}
		r := runCmd(append(args, extra...)...)
		if r.code != 0 || strings.Count(r.stdout, "--plugin-coverage") != 1 {
			t.Error(r)
		}
	}
	for _, global := range []bool{false, true} {
		dir := t.TempDir()
		args := []string{"scan-all", wp, "--out=" + dir, "--sites-file=" + list}
		if global {
			args = append(args, "--plugin-coverage")
		}
		if r := runCmd(args...); r.code != 0 {
			t.Fatal(r)
		}
		for _, format := range []string{"text", "md", "json", "csv"} {
			machine := format == "csv" || format == "json"
			r := runCmd("fleet", "coverage", dir, "--format="+format, "--by=client")
			if r.code != 0 || !strings.Contains(r.stdout, "north") || !strings.Contains(r.stdout, "south") {
				t.Errorf("%s: %+v", format, r)
			}
			// Only the per-site rows omit foo, which has an advisory record.
			wantBar := 2
			if machine && !global {
				wantBar = 1
			}
			if strings.Contains(r.stdout, "shop") != machine || strings.Contains(r.stdout, "foo") == machine || strings.Count(r.stdout, "bar") != wantBar {
				t.Errorf("%s: %+v", format, r)
			}
			r = runCmd("fleet", "coverage", dir, "--format="+format, "--client=north")
			if r.code != 0 || strings.Contains(r.stdout, "blog") || !strings.Contains(r.stdout, "bar") {
				t.Errorf("%s: %+v", format, r)
			}
		}
		if global {
			for _, format := range []string{"text", "md", "json", "csv"} {
				args := []string{"fleet", "coverage", dir, "--format=" + format}
				totals := runCmd(args...)
				detail := runCmd(append(args, "--by=site")...)
				if detail.code != 0 || !strings.Contains(detail.stdout, "shop") || !strings.Contains(detail.stdout, "blog") || strings.Count(detail.stdout, "bar") != 2 || strings.Contains(detail.stdout, "foo") {
					t.Errorf("%s by site: %+v", format, detail)
				}
				if format == "csv" || format == "json" {
					if totals.stdout != detail.stdout || totals.code != 0 {
						t.Errorf("%s changed: %+v", format, totals)
					}
				} else if totals.code != 0 || strings.Count(totals.stdout, "bar") != 1 || strings.Contains(totals.stdout, "shop") || !strings.Contains(totals.stdout, "2 checked") || !strings.Contains(totals.stdout, "2 with no advisory record") {
					t.Errorf("%s totals: %+v", format, totals)
				}
			}
			if r := runCmd("fleet", "coverage", dir, "--by=other"); r.code != exitUsage || !strings.Contains(r.stderr, "--by must be site or client") {
				t.Error(r)
			}
		}
		if !global {
			r := runCmd("fleet", "coverage", dir, "--client=south")
			if !strings.Contains(r.stdout, "--plugin-coverage") {
				t.Error(r)
			}
		}
	}
}

func TestSavedActivationList(t *testing.T) {
	scanSupported(t)
	path := tempFile(t, "private-list.json", "missing\nhello.php\n")
	exported := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, exported, exported); err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", sites + "/subdir", "--core-dir=wp", "--content-dir=content", "--wp-cli=" + path, "--format=json"}
	r := runCmd(args...)
	if r.code != 0 || strings.Contains(r.stdout, filepath.Dir(path)) || strings.Contains(r.stdout, `"missing"`) || strings.Contains(r.stdout, `"active": true`) {
		t.Fatal(r)
	}
	for _, key := range []string{`"schema_version": "1.4"`, `"file": "private-list.json"`, `"exported_at": "2026-12-07T10:00:00Z"`, `"unmatched": 2`, `"warning": "drop_php"`, `"stale": true`} {
		if !strings.Contains(r.stdout, key) {
			t.Errorf("missing %s", key)
		}
	}
	file := tempFile(t, "site.json", r.stdout)
	// The JSON view already carries a formatted note. Keep that value
	// stable for readers of earlier views.
	machine := runCmd("fleet", "summary", file, "--format=json")
	if machine.code != 0 || !strings.Contains(machine.stdout, "activation list from 2026-12-07 (8 days old); 2 names did not match (stale)") {
		t.Error(machine)
	}
	for _, cmd := range [][]string{{"report", file}, {"fleet", "summary", file}, {"fleet", "findings", file}, {"fleet", "components", file}, {"fleet", "coverage", file}, {"fleet", "updates", file}, {"fleet", "find", "hello", file}} {
		for _, format := range []string{"text", "markdown"} {
			got := runCmd(append(cmd, "--format="+format)...)
			out := strings.Join(strings.Fields(got.stdout), " ")
			if got.code != 0 || !strings.Contains(out, "activation list from 2026-12-07 (8 days old, over the age limit). 2 names did not match a plugin or theme") || !strings.Contains(out, "drop .php") {
				t.Errorf("%v %s: %s %s", cmd, format, out, got.stderr)
			}
		}
	}
	for _, cmd := range [][]string{{"report", file}, {"fleet", "updates", file}, {"fleet", "diff", file, file}} {
		got := runCmd(append(cmd, "--audience=client")...)
		checkClient(t, got, "2026-12-15")
		if strings.Contains(got.stdout, "2026-12-07") || strings.Contains(got.stdout, ".php") || strings.Contains(got.stdout, "private-list") {
			t.Error(got)
		}
	}
	if got := runCmd(append(args, "--max-wp-cli-age=8d")...); got.code != 0 || !strings.Contains(got.stdout, `"stale": false`) {
		t.Error(got)
	}
	if got := runCmd(append(args, "--max-wp-cli-age=0d")...); got.code != exitUsage {
		t.Error(got)
	}
}

func TestRematchAndBrief14(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	wp, _ := gapData(t)
	file := s.scan(filepath.Join(t.TempDir(), "shop.json"), wp, "--plugin-coverage", "--wp-cli="+tempFile(t, "private.json", "gone\n"))
	client := runCmd("report", file, "--audience=client")
	checkClient(t, client, "The vulnerability list had no records for")
	if strings.Contains(client.stdout, "bar") || strings.Contains(client.stdout, "--plugin-coverage") {
		t.Error(client)
	}
	data, err := os.ReadFile(strings.TrimPrefix(wp, "--advisories="))
	s.must(err)
	changed := tempFile(t, "new.json", strings.Replace(string(data), `"foo"`, `"bar"`, 1))
	r := runCmd("rematch", file, "--advisories="+changed, "--format=json")
	_, after, ok := strings.Cut(r.stdout, `"plugin_coverage":`)
	if r.code != 0 || !ok || !strings.Contains(strings.Split(after, "]")[0], `"foo"`) || !strings.Contains(r.stdout, `"file": "private.json"`) {
		t.Fatal(r)
	}
	if got := runCmd("fleet", "brief", file); got.code != 0 || strings.Contains(got.stdout, "private.json") || strings.Contains(got.stdout, `"bar"`) {
		t.Error(got)
	}
}

func TestScanAllActivationAge(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	path := tempFile(t, "private+list.json", "unknown\n")
	exported := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, exported, exported); err != nil {
		t.Fatal(err)
	}
	list := tempFile(t, "sites", "shop\t"+s.dir+"\t--wp-cli="+path+"\n")
	for _, age := range []string{"24h", "23h"} {
		dir := t.TempDir()
		if r := runCmd("scan-all", "--max-wp-cli-age="+age, "--sites-file="+list, "--out="+dir); r.code != 0 {
			t.Fatal(r)
		}
		b, err := os.ReadFile(filepath.Join(dir, "shop.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{`"file": "withheld"`, `"warning": "unmatched"`, `"stale": ` + map[string]string{"24h": "false", "23h": "true"}[age]} {
			if !strings.Contains(string(b), field) {
				t.Errorf("%s: missing %s", age, field)
			}
		}
	}
}

func TestActivationListMatched(t *testing.T) {
	scanSupported(t)
	s := newGapSite(t)
	path := tempFile(t, "list", "foo\n")
	exported := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	s.must(os.Chtimes(path, exported, exported))
	for _, age := range []string{"23h", "7d"} {
		r := runCmd("scan", s.dir, "--wp-cli="+path, "--max-wp-cli-age="+age)
		out := strings.Join(strings.Fields(r.stdout), " ")
		if r.code != 0 || !strings.Contains(out, "All names matched") || strings.Contains(out, "did not match") || strings.Contains(out, "over the age limit") != (age == "23h") {
			t.Error(r)
		}
	}
	for _, cmd := range []string{"scan", "scan-all"} {
		r := runCmd(cmd, "--help")
		has(t, cmd, r.stdout, "modification time", "cp -p", "rsync -t")
	}
}

func TestActivationListSameSecond(t *testing.T) {
	scanSupported(t)
	path := tempFile(t, "list.json", "missing\n")
	for _, delta := range []time.Duration{900 * time.Millisecond, time.Second} {
		exported := bedrockNow.Add(delta)
		if err := os.Chtimes(path, exported, exported); err != nil {
			t.Fatal(err)
		}
		r := runAt(bedrockNow, nil, false, "scan", sites+"/bedrock", "--wp-cli="+path, "--format=json")
		file := tempFile(t, "scan.json", r.stdout)
		for _, view := range []result{r, runCmd("report", file), runCmd("fleet", "summary", file, "--format=json")} {
			out := view.stderr + view.stdout
			if view.code != 0 || !strings.Contains(out, "activation list from") || strings.Contains(out, "after the scan") != (delta >= time.Second) || strings.Contains(out, "-1 days") {
				t.Errorf("%v: %s", delta, out)
			}
		}
	}
}
