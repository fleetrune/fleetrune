package releases

import (
	"os"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/model"
)

func TestReleaseFile(t *testing.T) {
	b, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if _, err := Read(strings.NewReader(s), clocktest.Now()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		s + "{}",
		s[:len(s)-8],
		strings.Replace(s, "true", "false", 1),
		strings.Replace(s, `"records":4`, `"records":2`, 1),
		strings.Replace(s, `"agency-tools"`, `"../secret"`, 1),
		strings.Replace(s, "agency-tools", "agency-loader", 1),
		strings.Replace(s, `"latest":"2"`, `"latest":"2","latest":"3"`, 1),
		strings.Replace(s, "6.9", "bad", 1),
	} {
		if _, err := Read(strings.NewReader(bad), clocktest.Now()); err == nil {
			t.Error("accepted invalid file", bad)
		}
	}
}

func TestReleaseFileName(t *testing.T) {
	data, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/private notes.json"
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(path, nil, clocktest.Now())
	if err != nil || f.name != "withheld" {
		t.Fatalf("%v, %v", f, err)
	}
}

func FuzzRead(f *testing.F) {
	b, _ := os.ReadFile("../../testdata/advisories/sample-releases.json")
	f.Add(string(b))
	f.Fuzz(func(t *testing.T, s string) {
		recognised := recognise(strings.NewReader(s))
		if _, err := Read(strings.NewReader(s), clocktest.Now()); err == nil && !recognised {
			t.Fatal("valid release file not recognised")
		}
	})
}

func TestReleaseUpdated(t *testing.T) {
	if !ValidUpdated("2026-12-08T14:29:00Z") {
		t.Fatal("refused UTC date")
	}
	for _, s := range []string{"2026-02-29T14:29:00Z", "2026-12-08T25:29:00Z", "2026-12-08 2:29pm GMT", "2026-12-08T14:29:00+00:00", "2026-12-08"} {
		if ValidUpdated(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestReleaseSourceCounts(t *testing.T) {
	data, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(data), `"duplicates":0`, `"duplicates":1`, 1)
	older := strings.Replace(s, `,"directory":{"results":4,"duplicates":1,"invalid":0}`, "", 1)
	if _, err := Read(strings.NewReader(older), clocktest.Now()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(older, `"complete":true,"records":4`, `"complete":false,"records":4`, 1),
		strings.Replace(s, `"results":4`, `"results":5`, 1),
		strings.Replace(s, `"results":4`, `"results":0`, 1),
		strings.Replace(s, `"duplicates":1`, `"duplicates":-1`, 1),
		strings.Replace(s, `"invalid":0`, `"invalid":1`, 1),
		strings.Replace(s, `"invalid":0`, `"invalid":999999999`, 1),
		strings.Replace(s, `"complete":true,"records":4`, `"complete":false,"records":4`, 1),
		strings.Replace(s, `"records":1`, `"records":1,"directory":{"results":1,"duplicates":0,"invalid":0}`, 1),
	} {
		if _, err := Read(strings.NewReader(bad), clocktest.Now()); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestReleaseInvalidReasons(t *testing.T) {
	data, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(data), `"duplicates":0,"invalid":0`, `"duplicates":5,"invalid":1`, 1)
	with := func(value string) string {
		return strings.Replace(s, `"records":4`, `"records":4,"invalid_reasons":`+value, 1)
	}
	for _, valid := range []string{s, with(`["slug has invalid characters"]`)} {
		if _, err := Read(strings.NewReader(valid), clocktest.Now()); err != nil {
			t.Error(err)
		}
	}
	many := func(value string) string {
		return strings.Replace(with(value), `"duplicates":5,"invalid":1`, `"duplicates":50,"invalid":6`, 1)
	}
	for _, bad := range []string{
		many(`["slug too long","slug too long"]`),
		many(`["slug too long","version too long","version has no digit","slug missing or empty","invalid slug prefix","version missing or empty"]`),
		with(`["SECRET\u001b"]`), with(`null`), with(`[]`),
		with(`["slug has invalid characters","version has no digit"]`),
		strings.Replace(with(`["version has no digit"]`), `"invalid":1`, `"invalid":0`, 1),
	} {
		if _, err := Read(strings.NewReader(bad), clocktest.Now()); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error("unsafe reason accepted or echoed")
		}
	}
}

func TestReleaseGenerationTime(t *testing.T) {
	b, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, date := range []string{"0001-01-01T00:00:00Z", "2002-12-31T23:59:59Z", "9999-12-31T23:59:59Z"} {
		if _, err := Read(strings.NewReader(strings.Replace(string(b), "2026-12-15T00:00:00Z", date, 1)), clocktest.Now()); err == nil {
			t.Error("accepted", date)
		}
	}
}

func TestInstalledCoreBranch(t *testing.T) {
	f := File{Core: Core{Latest: "7.2", Branches: map[string]string{"6.8": "6.8.13", "7.2": "7.2"}}}
	for _, tc := range []struct{ installed, want, state string }{
		{"6.8.3", "6.8.13", "update_available"},
		{"6.8.13", "6.8.13", "update_available"},
		{"7.2.0", "7.2", "up_to_date"},
		{"v7.2", "7.2", "up_to_date"},
		{"7.2-RC1", "7.2", "update_available"},
		{"7.3", "", "newer_than_listed"},
	} {
		inv := &model.Inventory{WordPress: model.WordPress{Version: model.Str(tc.installed)}}
		f.Apply(inv, model.ReleaseHints{}, 0)
		r := inv.WordPress.Release
		if r.State != tc.state || r.Latest != "7.2" || (r.BranchLatest == nil) != (tc.want == "") || r.BranchLatest != nil && *r.BranchLatest != tc.want {
			t.Errorf("%s: %+v", tc.installed, r)
		}
	}
}

func TestReleaseMainFileTie(t *testing.T) {
	f := File{Plugins: map[string]Entry{"demo": {Latest: model.Str("2")}}}
	inv := &model.Inventory{}
	for _, file := range []string{"demo.php", "Demo.php", "other.php", "private.php"} {
		p := model.Plugin{Kind: model.PluginStandard, Slug: "demo", EntryID: "demo/" + file, Version: model.Str("1")}
		if file == "private.php" {
			p.OriginHint = model.OriginCustomUpdateSource
		}
		inv.Plugins = append(inv.Plugins, p)
	}
	f.Apply(inv, model.ReleaseHints{}, 0)
	for _, p := range inv.Plugins {
		r := p.Release
		if p.OriginHint == model.OriginCustomUpdateSource {
			if r.State != model.ReleaseOwnSource || r.Note != nil {
				t.Error(p.EntryID, r)
			}
		} else if r.State != model.ReleaseAvailable || r.Note == nil || *r.Note != model.ReleaseMainUnknown || r.Reason != nil {
			t.Error(p.EntryID, r)
		}
	}
}
