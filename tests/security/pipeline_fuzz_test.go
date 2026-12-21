//go:build unix

package security_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/composer"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/wordpress"
)

// FuzzPipeline drives the whole offline pipeline on an in-memory site whose
// file contents and names come from the fuzzer: wordpress.Scan and
// composer.Scan, then report.Render in every format, then report.Decode of
// the JSON and every fleet view over the decoded site. Invariants:
//   - nothing panics;
//   - a rendered inventory always validates and round-trips through Decode;
//   - text and markdown output carry no C0/C1/bidi/zero-width characters;
//   - CSV output has no formula-leading cell.
func FuzzPipeline(f *testing.F) {
	f.Add("akismet", "<?php\n/*\nPlugin Name: A\nVersion: 1.0\n*/", "/*\nTheme Name: T\nVersion: 2\n*/", "6.4.2", `{"packages":[{"name":"a/b","version":"1.0"}]}`)
	f.Add("a\x1b[31m", "Plugin Name: \u202e\x9b\nVersion: =1+1", "Theme Name: <b>|x|</b>\nVersion: 1", "6.4\x00", `{"packages":[{"name":"=cmd/x","version":"-1"}]}`)
	f.Add("-x", "Plugin Name: [x](javascript:1)\nVersion: 01.0.0-beta+1", "Version: 9999999999999999999999", "", `{"packages":null}`)
	f.Fuzz(func(t *testing.T, slug, pluginHead, themeHead, coreVer, lock string) {
		files := map[string]string{
			"wp-config.php":           "<?php",
			"wp-includes/version.php": "<?php\n$wp_version = '" + coreVer + "';\n",
			"composer.lock":           lock,
		}
		if slug != "" && !strings.ContainsAny(slug, "/\x00") && slug != "." && slug != ".." {
			files["wp-content/plugins/"+slug+"/"+slug+".php"] = pluginHead
			files["wp-content/plugins/"+slug+".php"] = pluginHead
			files["wp-content/themes/"+slug+"/style.css"] = themeHead
		}
		files["wp-content/themes/t/style.css"] = themeHead
		files["wp-content/mu-plugins/m.php"] = pluginHead
		mfs := &fsread.MemFS{Files: files}
		wp, err := wordpress.Scan(mfs, wordpress.Options{})
		if err != nil {
			return
		}
		inv := &model.Inventory{
			SchemaVersion:  model.SchemaVersion,
			ScannerVersion: "fuzz",
			CollectedAt:    "2026-12-15T00:00:00Z",
			WordPress:      wp.WordPress,
			Plugins:        wp.Plugins,
			Themes:         wp.Themes,
			Checks:         append([]model.Check{}, wp.Checks...),
		}
		var cc model.Check
		inv.Composer, cc = composer.Scan(mfs)
		inv.Checks = append(inv.Checks, cc, model.Check{ID: model.CheckAdvisories, Status: model.CheckSkipped, Reason: model.Str(model.ReasonNoDataset), Skipped: []model.SkippedCount{}})
		inv.Status = model.StatusComplete
		for _, c := range inv.Checks {
			if c.Status == model.CheckPartial || c.Status == model.CheckFailed {
				inv.Status = model.StatusPartial
			}
		}
		var js bytes.Buffer
		if err := report.Render(&js, inv, report.FormatJSON, report.Options{}); err != nil {
			t.Fatalf("scanner output does not validate: %v", err)
		}
		for _, fm := range []report.Format{report.FormatText, report.FormatMarkdown} {
			var b bytes.Buffer
			if err := report.Render(&b, inv, fm, report.Options{Width: 60}); err != nil {
				t.Fatal(err)
			}
			if h := fuzzHazard(b.Bytes()); h != "" {
				t.Fatalf("format %v: %s in %q", fm, h, b.String())
			}
		}
		dec, err := report.Decode(bytes.NewReader(js.Bytes()))
		if err != nil {
			t.Fatalf("own JSON does not decode: %v\n%s", err, js.String())
		}
		sites := []fleet.Site{{Path: "a.json", Name: "a", Inv: dec}, {Path: "b.json", Name: "b", Inv: inv}}
		q, _ := fleet.ParseQuery("any", "*", "")
		views := []any{fleet.Summary(sites, clocktest.Now()), fleet.Search(sites, q), fleet.Components(sites, false), fleet.Findings(sites, "unknown"), fleet.Diff(sites[0], sites[1]),
			fleet.DiffSites(sites[0], sites[1], true), fleet.DiffFleets(sites[:1], sites, false, nil).Filter("high", true)}
		for _, v := range views {
			for _, name := range []string{"text", "markdown", "json", "csv"} {
				fm, err := fleet.ParseFormat(name)
				if err != nil {
					t.Fatal(err)
				}
				var b bytes.Buffer
				if err := fleet.Render(&b, v, fm, report.Options{Width: 60, Now: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}); err != nil {
					continue // a view may not support every format
				}
				switch name {
				case "json":
					if !json.Valid(b.Bytes()) {
						t.Fatalf("fleet json invalid")
					}
				case "csv":
					cells, err := csvFormulaCells(b.Bytes())
					if err != nil || len(cells) > 0 {
						t.Fatalf("fleet csv: %v %q", err, cells)
					}
					// RFC 4180 line ends are CRLF.
					if h := fuzzHazard(bytes.ReplaceAll(b.Bytes(), []byte("\r\n"), []byte("\n"))); h != "" {
						t.Fatalf("fleet csv: %s", h)
					}
				default:
					if h := fuzzHazard(b.Bytes()); h != "" {
						t.Fatalf("fleet %s: %s", name, h)
					}
				}
			}
		}
	})
}

func fuzzHazard(b []byte) string {
	if !utf8.Valid(b) {
		return "invalid UTF-8"
	}
	for _, r := range string(b) {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || invisibleRune(r) {
			return fmt.Sprintf("hazard rune %U", r)
		}
	}
	return ""
}

// FuzzFleetDecode feeds arbitrary bytes as an inventory file to
// report.Decode and, when accepted, through every fleet view and format.
func FuzzFleetDecode(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":"1.0"}`))
	// The one seed that decodes: findings with both marks.
	marked, err := os.ReadFile(filepath.Join("..", "..", "internal", "report", "testdata", "golden", "accepted.json"))
	if err != nil {
		f.Fatal(err)
	}
	if _, err := report.Decode(bytes.NewReader(marked)); err != nil {
		f.Fatalf("seed: %v", err)
	}
	f.Add(marked)
	f.Fuzz(func(t *testing.T, b []byte) {
		inv, err := report.Decode(bytes.NewReader(b))
		if err != nil {
			return
		}
		sites := []fleet.Site{{Path: "x.json", Name: "x", Inv: inv}, {Path: "y.json", Name: "y", Inv: inv}}
		q, _ := fleet.ParseQuery("any", "*", "")
		for _, v := range []any{fleet.Summary(sites, clocktest.Now()), fleet.Search(sites, q), fleet.Components(sites, true), fleet.Findings(sites, "unknown"), fleet.Diff(sites[0], sites[1]),
			fleet.DiffSites(sites[0], sites[1], true), fleet.DiffFleets(sites[:1], sites, false, nil).Filter("high", true)} {
			for _, name := range []string{"text", "markdown", "json", "csv"} {
				fm, _ := fleet.ParseFormat(name)
				var out bytes.Buffer
				if fleet.Render(&out, v, fm, report.Options{}) != nil {
					continue
				}
				if name != "json" {
					if h := fuzzHazard(bytes.ReplaceAll(out.Bytes(), []byte("\r\n"), []byte("\n"))); h != "" {
						t.Fatalf("%s: %s", name, h)
					}
				}
			}
		}
	})
}
