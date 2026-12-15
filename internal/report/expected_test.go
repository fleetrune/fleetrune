package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestParserOutputsValidate takes the plugin, theme and Composer arrays that
// the parsers produce for the synthetic sites (testdata/sites/expected) and
// checks that Validate, the JSON renderer, Decode and the schema accept them.
// It guards against the report grammar drifting from the parser grammar.
func TestParserOutputsValidate(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "sites", "expected", "*.json"))
	if len(files) == 0 {
		t.Skip("no parser expectations present")
	}
	root := loadSchema(t)
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var exp struct {
				WordPress     model.WordPress         `json:"wordpress"`
				Plugins       []model.Plugin          `json:"plugins"`
				Themes        []model.Theme           `json:"themes"`
				Composer      []model.ComposerPackage `json:"composer"`
				Checks        []model.Check           `json:"checks"`
				ComposerCheck *model.Check            `json:"composer_check"`
			}
			if err := json.Unmarshal(b, &exp); err != nil {
				t.Fatal(err)
			}
			inv := baseInventory()
			inv.WordPress, inv.Plugins, inv.Themes, inv.Composer = exp.WordPress, exp.Plugins, exp.Themes, exp.Composer
			composerCheck := model.Check{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: ptr(model.ReasonNotEnabled), Skipped: []model.SkippedCount{}}
			if exp.ComposerCheck != nil {
				composerCheck = *exp.ComposerCheck
			} else {
				inv.Composer = nil
			}
			inv.Checks = append(exp.Checks, composerCheck,
				model.Check{ID: model.CheckAdvisories, Status: model.CheckSkipped, Reason: ptr(model.ReasonNoDataset), Skipped: []model.SkippedCount{}})
			inv.Status = model.StatusComplete
			if len(IncompleteChecks(inv)) > 0 {
				inv.Status = model.StatusPartial
			}
			if err := Validate(inv); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			for _, v := range variants {
				var buf bytes.Buffer
				if err := Render(&buf, inv, v.format, v.opts); err != nil {
					t.Fatalf("Render %s: %v", v.ext, err)
				}
				if v.format != FormatJSON {
					continue
				}
				if err := schemaValidate(t, root, buf.Bytes()); err != nil {
					t.Errorf("schema: %v", err)
				}
				if _, err := Decode(&buf); err != nil {
					t.Errorf("Decode: %v", err)
				}
			}
		})
	}
}

func TestComposerAndThemeGrammar(t *testing.T) {
	for v, ok := range map[string]bool{
		"1.2.3": true, "v2.2.0": true, "dev-main": true, "dev-latest": true, "dev-feature/login": true,
		"dev-a/b/c": true, "2.x-dev": true, "dev-": false, "dev-/x": false, "main": false,
		"1.0/x": false, "feature/login": false, "dev-main#abc": false, "dev main": false,
	} {
		inv := completeNoDataset()
		inv.Composer[0].Version = v
		if err := Validate(inv); (err == nil) != ok {
			t.Errorf("composer version %q: accepted=%v, want %v", v, err == nil, ok)
		}
	}
	for s, ok := range map[string]bool{"group/beta": true, "beta": true, "a/b/c": false, "/beta": false, "group/": false, "../x": false} {
		inv := completeWithFindings()
		inv.Themes[2].Slug = s // no findings refer to it
		inv.Themes[1].Parent = ptr(s)
		if err := Validate(inv); (err == nil) != ok {
			t.Errorf("theme slug/parent %q: accepted=%v, want %v", s, err == nil, ok)
		}
	}
	// A must-use plugin with every optional field unknown is valid.
	inv := completeWithFindings()
	inv.Plugins = append(inv.Plugins, model.Plugin{Slug: "loader", EntryID: "loader.php", Kind: model.PluginMustUse, OriginHint: model.OriginUnknown})
	if err := Validate(inv); err != nil {
		t.Errorf("bare must-use plugin rejected: %v", err)
	}
}
