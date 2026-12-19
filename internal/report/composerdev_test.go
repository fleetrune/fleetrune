package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// withoutDevelopment is composerSite scanned with --no-composer-dev.
func withoutDevelopment() *model.Inventory {
	inv := composerSite()
	inv.ScannerVersion = "0.3.1-dev"
	inv.Composer = slices.DeleteFunc(inv.Composer, func(p model.ComposerPackage) bool { return p.Group == model.ComposerDevelopment })
	inv.Findings = slices.DeleteFunc(inv.Findings, func(f model.Finding) bool { return deref(f.ComposerGroup) == model.ComposerDevelopment })
	inv.ComposerDevelopmentLeftOut = true
	inv.Extend12()
	return inv
}

// TestNoComposerDevReport: the text and Markdown reports say that the
// development packages were left out, instead of counting none.
func TestNoComposerDevReport(t *testing.T) {
	inv := withoutDevelopment()
	if err := Validate(inv); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := string(render(t, inv, f, Options{Width: 100}))
		if !strings.Contains(out, "development packages left out (--no-composer-dev)") || strings.Contains(out, "0 development") {
			t.Errorf("%s:\n%s", f, out)
		}
	}
	if out := string(render(t, composerSite(), FormatText, Options{Width: 100})); strings.Contains(out, "left out") {
		t.Errorf("without the option:\n%s", out)
	}
}

// TestNoComposerDevValidate: the field needs 1.2, and then no development
// package anywhere.
func TestNoComposerDevValidate(t *testing.T) {
	for name, change := range map[string]func(*model.Inventory){
		"in 1.1":  func(inv *model.Inventory) { inv.SchemaVersion = model.SchemaVersionExtended },
		"listed":  func(inv *model.Inventory) { inv.Composer = composerSite().Composer },
		"finding": func(inv *model.Inventory) { inv.Findings = composerSite().Findings },
		"undetermined": func(inv *model.Inventory) {
			inv.ComposerAdvisories.Undetermined[0].ComposerGroup = ptr(model.ComposerDevelopment)
		},
	} {
		inv := withoutDevelopment()
		change(inv)
		if err := Validate(inv); err == nil || !strings.Contains(err.Error(), "composer_development_left_out") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
