package report

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// noContent is a standard site whose wp-content is not where WordPress keeps
// it by default.
func noContent(layout string) *model.Inventory {
	inv := baseInventory()
	inv.WordPress.Layout = layout
	inv.Plugins, inv.Themes, inv.Status = nil, nil, model.StatusPartial
	inv.Checks = checks(model.CheckCore, "ok", model.CheckPlugins, "failed:not_found", model.CheckThemes, "failed:not_found",
		model.CheckComposer, "skipped:not_enabled", model.CheckAdvisories, "skipped:no_dataset")
	return inv
}

// TestMovedContentHint: when neither plugins nor themes were found in a
// standard layout, the report names wp-content and --content-dir. It says
// where to look without reading wp-config.php.
func TestMovedContentHint(t *testing.T) {
	const hint = "wp-content was not found next to wp-includes. If wp-config.php moves it (WP_CONTENT_DIR), scan again with --content-dir=PATH"
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := strings.ReplaceAll(strings.Join(strings.Fields(string(render(t, noContent(model.LayoutStandard), f, Options{Width: 100}))), " "), `\_`, "_")
		if strings.Count(out, hint) != 1 {
			t.Errorf("%s: want the hint once:\n%s", f, out)
		}
	}
	themesOnly := noContent(model.LayoutStandard)
	themesOnly.Themes = []model.Theme{}
	themesOnly.Checks[2] = checks(model.CheckThemes, "ok")[0]
	for name, inv := range map[string]*model.Inventory{"custom": noContent(model.LayoutCustom), "themes there": themesOnly} {
		if out := string(render(t, inv, FormatText, Options{Width: 100})); strings.Contains(out, "WP_CONTENT_DIR") {
			t.Errorf("%s: hint without need:\n%s", name, out)
		}
	}
}
