package wordpress

import (
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// ScanComponent reads one repository. The slug supplies the installed
// identity only. It never selects a file to open.
func ScanComponent(fs fsread.FS, slug string) (Result, error) {
	if !validIdentifier(slug) || hasCore(fs, ".") || hasCore(fs, bedrockCore) {
		return Result{}, ErrUnsupportedLayout
	}
	entries, err := fs.ReadDir(".")
	if err != nil {
		return Result{}, err
	}
	s := scanner{fs: fs}
	var t tally
	result := Result{WordPress: model.WordPress{Layout: model.LayoutCustom, Component: true}}
	for _, e := range entries {
		theme := e.Name == policy.ThemeStylesheet
		if !theme && (strings.HasPrefix(e.Name, ".") || !strings.HasSuffix(e.Name, ".php") || strings.EqualFold(e.Name, "wp-config.php")) {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			t.skip(model.ReasonSymlinkSkipped)
			continue
		case fsread.KindOther:
			t.skip(model.ReasonSpecialFile)
			continue
		case fsread.KindDir:
			continue
		}
		if theme {
			data, _, err := fs.ReadHead(e.Name, policy.MaxHeaderBytes)
			if err != nil {
				t.skipErr(err)
				continue
			}
			th, named, reasons := parseTheme(data, slug)
			if !named {
				continue
			}
			for _, r := range reasons {
				t.add(r)
			}
			result.Themes = append(result.Themes, th)
		} else {
			entry := slug + "/" + e.Name
			if !validIdentifier(e.Name) || len(entry) > policy.MaxIdentifierLen {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			if s.readPlugin(e.Name, slug, entry, model.PluginStandard, &result.Plugins, &t) {
				break
			}
		}
		if len(result.Plugins)+len(result.Themes) > 1 {
			return Result{}, ErrAmbiguousLayout
		}
	}
	selected := model.CheckThemes
	switch {
	case len(result.Plugins) == 1:
		selected = model.CheckPlugins
		if result.Plugins[0].Version == nil {
			t.add(model.ReasonUnknownVersion)
		}
	case len(result.Themes) == 1:
		if result.Themes[0].Version == nil {
			t.add(model.ReasonUnknownVersion)
		}
	default:
		return Result{}, ErrUnsupportedLayout
	}
	for _, id := range []string{model.CheckCore, model.CheckPlugins, model.CheckThemes} {
		c := model.Check{ID: id, Status: model.CheckSkipped, Reason: model.Str(model.ReasonNotEnabled), Skipped: []model.SkippedCount{}}
		if id == selected {
			c = t.check(id)
		}
		result.Checks = append(result.Checks, c)
	}
	return result, nil
}
