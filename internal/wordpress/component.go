package wordpress

import (
	"errors"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// ErrComponentSlug means neither a header nor the folder gave a usable slug.
var ErrComponentSlug = errors.New("no usable component slug")

func componentSlug(data []byte, folder, flag string) (string, string) {
	if flag != "" {
		return flag, model.SlugFlag
	}
	domain := fileData(data, []string{"Text Domain"})[0]
	if validIdentifier(domain) {
		return domain, model.SlugHeader
	}
	return folder, model.SlugFolder
}

// ScanComponent reads one repository. The slug supplies the installed
// identity only. It never selects a file to open.
func ScanComponent(fs fsread.FS, folder, flag string) (Result, error) {
	if hasCore(fs, ".") || hasCore(fs, bedrockCore) {
		return Result{}, ErrUnsupportedLayout
	}
	entries, err := fs.ReadDir(".")
	if err != nil {
		return Result{}, err
	}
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
		if !theme && !validIdentifier(e.Name) {
			t.skip(model.ReasonUnsafeEntry)
			continue
		}
		data, _, err := fs.ReadHead(e.Name, policy.MaxHeaderBytes)
		if err != nil {
			t.skipErr(err)
			if errors.Is(err, fsread.ErrDeadline) {
				break
			}
			continue
		}
		slug, source := componentSlug(data, folder, flag)
		var reasons []string
		if theme {
			th, named, problems := parseTheme(data, slug)
			if !named {
				continue
			}
			result.Themes = append(result.Themes, th)
			reasons = problems
		} else {
			entry := slug + "/" + e.Name
			p, named, problems := parsePlugin(data, slug, entry, model.PluginStandard)
			if !named {
				continue
			}
			if len(entry) > policy.MaxIdentifierLen {
				return Result{}, ErrComponentSlug
			}
			result.Plugins = append(result.Plugins, p)
			reasons = problems
		}
		if !validIdentifier(slug) {
			return Result{}, ErrComponentSlug
		}
		result.WordPress.SlugSource = source
		if source == model.SlugFolder {
			t.add(model.ReasonSlugGuess)
		}
		for _, r := range reasons {
			t.add(r)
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
