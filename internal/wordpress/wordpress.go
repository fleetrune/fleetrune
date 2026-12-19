// Package wordpress inventories a WordPress installation from static files:
// the core version from wp-includes/version.php, plugin headers and theme
// stylesheet headers. It never evaluates PHP and reads only through fsread.
//
// Discovery mirrors what WordPress itself does (get_plugins(),
// get_mu_plugins(), search_theme_directories(), get_file_data()) so that the
// inventory lists what WordPress would list, and nothing it would not. Custom
// must-use plugin loaders and drop-ins are not followed and may be missing.
package wordpress

import (
	"errors"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// Options selects the layout. Both paths are root-relative; "" means
// auto-detect.
type Options struct{ CoreDir, ContentDir string }

// Result is the WordPress part of an inventory.
type Result struct {
	ReleaseHints model.ReleaseHints
	Locale       string // literal package locale, used only to select checksums
	CoreDir      string // selected root-relative directory, never exported in the inventory
	WordPress    model.WordPress
	Plugins      []model.Plugin // nil if the check could not run at all
	Themes       []model.Theme  // nil if the check could not run at all
	Checks       []model.Check  // exactly three, in order: core, plugins, themes
}

// Layout errors. Scan returns no other errors; everything else is reported
// through the checks.
var (
	ErrUnsupportedLayout = errors.New("wordpress: no supported WordPress layout found")
	ErrAmbiguousLayout   = errors.New("wordpress: more than one WordPress layout found; select one explicitly")
	ErrInvalidOverride   = errors.New("wordpress: invalid core or content directory")
)

// Standard and Bedrock candidates.
const (
	bedrockCore    = "web/wp"
	bedrockContent = "web/app"
	stdContent     = "wp-content"
)

// scanner carries state shared by the plugin and theme checks.
type scanner struct {
	fs     fsread.FS
	locale string
	// components counts plugin and theme records against
	// policy.MaxComponents. Composer packages are counted separately by the
	// composer package; the caller combines both if it needs a global total.
	components int
	hints      model.ReleaseHints
}

func (s *scanner) full() bool { return s.components >= policy.MaxComponents }

// Scan detects the layout and inventories core, plugins and themes. It
// returns an error only for ErrUnsupportedLayout, ErrAmbiguousLayout and
// ErrInvalidOverride; a missing or unreadable content directory is reported
// through the plugins and themes checks instead.
func Scan(fs fsread.FS, opts Options) (Result, error) {
	layout, core, content, err := resolveLayout(fs, opts)
	if err != nil {
		return Result{}, err
	}
	s := &scanner{fs: fs}
	version, coreCheck := s.scanCore(core)
	plugins, pluginCheck := s.scanPlugins(content)
	themes, themeCheck := s.scanThemes(content)
	if layout != model.LayoutCustom {
		for _, c := range []*model.Check{&pluginCheck, &themeCheck} {
			if c.ReasonDetail != nil {
				c.ReasonDetail = model.Str(fsread.Join(content, *c.ReasonDetail))
			}
		}
	}
	return Result{
		Locale:       s.locale,
		ReleaseHints: s.hints,
		CoreDir:      core,
		WordPress:    model.WordPress{Layout: layout, Version: version},
		Plugins:      plugins,
		Themes:       themes,
		Checks:       []model.Check{coreCheck, pluginCheck, themeCheck},
	}, nil
}

// hasCore reports whether core holds wp-includes/version.php as a regular
// file. A directory name alone is not enough.
func hasCore(fs fsread.FS, core string) bool {
	k, err := fs.Kind(fsread.Join(core, policy.CoreVersionFile))
	return err == nil && k == fsread.KindFile
}

// LayoutHints suggests overrides only after detection failed. Even a
// complete pair still needs the operator to choose it.
func LayoutHints(fs fsread.FS) []string {
	var hints []string
	for _, pair := range policy.LayoutHints() {
		if !hasCore(fs, pair.Core) {
			continue
		}
		for _, content := range pair.Content {
			if k, err := fs.Kind(content); err == nil && k == fsread.KindDir {
				hints = append(hints, "--core-dir="+pair.Core+" --content-dir="+content)
			}
		}
	}
	return hints
}

// detectCore checks the two documented candidates.
func detectCore(fs fsread.FS) (layout, core string, err error) {
	std := hasCore(fs, ".")
	bed := hasCore(fs, bedrockCore)
	switch {
	case std && bed:
		return "", "", ErrAmbiguousLayout
	case std:
		return model.LayoutStandard, ".", nil
	case bed:
		return model.LayoutBedrock, bedrockCore, nil
	}
	return "", "", ErrUnsupportedLayout
}

func defaultContent(core string) string {
	if core == bedrockCore {
		return bedrockContent
	}
	return fsread.Join(core, stdContent)
}

func resolveLayout(fs fsread.FS, opts Options) (layout, core, content string, err error) {
	if opts.CoreDir == "" && opts.ContentDir == "" {
		layout, core, err = detectCore(fs)
		if err != nil {
			return "", "", "", err
		}
		return layout, core, defaultContent(core), nil
	}
	if (opts.CoreDir != "" && !fsread.ValidRel(opts.CoreDir)) ||
		(opts.ContentDir != "" && !fsread.ValidRel(opts.ContentDir)) {
		return "", "", "", ErrInvalidOverride
	}
	core = opts.CoreDir
	if core == "" {
		// Only the content directory was overridden: the core must still be
		// one of the documented candidates, and unambiguous.
		if _, core, err = detectCore(fs); err != nil {
			return "", "", "", err
		}
	} else if !hasCore(fs, core) {
		return "", "", "", ErrUnsupportedLayout
	}
	content = opts.ContentDir
	if content == "" {
		content = defaultContent(core)
	}
	return model.LayoutCustom, core, content, nil
}
