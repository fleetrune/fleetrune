package wordpress

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func TestLayout(t *testing.T) {
	std := map[string]string{"wp-includes/version.php": coreFile}
	bed := map[string]string{"web/wp/wp-includes/version.php": coreFile}
	both := map[string]string{"wp-includes/version.php": coreFile, "web/wp/wp-includes/version.php": coreFile}
	sub := map[string]string{"wp/wp-includes/version.php": coreFile, "content/plugins/a.php": plug("A", "1")}
	cases := []struct {
		name     string
		files    map[string]string
		dirs     []string
		symlinks []string
		opts     Options
		err      error
		layout   string
		content  string // a path we expect ReadDir on, proving the content dir
	}{
		{"standard", std, nil, nil, Options{}, nil, model.LayoutStandard, "wp-content/plugins"},
		{"bedrock", bed, nil, nil, Options{}, nil, model.LayoutBedrock, "web/app/plugins"},
		{"ambiguous", both, nil, nil, Options{}, ErrAmbiguousLayout, "", ""},
		{"nothing", map[string]string{"index.php": "<?php"}, nil, nil, Options{}, ErrUnsupportedLayout, "", ""},
		{"folder names only", map[string]string{"wp-content/plugins/a.php": plug("A", "")}, []string{"wp-includes", "web/wp/wp-includes"}, nil, Options{}, ErrUnsupportedLayout, "", ""},
		{"version.php is a directory", map[string]string{"wp-includes/version.php/x": ""}, nil, nil, Options{}, ErrUnsupportedLayout, "", ""},
		{"version.php is a symlink", nil, nil, []string{"wp-includes/version.php"}, Options{}, ErrUnsupportedLayout, "", ""},
		{"subdir needs override", sub, nil, nil, Options{}, ErrUnsupportedLayout, "", ""},
		{"both overrides", sub, nil, nil, Options{CoreDir: "wp", ContentDir: "content"}, nil, model.LayoutCustom, "content/plugins"},
		{"core override default content", sub, nil, nil, Options{CoreDir: "wp"}, nil, model.LayoutCustom, "wp/wp-content/plugins"},
		{"core override bedrock default content", bed, nil, nil, Options{CoreDir: "web/wp"}, nil, model.LayoutCustom, "web/app/plugins"},
		{"core override dot", std, nil, nil, Options{CoreDir: "."}, nil, model.LayoutCustom, "wp-content/plugins"},
		{"content override detects standard", std, nil, nil, Options{ContentDir: "app"}, nil, model.LayoutCustom, "app/plugins"},
		{"content override detects bedrock", bed, nil, nil, Options{ContentDir: "app"}, nil, model.LayoutCustom, "app/plugins"},
		{"content override ambiguous", both, nil, nil, Options{ContentDir: "app"}, ErrAmbiguousLayout, "", ""},
		{"content override no core", map[string]string{"x": ""}, nil, nil, Options{ContentDir: "app"}, ErrUnsupportedLayout, "", ""},
		{"core override without core", std, nil, nil, Options{CoreDir: "web/wp"}, ErrUnsupportedLayout, "", ""},
		{"core override selects in ambiguous", both, nil, nil, Options{CoreDir: "web/wp", ContentDir: "web/app"}, nil, model.LayoutCustom, "web/app/plugins"},
		{"absolute core", std, nil, nil, Options{CoreDir: "/etc"}, ErrInvalidOverride, "", ""},
		{"traversal core", std, nil, nil, Options{CoreDir: "../x"}, ErrInvalidOverride, "", ""},
		{"inner traversal", std, nil, nil, Options{CoreDir: "a/../b"}, ErrInvalidOverride, "", ""},
		{"trailing slash", std, nil, nil, Options{CoreDir: "wp/"}, ErrInvalidOverride, "", ""},
		{"backslash", std, nil, nil, Options{ContentDir: `wp\content`}, ErrInvalidOverride, "", ""},
		{"nul", std, nil, nil, Options{ContentDir: "a\x00b"}, ErrInvalidOverride, "", ""},
		{"absolute content", std, nil, nil, Options{ContentDir: "/var/www"}, ErrInvalidOverride, "", ""},
		{"dot-dot content", std, nil, nil, Options{CoreDir: ".", ContentDir: ".."}, ErrInvalidOverride, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &fsread.MemFS{Files: c.files, Dirs: map[string]bool{}, Symlinks: map[string]bool{}}
			for _, d := range c.dirs {
				m.Dirs[d] = true
			}
			for _, s := range c.symlinks {
				m.Symlinks[s] = true
			}
			f := &faultFS{inner: m}
			r, err := Scan(f, c.opts)
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if err != nil {
				if len(f.read) != 0 || len(f.listed) != 0 {
					t.Errorf("layout error after reading files: %v %v", f.read, f.listed)
				}
				return
			}
			if r.WordPress.Layout != c.layout {
				t.Errorf("layout = %q, want %q", r.WordPress.Layout, c.layout)
			}
			if !contains(f.listed, c.content) {
				t.Errorf("did not list %s; listed %v", c.content, f.listed)
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestMissingContent(t *testing.T) {
	m := &fsread.MemFS{Files: map[string]string{"wp-includes/version.php": coreFile}}
	r := mustScan(t, m, Options{})
	if r.Plugins != nil || r.Themes != nil {
		t.Errorf("missing content dir must give nil plugins and themes")
	}
	checkIs(t, r.Checks[0], model.CheckCore, model.CheckOK, "")
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckFailed, model.ReasonNotFound)
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonNotFound)

	m.Denied = map[string]bool{"wp-content/plugins": true, "wp-content/themes": true}
	m.Dirs = map[string]bool{"wp-content/plugins": true, "wp-content/themes": true}
	r = mustScan(t, m, Options{})
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonUnreadable)

	m = &fsread.MemFS{
		Files:    map[string]string{"wp-includes/version.php": coreFile},
		Symlinks: map[string]bool{"wp-content": true},
	}
	r = mustScan(t, m, Options{})
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckFailed, model.ReasonSymlinkSkipped)
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonSymlinkSkipped)

	m = &fsread.MemFS{Files: map[string]string{"wp-includes/version.php": coreFile, "wp-content/plugins": "", "wp-content/themes": ""}}
	r = mustScan(t, m, Options{})
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckFailed, model.ReasonUnsafeEntry)
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonUnsafeEntry)
}

func TestEmptyContent(t *testing.T) {
	m := site(nil)
	m.Dirs["wp-content/plugins"] = true
	m.Dirs["wp-content/themes"] = true
	r := mustScan(t, m, Options{})
	if r.Plugins == nil || len(r.Plugins) != 0 || r.Themes == nil || len(r.Themes) != 0 {
		t.Fatalf("empty dirs must give empty, non-nil slices: %#v %#v", r.Plugins, r.Themes)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckOK, "")
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckOK, "")
}

func pluginKeys(ps []model.Plugin) string {
	var out []string
	for _, p := range ps {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s", p.Kind, p.Slug, p.EntryID, deref(p.Version), p.OriginHint))
	}
	return strings.Join(out, "\n")
}

func TestPlugins(t *testing.T) {
	m := site(map[string]string{
		"plugins/hello.php":                     plug("Hello Dolly", "1.7.2"),
		"plugins/index.php":                     "<?php\n// Silence is golden.\n",
		"plugins/readme.txt":                    "Plugin Name: Not PHP",
		"plugins/akismet/akismet.php":           plug("Akismet", "5.3"),
		"plugins/akismet/class.akismet.php":     "<?php class Akismet {}",
		"plugins/akismet/views/config.php":      plug("Too Deep", "9"),
		"plugins/akismet/.hidden.php":           plug("Hidden", "9"),
		"plugins/multi/a.php":                   plug("Multi A", "1.0"),
		"plugins/multi/b.php":                   plug("Multi B", "2.0"),
		"plugins/multi/c.PHP":                   plug("Upper", "3.0"),
		"plugins/custom/custom.php":             plug("Custom", "1.0") + "Update URI: https://updates.example.com/custom\n",
		"plugins/noversion/noversion.php":       plug("No Version", ""),
		"plugins/.git/hooks.php":                plug("Git", "1"),
		"plugins/.dot.php":                      plug("Dot", "1"),
		"plugins/akismet.php":                   plug("Akismet Single", "0.1"),
		"plugins/zz-empty/readme.txt":           "",
		"plugins/dir.php/inner.php":             plug("Dir Named Php", "1"),
		"mu-plugins/loader.php":                 plug("Loader", "1.0.0"),
		"mu-plugins/bare.php":                   "<?php add_filter('x', '__return_true');",
		"mu-plugins/index.php":                  "<?php // Silence is golden.",
		"mu-plugins/sub/nested.php":             plug("Nested MU", "1"),
		"mu-plugins/sub/helper.php":             "<?php // support code without a header",
		"mu-plugins/sub/deeper/x.php":           plug("Too Deep MU", "1"),
		"mu-plugins/notes.txt":                  "Plugin Name: txt",
		"themes/twentytwentyfive/style.css":     style("Twenty Twenty-Five", "1.0", ""),
		"plugins/akismet/views/deeper/more.php": plug("Way Too Deep", "9"),
	})
	r := mustScan(t, m, Options{})
	want := strings.Join([]string{
		"standard|akismet|akismet.php|0.1|unknown",
		"standard|akismet|akismet/akismet.php|5.3|unknown",
		"standard|custom|custom/custom.php|1.0|custom_update_source",
		// get_plugins() tests is_dir() before the .php suffix.
		"standard|dir.php|dir.php/inner.php|1|unknown",
		"standard|hello|hello.php|1.7.2|unknown",
		"standard|multi|multi/a.php|1.0|unknown",
		"standard|multi|multi/b.php|2.0|unknown",
		"standard|noversion|noversion/noversion.php|<nil>|unknown",
		"must_use|bare|bare.php|<nil>|unknown",
		"must_use|loader|loader.php|1.0.0|unknown",
		// Bedrock-style subfolder plugin: listed when it has a header.
		"must_use|sub|sub/nested.php|1|unknown",
	}, "\n")
	if got := pluginKeys(r.Plugins); got != want {
		t.Errorf("plugins:\n%s\nwant:\n%s", got, want)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckOK, "")
	assertExported(t, r)
	for _, p := range r.Plugins {
		if p.Active != nil {
			t.Errorf("active must be nil")
		}
	}
}

func TestMUIndexPlaceholder(t *testing.T) {
	// A long index.php without a header is still loaded by WordPress, so it is
	// reported; a header always makes it reported.
	m := site(map[string]string{
		"plugins/x.txt":        "",
		"mu-plugins/index.php": "<?php\n" + strings.Repeat("// padding\n", 5),
	})
	r := mustScan(t, m, Options{})
	if got := pluginKeys(r.Plugins); got != "must_use|index|index.php|<nil>|unknown" {
		t.Errorf("got %q", got)
	}
}

func TestPluginProblems(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		symlinks []string
		special  []string
		denied   []string
		status   string
		reason   string
		want     string
	}{
		{"symlinked plugin dir", map[string]string{"plugins/a.php": plug("A", "1")}, []string{"wp-content/plugins/linked"}, nil, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "standard|a|a.php|1|unknown"},
		{"symlinked plugin file", map[string]string{"plugins/a.php": plug("A", "1")}, []string{"wp-content/plugins/b.php"}, nil, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "standard|a|a.php|1|unknown"},
		{"symlinked entry in subdir", map[string]string{"plugins/a/a.php": plug("A", "1")}, []string{"wp-content/plugins/a/b.php"}, nil, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "standard|a|a/a.php|1|unknown"},
		{"symlinked asset dir in subdir is ignored", map[string]string{"plugins/a/a.php": plug("A", "1")}, []string{"wp-content/plugins/a/node_modules"}, nil, nil,
			model.CheckOK, "", "standard|a|a/a.php|1|unknown"},
		{"symlinked mu-plugin", map[string]string{"plugins/a.php": plug("A", "1")}, []string{"wp-content/mu-plugins/m.php"}, nil, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "standard|a|a.php|1|unknown"},
		{"symlinked mu-plugins dir", map[string]string{"plugins/a.php": plug("A", "1")}, []string{"wp-content/mu-plugins"}, nil, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "standard|a|a.php|1|unknown"},
		{"fifo in plugins", map[string]string{"plugins/a.php": plug("A", "1")}, nil, []string{"wp-content/plugins/fifo"}, nil,
			model.CheckPartial, model.ReasonSpecialFile, "standard|a|a.php|1|unknown"},
		{"fifo php in subdir", map[string]string{"plugins/a/a.php": plug("A", "1")}, nil, []string{"wp-content/plugins/a/b.php"}, nil,
			model.CheckPartial, model.ReasonSpecialFile, "standard|a|a/a.php|1|unknown"},
		{"fifo non-php in subdir ignored", map[string]string{"plugins/a/a.php": plug("A", "1")}, nil, []string{"wp-content/plugins/a/pipe"}, nil,
			model.CheckOK, "", "standard|a|a/a.php|1|unknown"},
		{"dir name with space", map[string]string{"plugins/my plugin/p.php": plug("P", "1")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"dir name with shell chars", map[string]string{"plugins/$(id);x/p.php": plug("P", "1")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"file name with escape", map[string]string{"plugins/\x1b[31m.php": plug("P", "1")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"file name with invalid utf8", map[string]string{"plugins/a/\xff.php": plug("P", "1")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"bad non-php name ignored", map[string]string{"plugins/read me.txt": "", "plugins/a.php": plug("A", "1")}, nil, nil, nil,
			model.CheckOK, "", "standard|a|a.php|1|unknown"},
		{"entry id too long", map[string]string{"plugins/" + strings.Repeat("d", 150) + "/" + strings.Repeat("f", 60) + ".php": plug("P", "1")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"unreadable file", map[string]string{"plugins/a.php": plug("A", "1"), "plugins/b.php": plug("B", "1")}, nil, nil, []string{"wp-content/plugins/b.php"},
			model.CheckPartial, model.ReasonUnreadable, "standard|a|a.php|1|unknown"},
		{"unreadable subdir", map[string]string{"plugins/a.php": plug("A", "1"), "plugins/b/b.php": plug("B", "1")}, nil, nil, []string{"wp-content/plugins/b"},
			model.CheckPartial, model.ReasonUnreadable, "standard|a|a.php|1|unknown"},
		{"unreadable mu-plugins", map[string]string{"plugins/a.php": plug("A", "1"), "mu-plugins/m.php": ""}, nil, nil, []string{"wp-content/mu-plugins"},
			model.CheckPartial, model.ReasonUnreadable, "standard|a|a.php|1|unknown"},
		{"bad version", map[string]string{"plugins/a.php": plug("A", "\x1b[31m1.0")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnknownVersion, "standard|a|a.php|<nil>|unknown"},
		{"two problems", map[string]string{"plugins/a.php": plug("A", "bad version"), "plugins/b c.php": ""}, []string{"wp-content/plugins/l"}, nil, nil,
			model.CheckPartial, model.ReasonMultipleReasons, "standard|a|a.php|<nil>|unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := site(c.files)
			m.Symlinks, m.Special, m.Denied = set(c.symlinks), set(c.special), set(c.denied)
			r := mustScan(t, m, Options{})
			checkIs(t, r.Checks[1], model.CheckPlugins, c.status, c.reason)
			if r.Plugins == nil {
				t.Fatal("plugins nil")
			}
			if got := pluginKeys(r.Plugins); got != c.want {
				t.Errorf("plugins = %q, want %q", got, c.want)
			}
			assertExported(t, r)
		})
	}
}

func set(list []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range list {
		m[s] = true
	}
	return m
}

func TestDirEntryBudget(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 20; i++ {
		files[fmt.Sprintf("plugins/p%02d.php", i)] = plug("P", "1")
	}
	files["themes/t/style.css"] = style("T", "1", "")
	m := site(files)
	m.Budget = 10
	r := mustScan(t, m, Options{})
	if len(r.Plugins) != 10 {
		t.Errorf("got %d plugins, want the 10 listed before the budget ran out", len(r.Plugins))
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckPartial, model.ReasonLimitReached)
	// Themes directory listing is refused outright: no entries at all.
	if r.Themes == nil {
		t.Errorf("themes listing hit the limit, not an error: want non-nil")
	}
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckPartial, model.ReasonLimitReached)
}

func TestComponentLimit(t *testing.T) {
	files := map[string]string{}
	n := policy.MaxComponents + 5
	for i := 0; i < n; i++ {
		files[fmt.Sprintf("plugins/p%05d.php", i)] = plug("P", "1")
	}
	files["themes/t/style.css"] = style("T", "1", "")
	m := site(files)
	r := mustScan(t, m, Options{})
	if len(r.Plugins) != policy.MaxComponents {
		t.Errorf("got %d plugins, want %d", len(r.Plugins), policy.MaxComponents)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckPartial, model.ReasonLimitReached)
	if len(r.Themes) != 0 || r.Themes == nil {
		t.Errorf("themes = %v, want empty: component budget is shared", r.Themes)
	}
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckPartial, model.ReasonLimitReached)
}

func TestDeadline(t *testing.T) {
	m := site(map[string]string{
		"plugins/a.php":      plug("A", "1"),
		"plugins/b.php":      plug("B", "1"),
		"plugins/c.php":      plug("C", "1"),
		"themes/t/style.css": style("T", "1", ""),
	})
	// Ops: Kind(std core), Kind(bedrock core), ReadHead(core), ReadDir(plugins),
	// ReadHead(a), then the deadline.
	f := &faultFS{inner: m, deadlineAfter: 5}
	r := mustScan(t, f, Options{})
	if got := pluginKeys(r.Plugins); got != "standard|a|a.php|1|unknown" {
		t.Errorf("plugins = %q", got)
	}
	checkIs(t, r.Checks[0], model.CheckCore, model.CheckOK, "")
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckPartial, model.ReasonDeadline)
	if r.Themes != nil {
		t.Errorf("themes should be nil after deadline")
	}
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonDeadline)
	// After the first deadline error, plugins must not keep trying files.
	if contains(f.read, "wp-content/plugins/c.php") {
		t.Errorf("kept reading after deadline: %v", f.read)
	}
}

func TestInjectedErrors(t *testing.T) {
	m := site(map[string]string{
		"plugins/a/a.php":    plug("A", "1"),
		"plugins/b.php":      plug("B", "1"),
		"themes/t/style.css": style("T", "1", ""),
		"themes/u/style.css": style("U", "1", ""),
	})
	f := &faultFS{inner: m, faults: map[string]error{
		"wp-content/plugins/a":          fsread.ErrIO,
		"wp-content/themes/t/style.css": fsread.ErrPermission,
		"wp-content/mu-plugins":         fsread.ErrLimit,
	}}
	r := mustScan(t, f, Options{})
	if got := pluginKeys(r.Plugins); got != "standard|b|b.php|1|unknown" {
		t.Errorf("plugins = %q", got)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckPartial, model.ReasonMultipleReasons)
	if len(r.Themes) != 1 || r.Themes[0].Slug != "u" {
		t.Errorf("themes = %+v", r.Themes)
	}
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckPartial, model.ReasonUnreadable)
}

func themeKeys(ts []model.Theme) string {
	var out []string
	for _, th := range ts {
		out = append(out, fmt.Sprintf("%s|%s|%s", th.Slug, deref(th.Version), deref(th.Parent)))
	}
	return strings.Join(out, "\n")
}

func TestThemes(t *testing.T) {
	m := site(map[string]string{
		"plugins/x.txt":                       "",
		"themes/index.php":                    "<?php // Silence is golden.",
		"themes/twentytwentyfive/style.css":   style("Twenty Twenty-Five", "1.2", ""),
		"themes/agency-child/style.css":       style("Agency Child", "2.1.0", "agency"),
		"themes/agency/style.css":             style("Agency", "3.0", "agency"),
		"themes/agency/sub/style.css":         style("Ignored Deeper", "9", ""),
		"themes/group/alpha/style.css":        style("Alpha", "1.0", ""),
		"themes/group/beta/style.css":         style("Beta", "1.1", "group/alpha"),
		"themes/group/readme.txt":             "",
		"themes/CVS/style.css":                style("CVS", "1", ""),
		"themes/.hidden/style.css":            style("Hidden", "1", ""),
		"themes/twentytwentyfive/parts/x.css": "",
	})
	r := mustScan(t, m, Options{})
	want := strings.Join([]string{
		"agency|3.0|<nil>",
		"agency-child|2.1.0|agency",
		"group/alpha|1.0|<nil>",
		"group/beta|1.1|group/alpha",
		"twentytwentyfive|1.2|<nil>",
	}, "\n")
	if got := themeKeys(r.Themes); got != want {
		t.Errorf("themes:\n%s\nwant:\n%s", got, want)
	}
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckOK, "")
	assertExported(t, r)
}

func TestThemeProblems(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		dirs     []string
		symlinks []string
		special  []string
		status   string
		reason   string
		want     string
	}{
		// A style.css without Theme Name is still listed; the check stays ok.
		{"theme without name", map[string]string{"themes/b/style.css": "/* Version: 1.0 */"}, nil, nil, nil,
			model.CheckOK, "", "b|1.0|<nil>"},
		{"theme without any header", map[string]string{"themes/b/style.css": "body{}"}, nil, nil, nil,
			model.CheckOK, "", "b|<nil>|<nil>"},
		// A folder with no style.css at either level: no record, not partial.
		{"no stylesheet anywhere", map[string]string{"themes/a/style.css": style("A", "1", ""), "themes/b/index.php": ""}, nil, nil, nil,
			model.CheckOK, "", "a|1|<nil>"},
		{"empty theme dir", map[string]string{"themes/a/style.css": style("A", "1", "")}, []string{"wp-content/themes/empty"}, nil, nil,
			model.CheckOK, "", "a|1|<nil>"},
		{"symlinked theme dir", map[string]string{"themes/a/style.css": style("A", "1", "")}, nil, []string{"wp-content/themes/linked"}, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "a|1|<nil>"},
		{"symlinked stylesheet", map[string]string{"themes/a/style.css": style("A", "1", ""), "themes/b/index.php": ""}, nil, []string{"wp-content/themes/b/style.css"}, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, "a|1|<nil>"},
		{"symlinked nested dir", map[string]string{"themes/g/readme.txt": ""}, nil, []string{"wp-content/themes/g/linked"}, nil,
			model.CheckPartial, model.ReasonSymlinkSkipped, ""},
		{"special stylesheet", map[string]string{"themes/b/index.php": ""}, nil, nil, []string{"wp-content/themes/b/style.css"},
			model.CheckPartial, model.ReasonSpecialFile, ""},
		{"stylesheet is a directory", map[string]string{"themes/b/style.css/x": ""}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"special in themes", map[string]string{"themes/a/style.css": style("A", "1", "")}, nil, nil, []string{"wp-content/themes/fifo"},
			model.CheckPartial, model.ReasonSpecialFile, "a|1|<nil>"},
		{"bad theme dir name", map[string]string{"themes/my theme/style.css": style("X", "1", "")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"bad nested dir name", map[string]string{"themes/g/b;ad/style.css": style("X", "1", "")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnsafeEntry, ""},
		{"bad version", map[string]string{"themes/a/style.css": style("A", "1.0\x00", "")}, nil, nil, nil,
			model.CheckOK, "", "a|1.0|<nil>"}, // PHP trim() strips the trailing NUL, as WordPress does
		{"ansi version", map[string]string{"themes/a/style.css": style("A", "\x1b[1m1.0", "")}, nil, nil, nil,
			model.CheckPartial, model.ReasonUnknownVersion, "a|<nil>|<nil>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"plugins/x.txt": ""}
			for k, v := range c.files {
				files[k] = v
			}
			m := site(files)
			m.Dirs, m.Symlinks, m.Special = set(c.dirs), set(c.symlinks), set(c.special)
			r := mustScan(t, m, Options{})
			checkIs(t, r.Checks[2], model.CheckThemes, c.status, c.reason)
			if r.Themes == nil {
				t.Fatal("themes nil")
			}
			if got := themeKeys(r.Themes); got != c.want {
				t.Errorf("themes = %q, want %q", got, c.want)
			}
			assertExported(t, r)
		})
	}
}

func TestHugeHeaderFile(t *testing.T) {
	// Only the first 8 KiB count: a header after that is invisible, as in WordPress.
	big := "<?php\n/*\n * Plugin Name: Big\n * Description: " + strings.Repeat("x", 1<<20) + "\n * Version: 1.0\n */"
	late := "<?php\n" + strings.Repeat("// pad\n", 2000) + "/* Plugin Name: Late */"
	m := site(map[string]string{"plugins/big/big.php": big, "plugins/late.php": late, "themes/x.txt": ""})
	f := &faultFS{inner: m}
	r := mustScan(t, f, Options{})
	if got := pluginKeys(r.Plugins); got != "standard|big|big/big.php|<nil>|unknown" {
		t.Errorf("plugins = %q", got)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckOK, "")
}

func TestNeverReadsSecrets(t *testing.T) {
	canary := "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"
	m := site(map[string]string{
		"plugins/a.php":      plug("A", "1"),
		"themes/t/style.css": style("T", "1", ""),
		"uploads/secret.php": "Plugin Name: " + canary,
	})
	m.Files["wp-config.php"] = "<?php define('DB_PASSWORD', '" + canary + "');"
	m.Files[".env"] = "DB_PASSWORD=" + canary
	m.Files["wp-content/plugins/a/.env"] = canary
	f := &faultFS{inner: m}
	r := mustScan(t, f, Options{})
	for _, p := range f.read {
		if strings.HasSuffix(p, "wp-config.php") || strings.HasSuffix(p, ".env") || strings.Contains(p, "uploads") {
			t.Errorf("read %s", p)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", r), canary) {
		t.Errorf("canary leaked")
	}
}

func skippedKeys(c model.Check) string {
	var out []string
	for _, s := range c.Skipped {
		out = append(out, fmt.Sprintf("%s=%d", s.Reason, s.Count))
	}
	return strings.Join(out, ",")
}

// TestSkippedCounts: every refused directory entry is counted by reason in
// the check's skipped list, which is [] (never null) when nothing was
// refused.
func TestSkippedCounts(t *testing.T) {
	m := site(map[string]string{
		"plugins/good/good.php":       plug("Good", "1"),
		"plugins/bad name/x.php":      plug("Bad", "1"),
		"plugins/also;bad/x.php":      plug("Bad", "1"),
		"plugins/ok/ok.php":           plug("OK", "1"),
		"mu-plugins/loader.php":       plug("Loader", "1"),
		"mu-plugins/b@d.php":          plug("Bad", "1"),
		"mu-plugins/sub/sub.php":      plug("Sub", "1"),
		"themes/a/style.css":          style("A", "1", ""),
		"themes/bad theme/style.css":  style("B", "1", ""),
		"themes/group/ok/style.css":   style("OK", "1", ""),
		"themes/group/b;ad/style.css": style("B", "1", ""),
		"themes/c/style.css":          style("C", "1", ""),
		"themes/unread/style.css":     style("U", "1", ""),
		"themes/no-css-at-all/x.txt":  "",
	})
	m.Symlinks = set([]string{"wp-content/plugins/linked", "wp-content/mu-plugins/linked-dir", "wp-content/plugins/ok/ok2.php", "wp-content/themes/linked"})
	m.Special = set([]string{"wp-content/plugins/fifo"})
	m.Denied = set([]string{"wp-content/themes/unread/style.css"})
	r := mustScan(t, m, Options{})
	if got := skippedKeys(r.Checks[1]); got != "special_file=1,symlink_skipped=3,unsafe_entry=3" {
		t.Errorf("plugins skipped = %q", got)
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckPartial, model.ReasonMultipleReasons)
	if got := skippedKeys(r.Checks[2]); got != "symlink_skipped=1,unreadable=1,unsafe_entry=2" {
		t.Errorf("themes skipped = %q", got)
	}
	if r.Checks[0].Skipped == nil || len(r.Checks[0].Skipped) != 0 {
		t.Errorf("core skipped = %#v, want []", r.Checks[0].Skipped)
	}
	clean := mustScan(t, site(map[string]string{"plugins/a.php": plug("A", "1"), "themes/a/style.css": style("A", "1", "")}), Options{})
	for _, c := range clean.Checks {
		if c.Skipped == nil || len(c.Skipped) != 0 {
			t.Errorf("%s skipped = %#v, want []", c.ID, c.Skipped)
		}
	}
}

func TestDirectoryDetail(t *testing.T) {
	for _, tc := range []struct {
		core, content, want string
		opts                Options
	}{
		{"web/wp/", "web/app", "web/app/themes", Options{}},
		{"", "private", "themes", Options{ContentDir: "private"}},
	} {
		dir := tc.content + "/themes"
		m := &fsread.MemFS{Files: map[string]string{tc.core + "wp-includes/version.php": coreFile},
			Dirs: map[string]bool{dir: true}, Denied: map[string]bool{dir: true}}
		r := mustScan(t, m, tc.opts)
		if got := deref(r.Checks[2].ReasonDetail); got != tc.want {
			t.Errorf("want %s, got %s", tc.want, got)
		}
	}
}

func TestComponentReads(t *testing.T) {
	fs := &faultFS{inner: &fsread.MemFS{Files: map[string]string{
		"wp-CONFIG.php": plug("Secret", "1.2"), ".hidden.php": plug("Hidden", "1.2"),
		"nested/start.php": plug("Nested", "1.2"), "style.css": style("Sample", "", ""),
		"auth.json": "secret", "composer.json": "secret", "readme.txt": "support",
	}}}
	got, err := ScanComponent(fs, "sample", "")
	if err != nil || len(fs.read) != 1 || fs.read[0] != "style.css" || len(fs.listed) != 1 || fs.listed[0] != "." {
		t.Fatal(err, fs.read, fs.listed)
	}
	checkIs(t, got.Checks[2], model.CheckThemes, model.CheckPartial, model.ReasonMultipleReasons)
	got, err = ScanComponent(fs, "sample", "sample")
	if err != nil {
		t.Fatal(err)
	}
	checkIs(t, got.Checks[2], model.CheckThemes, model.CheckPartial, model.ReasonUnknownVersion)
}
