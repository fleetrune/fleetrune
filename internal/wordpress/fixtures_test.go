package wordpress

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/composer"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
)

var update = flag.Bool("update", false, "rewrite testdata/sites/expected/*.json")

const sitesDir = "../../testdata/sites"

// loadSite copies a fixture tree from disk into a MemFS. The parsers are
// tested against fsread.FS only; reading the fixture with os here is test
// setup, not scanning.
func loadSite(t *testing.T, name string) *fsread.MemFS {
	t.Helper()
	m := &fsread.MemFS{Files: map[string]string{}, Dirs: map[string]bool{}}
	root := filepath.Join(sitesDir, name)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		switch {
		case d.IsDir():
			m.Dirs[rel] = true
		case d.Type().IsRegular():
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			m.Files[rel] = string(b)
		default:
			t.Fatalf("fixture %s contains a non-regular file %s", name, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// expectedSite is the format of testdata/sites/expected/<name>.json.
type expectedSite struct {
	Options struct {
		CoreDir    string `json:"core_dir"`
		ContentDir string `json:"content_dir"`
	} `json:"options"`
	WordPress     model.WordPress         `json:"wordpress"`
	Plugins       []model.Plugin          `json:"plugins"`
	Themes        []model.Theme           `json:"themes"`
	Checks        []model.Check           `json:"checks"`
	Composer      []model.ComposerPackage `json:"composer"`
	ComposerCheck model.Check             `json:"composer_check"`
}

// Paths that must never be opened, in any fixture.
var forbidden = []string{"wp-config.php", ".env", "auth.json", "composer.json", "vendor/", "uploads/", "debug.log", "config/"}

func TestFixtures(t *testing.T) {
	cases := []struct {
		name string
		opts Options
	}{
		{"standard", Options{}},
		{"bedrock", Options{}},
		{"subdir", Options{CoreDir: "wp", ContentDir: "content"}},
		{"hostile", Options{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &faultFS{inner: loadSite(t, c.name)}
			r := mustScan(t, f, c.opts)
			pkgs, ccheck := composer.Scan(f)
			assertExported(t, r)

			var got expectedSite
			got.Options.CoreDir, got.Options.ContentDir = c.opts.CoreDir, c.opts.ContentDir
			got.WordPress, got.Plugins, got.Themes, got.Checks = r.WordPress, r.Plugins, r.Themes, r.Checks
			got.Composer, got.ComposerCheck = pkgs, ccheck
			out, err := json.MarshalIndent(got, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, '\n')

			for _, p := range f.read {
				for _, bad := range forbidden {
					if strings.HasSuffix(p, bad) || strings.Contains(p, bad) {
						t.Errorf("opened forbidden path %q", p)
					}
				}
			}
			for _, canary := range []string{"FLEETRUNE_CANARY", "\x1b", "license", "updates.", "$(", "../"} {
				if bytes.Contains(out, []byte(canary)) {
					t.Errorf("output contains %q", canary)
				}
			}

			path := filepath.Join(sitesDir, "expected", c.name+".json")
			if *update {
				if err := os.WriteFile(path, out, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, want) {
				t.Errorf("result differs from %s:\n%s", path, out)
			}
		})
	}
}

func TestFixtureLayoutErrors(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		err  error
	}{
		{"ambiguous", Options{}, ErrAmbiguousLayout},
		{"ambiguous", Options{ContentDir: "web/app"}, ErrAmbiguousLayout},
		{"not-wordpress", Options{}, ErrUnsupportedLayout},
		{"not-wordpress", Options{CoreDir: "web/wp"}, ErrUnsupportedLayout},
		{"subdir", Options{}, ErrUnsupportedLayout},
		{"standard", Options{CoreDir: "/etc"}, ErrInvalidOverride},
	}
	for _, c := range cases {
		_, err := Scan(loadSite(t, c.name), c.opts)
		if !errors.Is(err, c.err) {
			t.Errorf("%s %+v: err = %v, want %v", c.name, c.opts, err, c.err)
		}
	}

	// Explicit selection resolves the ambiguous fixture.
	r := mustScan(t, loadSite(t, "ambiguous"), Options{CoreDir: "web/wp"})
	if r.WordPress.Layout != model.LayoutCustom || deref(r.WordPress.Version) != "6.4.3" {
		t.Errorf("ambiguous with web/wp: %+v", r.WordPress)
	}
	if got := pluginKeys(r.Plugins); got != "standard|akismet|akismet/akismet.php|5.3.5|unknown" {
		t.Errorf("ambiguous with web/wp plugins = %q", got)
	}
	r = mustScan(t, loadSite(t, "ambiguous"), Options{CoreDir: "."})
	if deref(r.WordPress.Version) != "6.7.1" || pluginKeys(r.Plugins) != "standard|hello|hello.php|1.7.2|unknown" {
		t.Errorf("ambiguous with .: %+v %q", r.WordPress, pluginKeys(r.Plugins))
	}

	// Core override only: the content directory defaults below the core and
	// is missing, which is a failed check, not a layout error.
	r = mustScan(t, loadSite(t, "subdir"), Options{CoreDir: "wp"})
	if r.Plugins != nil || r.Themes != nil {
		t.Errorf("subdir with core only: want nil plugins and themes")
	}
	checkIs(t, r.Checks[1], model.CheckPlugins, model.CheckFailed, model.ReasonNotFound)
	checkIs(t, r.Checks[2], model.CheckThemes, model.CheckFailed, model.ReasonNotFound)
}
