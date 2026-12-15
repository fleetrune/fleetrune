package wordpress

import (
	"testing"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
)

// faultFS wraps an FS to inject errors and record which paths were opened.
type faultFS struct {
	inner fsread.FS
	// faults maps a path to the error every operation on it returns.
	faults map[string]error
	// deadlineAfter, when > 0, makes every operation after that many return
	// fsread.ErrDeadline.
	deadlineAfter int
	ops           int
	read          []string // paths passed to ReadHead/ReadAll
	listed        []string // paths passed to ReadDir
}

func (f *faultFS) fault(rel string) error {
	f.ops++
	if f.deadlineAfter > 0 && f.ops > f.deadlineAfter {
		return fsread.ErrDeadline
	}
	return f.faults[rel]
}

func (f *faultFS) Kind(rel string) (fsread.Kind, error) {
	if err := f.fault(rel); err != nil {
		return fsread.KindOther, err
	}
	return f.inner.Kind(rel)
}

func (f *faultFS) ReadHead(rel string, max int64) ([]byte, bool, error) {
	f.read = append(f.read, rel)
	if err := f.fault(rel); err != nil {
		return nil, false, err
	}
	return f.inner.ReadHead(rel, max)
}

func (f *faultFS) ReadAll(rel string, max int64) ([]byte, error) {
	f.read = append(f.read, rel)
	if err := f.fault(rel); err != nil {
		return nil, err
	}
	return f.inner.ReadAll(rel, max)
}

func (f *faultFS) ReadDir(rel string) ([]fsread.Entry, error) {
	f.listed = append(f.listed, rel)
	if err := f.fault(rel); err != nil {
		return nil, err
	}
	return f.inner.ReadDir(rel)
}

// coreFile is a minimal valid version.php.
const coreFile = "<?php\n$wp_version = '6.7.1';\n"

func plug(name, version string) string {
	s := "<?php\n/**\n * Plugin Name: " + name + "\n"
	if version != "" {
		s += " * Version: " + version + "\n"
	}
	return s + " */\n"
}

func style(name, version, template string) string {
	s := "/*\nTheme Name: " + name + "\n"
	if version != "" {
		s += "Version: " + version + "\n"
	}
	if template != "" {
		s += "Template: " + template + "\n"
	}
	return s + "*/\n"
}

// site returns a standard-layout MemFS with core plus the given files under
// wp-content.
func site(content map[string]string) *fsread.MemFS {
	files := map[string]string{"wp-includes/version.php": coreFile}
	for k, v := range content {
		files["wp-content/"+k] = v
	}
	return &fsread.MemFS{Files: files, Dirs: map[string]bool{}}
}

func checkIs(t *testing.T, c model.Check, id, status, reason string) {
	t.Helper()
	got := ""
	if c.Reason != nil {
		got = *c.Reason
	}
	if c.ID != id || c.Status != status || got != reason {
		t.Errorf("check = {%s %s %q}, want {%s %s %q}", c.ID, c.Status, got, id, status, reason)
	}
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

// mustScan runs Scan and fails on a layout error.
func mustScan(t *testing.T, fs fsread.FS, opts Options) Result {
	t.Helper()
	r, err := Scan(fs, opts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(r.Checks) != 3 || r.Checks[0].ID != model.CheckCore || r.Checks[1].ID != model.CheckPlugins || r.Checks[2].ID != model.CheckThemes {
		t.Fatalf("checks not core, plugins, themes: %+v", r.Checks)
	}
	return r
}

// assertExported fails if any exported string is outside its grammar.
func assertExported(t *testing.T, r Result) {
	t.Helper()
	if v := r.WordPress.Version; v != nil && !validVersion(*v) {
		t.Errorf("core version %q outside grammar", *v)
	}
	for _, p := range r.Plugins {
		assertPlugin(t, p)
	}
	for _, th := range r.Themes {
		assertTheme(t, th)
	}
}

func assertPlugin(t *testing.T, p model.Plugin) {
	t.Helper()
	if !validIdentifier(p.Slug) || len(p.EntryID) > 200 {
		t.Errorf("plugin slug/entry %q %q outside grammar", p.Slug, p.EntryID)
	}
	for _, v := range []*string{p.Version, p.RequiresPHP, p.RequiresWordPress} {
		if v != nil && !validVersion(*v) {
			t.Errorf("plugin version field %q outside grammar", *v)
		}
	}
	if p.OriginHint != model.OriginUnknown && p.OriginHint != model.OriginCustomUpdateSource {
		t.Errorf("origin hint %q", p.OriginHint)
	}
	if p.Active != nil {
		t.Errorf("active must be nil")
	}
}

func assertTheme(t *testing.T, th model.Theme) {
	t.Helper()
	if !validThemeSlug(th.Slug) {
		t.Errorf("theme slug %q outside grammar", th.Slug)
	}
	if th.Parent != nil && !validThemeSlug(*th.Parent) {
		t.Errorf("theme parent %q outside grammar", *th.Parent)
	}
	for _, v := range []*string{th.Version, th.RequiresPHP, th.RequiresWordPress} {
		if v != nil && !validVersion(*v) {
			t.Errorf("theme version field %q outside grammar", *v)
		}
	}
	if th.Active != nil {
		t.Errorf("active must be nil")
	}
}
