package wordpress

import (
	"errors"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// scanThemes mirrors search_theme_directories(): each immediate child
// directory of themes/ with a style.css is a theme. A child directory without
// style.css is searched one level deeper, and each grandchild directory with a
// style.css is a theme whose slug is "<dir>/<sub>" (WordPress's stylesheet
// name for it). A child directory where neither level has a style.css is what
// WordPress lists as a broken theme ("stylesheet is missing"); it produces no
// record and does not make the check partial: there is no theme to inspect,
// and leftover folders (backups, assets) are common. A style.css without a
// Theme Name header still gives a record (other headers are read; missing
// ones are null) and leaves the check ok. Directories named "CVS" are
// skipped, as WordPress does. Refused or unreadable entries are counted in
// the check's skipped list.
func (s *scanner) scanThemes(content string) ([]model.Theme, model.Check) {
	var t tally
	dir := fsread.Join(content, policy.ThemesDir)
	entries, err := s.fs.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fsread.ErrLimit) {
			t.failed = true
			t.directoryError(err, policy.ThemesDir)
			return nil, t.check(model.CheckThemes)
		}
		t.add(model.ReasonLimitReached)
	}
	themes := []model.Theme{}
	for _, e := range entries {
		if skipThemeName(e.Name) {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			t.skip(model.ReasonSymlinkSkipped)
			continue
		case fsread.KindOther:
			t.skip(model.ReasonSpecialFile)
			continue
		case fsread.KindFile:
			continue
		}
		if !validIdentifier(e.Name) {
			t.skip(model.ReasonUnsafeEntry)
			continue
		}
		themeDir := fsread.Join(dir, e.Name)
		found, stop := s.tryTheme(themeDir, e.Name, &themes, &t)
		if stop {
			break
		}
		if !found && s.searchNestedThemes(themeDir, e.Name, &themes, &t) {
			break
		}
	}
	sort.Slice(themes, func(i, j int) bool { return themes[i].Slug < themes[j].Slug })
	return themes, t.check(model.CheckThemes)
}

func skipThemeName(name string) bool {
	return strings.HasPrefix(name, ".") || name == "CVS"
}

// searchNestedThemes looks one level below a theme directory that has no
// style.css. It returns true when the scan must stop.
func (s *scanner) searchNestedThemes(themeDir, name string, out *[]model.Theme, t *tally) bool {
	entries, err := s.fs.ReadDir(themeDir)
	if err != nil {
		t.skipErr(err)
		if errors.Is(err, fsread.ErrDeadline) {
			return true
		}
		if !errors.Is(err, fsread.ErrLimit) {
			return false
		}
	}
	for _, e := range entries {
		if skipThemeName(e.Name) {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			// WordPress's is_dir() would follow it; we do not.
			t.skip(model.ReasonSymlinkSkipped)
			continue
		case fsread.KindDir:
		default:
			continue
		}
		slug := name + "/" + e.Name
		if !validIdentifier(e.Name) || !validThemeSlug(slug) {
			t.skip(model.ReasonUnsafeEntry)
			continue
		}
		if _, stop := s.tryTheme(fsread.Join(themeDir, e.Name), slug, out, t); stop {
			return true
		}
	}
	return false
}

// tryTheme reads <themeDir>/style.css if it exists. found is false only when
// there is no style.css at all; any other outcome (record, error, refused
// entry) counts as found so the caller does not search deeper.
func (s *scanner) tryTheme(themeDir, slug string, out *[]model.Theme, t *tally) (found, stop bool) {
	css := fsread.Join(themeDir, policy.ThemeStylesheet)
	k, err := s.fs.Kind(css)
	if err != nil {
		if errors.Is(err, fsread.ErrNotExist) {
			return false, false
		}
		t.skipErr(err)
		return true, errors.Is(err, fsread.ErrDeadline)
	}
	switch k {
	case fsread.KindFile:
	case fsread.KindSymlink:
		t.skip(model.ReasonSymlinkSkipped)
		return true, false
	case fsread.KindDir:
		t.skip(model.ReasonUnsafeEntry)
		return true, false
	default:
		t.skip(model.ReasonSpecialFile)
		return true, false
	}
	data, _, err := s.fs.ReadHead(css, policy.MaxHeaderBytes)
	if err != nil {
		t.skipErr(err)
		return true, errors.Is(err, fsread.ErrDeadline)
	}
	if s.full() {
		t.add(model.ReasonLimitReached)
		return true, true
	}
	th, _, reasons := parseTheme(data, slug)
	if originHint(fileData(data, []string{hdrUpdateURI})[0]) == model.OriginCustomUpdateSource {
		if s.hints.CustomThemes == nil {
			s.hints.CustomThemes = map[string]bool{}
		}
		s.hints.CustomThemes[slug] = true
	}
	for _, r := range reasons {
		if r == model.ReasonUnknownVersion {
			if s.hints.InvalidThemes == nil {
				s.hints.InvalidThemes = map[string]bool{}
			}
			s.hints.InvalidThemes[slug] = true
		}
		t.add(r)
	}
	*out = append(*out, th)
	s.components++
	return true, false
}
