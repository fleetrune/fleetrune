package wordpress

import (
	"errors"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// scanPlugins mirrors get_plugins() and get_mu_plugins().
//
// Regular plugins: every *.php file directly in plugins/, and every *.php file
// directly in each immediate subdirectory. Nothing deeper. A file is a plugin
// only if it has a Plugin Name header.
//
// Must-use plugins: every *.php file directly in mu-plugins/. WordPress loads
// and runs each of them whether or not it has a header, so all of them are
// reported (a file without headers gets version null). The one exception is
// the one WordPress makes too: an index.php of at most 30 bytes with no
// header is a "silence is golden" placeholder and is not listed.
//
// Core WordPress auto-loads only those top-level files. Loaders such as
// Bedrock's autoloader also load plugins kept in subfolders, so each *.php
// file directly in an immediate subdirectory of mu-plugins/ that has a
// Plugin Name header is reported too: kind must_use, slug "<dir>", entry_id
// "<dir>/<file>.php". Files without a header there are support code, not
// plugins, and are not listed.
//
// Every refused entry (symlink, special file, name outside the identifier
// grammar, unreadable file or folder) is counted in the check's skipped
// list by reason, besides making the check partial.
//
// Only entries WordPress itself would consider can make the check partial: a
// symlink or special file where a plugin file or directory could be, or such
// an entry with a name outside the identifier grammar. Symlinks are never
// followed.
func (s *scanner) scanPlugins(content string) ([]model.Plugin, model.Check) {
	var t tally
	dir := fsread.Join(content, policy.PluginsDir)
	entries, err := s.fs.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fsread.ErrLimit) {
			// Missing plugins directory: unknown, never "no plugins".
			t.failed = true
			t.directoryError(err, policy.PluginsDir)
			return nil, t.check(model.CheckPlugins)
		}
		t.add(model.ReasonLimitReached)
	}
	plugins := []model.Plugin{}
	if !s.walkPlugins(dir, entries, &plugins, &t) {
		s.scanMUPlugins(content, &plugins, &t)
	}
	sortPlugins(plugins)
	return plugins, t.check(model.CheckPlugins)
}

// walkPlugins handles the plugins/ listing. It returns true when the scan must
// stop (deadline or component limit).
func (s *scanner) walkPlugins(dir string, entries []fsread.Entry, out *[]model.Plugin, t *tally) bool {
	for _, e := range entries {
		if strings.HasPrefix(e.Name, ".") {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			// Could be a plugin directory or file; we cannot tell without
			// following it.
			t.skip(model.ReasonSymlinkSkipped)
		case fsread.KindOther:
			t.skip(model.ReasonSpecialFile)
		case fsread.KindFile:
			if !strings.HasSuffix(e.Name, ".php") {
				continue
			}
			if !validIdentifier(e.Name) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			slug := strings.TrimSuffix(e.Name, ".php")
			if s.readPlugin(fsread.Join(dir, e.Name), slug, e.Name, model.PluginStandard, out, t) {
				return true
			}
		case fsread.KindDir:
			if !validIdentifier(e.Name) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			if s.walkPluginDir(dir, e.Name, model.PluginStandard, out, t) {
				return true
			}
		}
	}
	return false
}

// walkPluginDir handles one immediate subdirectory of plugins/ (kind
// standard) or of mu-plugins/ (kind must_use: only files with a Plugin Name
// header are listed).
func (s *scanner) walkPluginDir(dir, name, kind string, out *[]model.Plugin, t *tally) bool {
	sub := fsread.Join(dir, name)
	entries, err := s.fs.ReadDir(sub)
	if err != nil {
		// The folder itself could not be listed (counted when refused or
		// unreadable; a limit is not a refused entry).
		t.skipErr(err)
		if errors.Is(err, fsread.ErrDeadline) {
			return true
		}
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name, ".") || !strings.HasSuffix(e.Name, ".php") {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			t.skip(model.ReasonSymlinkSkipped)
		case fsread.KindOther:
			t.skip(model.ReasonSpecialFile)
		case fsread.KindFile:
			entryID := name + "/" + e.Name
			if !validIdentifier(e.Name) || len(entryID) > policy.MaxIdentifierLen {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			if s.readPlugin(fsread.Join(sub, e.Name), name, entryID, kind, out, t) {
				return true
			}
		}
		// A directory named *.php is not a plugin file; WordPress cannot read
		// headers from it either.
	}
	return false
}

// scanMUPlugins adds must-use plugins. A missing mu-plugins directory is
// normal and changes nothing.
func (s *scanner) scanMUPlugins(content string, out *[]model.Plugin, t *tally) {
	dir := fsread.Join(content, policy.MUPluginsDir)
	entries, err := s.fs.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fsread.ErrNotExist) {
			return
		}
		t.directoryError(err, policy.MUPluginsDir)
		if !errors.Is(err, fsread.ErrLimit) {
			return
		}
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name, ".") {
			continue
		}
		switch e.Kind {
		case fsread.KindSymlink:
			// A symlinked file or plugin folder: not followed.
			t.skip(model.ReasonSymlinkSkipped)
		case fsread.KindOther:
			if strings.HasSuffix(e.Name, ".php") {
				t.skip(model.ReasonSpecialFile)
			}
		case fsread.KindFile:
			if !strings.HasSuffix(e.Name, ".php") {
				continue
			}
			if !validIdentifier(e.Name) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			slug := strings.TrimSuffix(e.Name, ".php")
			if s.readPlugin(fsread.Join(dir, e.Name), slug, e.Name, model.PluginMustUse, out, t) {
				return
			}
		case fsread.KindDir:
			// Plugins in subfolders, loaded by Bedrock-style loaders.
			if !validIdentifier(e.Name) {
				t.skip(model.ReasonUnsafeEntry)
				continue
			}
			if s.walkPluginDir(dir, e.Name, model.PluginMustUse, out, t) {
				return
			}
		}
	}
}

// readPlugin reads one candidate entry file and appends a record if it is a
// plugin. It returns true when the scan must stop.
func (s *scanner) readPlugin(rel, slug, entryID, kind string, out *[]model.Plugin, t *tally) bool {
	data, _, err := s.fs.ReadHead(rel, policy.MaxHeaderBytes)
	if err != nil {
		// Counted only for refused or unreadable files (skipErr).
		t.skipErr(err)
		return errors.Is(err, fsread.ErrDeadline)
	}
	p, hasName, reasons := parsePlugin(data, slug, entryID, kind)
	if !hasName {
		if kind == model.PluginStandard || strings.Contains(entryID, "/") {
			// Not a plugin: plugins/ files and mu-plugins/ subfolder files
			// need a Plugin Name header.
			return false
		}
		if entryID == "index.php" && len(data) <= 30 {
			return false
		}
	}
	if s.full() {
		t.add(model.ReasonLimitReached)
		return true
	}
	for _, r := range reasons {
		if r == model.ReasonUnknownVersion && kind == model.PluginStandard {
			if s.hints.InvalidPlugins == nil {
				s.hints.InvalidPlugins = map[string]bool{}
			}
			s.hints.InvalidPlugins[entryID] = true
		}
		t.add(r)
	}
	*out = append(*out, p)
	s.components++
	return false
}

// sortPlugins orders by kind (standard first), slug, then entry ID, byte-wise.
func sortPlugins(p []model.Plugin) {
	rank := func(kind string) int {
		if kind == model.PluginStandard {
			return 0
		}
		return 1
	}
	sort.Slice(p, func(i, j int) bool {
		a, b := p[i], p[j]
		if ra, rb := rank(a.Kind), rank(b.Kind); ra != rb {
			return ra < rb
		}
		if a.Slug != b.Slug {
			return a.Slug < b.Slug
		}
		return a.EntryID < b.EntryID
	})
}
