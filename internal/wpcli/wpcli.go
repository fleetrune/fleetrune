// Package wpcli reads saved WP-CLI lists. Nothing in the list is a path
// to open or a component to add to the inventory.
package wpcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

type state struct {
	active bool
	kind   string // empty if the status fits either kind
}

// File keeps the names, states and source of a list. An array alone has no type.
type File struct {
	path                     string
	exported                 time.Time
	plugins, themes, untyped map[string]state
}

// Budget bounds the lists held before scan-all creates its output.
type Budget struct {
	bytes, entries int
}

func (b *Budget) Load(path string, roots []string) (*File, error) {
	data, resolved, modified, err := optionfile.ReadNoFollow(path, roots, policy.MaxWPCLIBytes)
	if err != nil {
		return nil, err
	}
	f, err := parse(data)
	if err != nil {
		return nil, err
	}
	b.bytes += len(data)
	b.entries += len(f.plugins) + len(f.themes) + len(f.untyped)
	if b.bytes > policy.MaxWPCLITotalBytes || b.entries > policy.MaxWPCLITotalEntries {
		return nil, errors.New("WP-CLI lists together exceed 32 MiB or 100,000 entries")
	}
	if modified.Year() < 0 || modified.Year() > 9999 {
		return nil, errors.New("list modification time outside the supported years")
	}
	f.path, f.exported = resolved, modified
	return f, nil
}

func (f *File) CheckOutside(root string) error {
	return optionfile.CheckOutside(f.path, []string{root})
}

func parse(data []byte) (*File, error) {
	if len(data) > policy.MaxWPCLIBytes {
		return nil, errors.New("list exceeds 2 MiB")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("expected UTF-8")
	}
	trimmed := bytes.Trim(data, " \r\n\t")
	if len(trimmed) == 0 {
		return nil, errors.New("empty file")
	}
	f := &File{}
	d := &decoder{json.NewDecoder(bytes.NewReader(data)), data}
	left := policy.MaxComponents
	switch trimmed[0] {
	case '[':
		rows, err := readList(d, "", &left)
		if err != nil {
			return nil, err
		}
		f.untyped = rows
	case '{':
		d.Token()
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, d.problem(err)
			}
			var typ string
			switch key {
			case "plugins":
				typ = model.ComponentPlugin
				if f.plugins != nil {
					return nil, errors.New("duplicate plugins list")
				}
			case "themes":
				typ = model.ComponentTheme
				if f.themes != nil {
					return nil, errors.New("duplicate themes list")
				}
			default:
				return nil, errors.New("expected only plugins and themes lists")
			}
			rows, err := readList(d, typ, &left)
			if err != nil {
				return nil, fmt.Errorf("%ss %w", typ, err)
			}
			if typ == model.ComponentPlugin {
				f.plugins = rows
			} else {
				f.themes = rows
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, d.problem(err)
		}
		if f.plugins == nil && f.themes == nil {
			return nil, errors.New("expected a plugins or themes list")
		}
	default:
		// --status=active --field=name. An omitted name says nothing.
		line := 1 + bytes.Count(data[:len(data)-len(bytes.TrimLeft(data, " \r\n\t"))], []byte("\n"))
		prefix := strings.ToLower(string(trimmed[:min(32, len(trimmed))]))
		prefix = strings.TrimPrefix(prefix, "php ")
		for _, kind := range []string{"warning", "notice", "deprecated"} {
			if strings.HasPrefix(prefix, kind+":") {
				return nil, fmt.Errorf("line %d: PHP %s before the list. Try --skip-plugins --skip-themes and redirect stderr to a separate file", line, kind)
			}
		}
		if json.Valid(trimmed) {
			return nil, fmt.Errorf("line %d: expected an array or an object with plugins or themes", line)
		}
		f.plugins = map[string]state{}
		for name := range strings.SplitSeq(string(trimmed), "\n") {
			name = strings.TrimSuffix(name, "\r")
			switch {
			case len(f.plugins) >= policy.MaxComponents:
				return nil, fmt.Errorf("line %d: too many names", line)
			case report.ValidComponent(model.ComponentPlugin, name) != nil:
				return nil, fmt.Errorf("line %d: name: invalid plugin slug", line)
			case f.plugins[name].active:
				return nil, fmt.Errorf("line %d: name: duplicate plugin", line)
			}
			f.plugins[name] = state{active: true}
			line++
		}
		return f, nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, d.problem(err)
	}
	return f, nil
}

type decoder struct {
	*json.Decoder
	data []byte
}

// Decoder errors can quote file contents. Report only fixed descriptions.
func (d *decoder) problem(err error) error {
	if truncated(err) {
		return errors.New(d.reason(err))
	}
	line := 1 + bytes.Count(d.data[:d.InputOffset()], []byte("\n"))
	return fmt.Errorf("line %d: %s", line, d.reason(err))
}

func truncated(err error) bool {
	// More can turn an unexpected EOF into a SyntaxError.
	syntax, ok := err.(*json.SyntaxError)
	return err == io.EOF || err == io.ErrUnexpectedEOF || ok && syntax.Error() == "unexpected end of JSON input"
}

func (d *decoder) reason(err error) string {
	switch {
	case truncated(err):
		// InputOffset can still point at the previous token.
		line := 1 + bytes.Count(d.data, []byte("\n"))
		column := len(d.data) - bytes.LastIndexByte(d.data, '\n')
		return fmt.Sprintf("truncated JSON at line %d, column %d", line, column)
	case err == nil:
		return "unexpected value"
	default:
		return "invalid JSON"
	}
}

// Read tokens at a fixed depth. Reject duplicate keys, including escaped
// spellings, and discard the other columns of the default list.
func readList(d *decoder, typ string, left *int) (map[string]state, error) {
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil, fmt.Errorf("list: %s, expected an array", d.reason(err))
	}
	rows := map[string]state{}
	for d.More() {
		row := len(rows) + 1
		if *left == 0 {
			return nil, fmt.Errorf("row %d: too many entries", row)
		}
		*left--
		name, value, err := readRow(d, typ)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", row, err)
		}
		if _, duplicate := rows[name]; duplicate {
			return nil, fmt.Errorf("row %d: name: duplicate entry", row)
		}
		rows[name] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim(']') {
		return nil, fmt.Errorf("after row %d: %s, expected ]", len(rows), d.reason(err))
	}
	return rows, nil
}

func readRow(d *decoder, typ string) (string, state, error) {
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", state{}, fmt.Errorf("%s, expected an object", d.reason(err))
	}
	seen := map[string]bool{}
	var name, status string
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if truncated(err) {
			return "", state{}, errors.New(d.reason(err))
		}
		if err != nil || !ok {
			return "", state{}, fmt.Errorf("column %d: %s", len(seen)+1, d.reason(err))
		}
		switch key {
		case "name", "status", "version", "update", "update_version", "auto_update":
		default:
			return "", state{}, fmt.Errorf("unexpected column %d. Export only --fields=name,status", len(seen)+1)
		}
		if seen[key] {
			return "", state{}, fmt.Errorf("%s: duplicate field", key)
		}
		seen[key] = true
		v, err := d.Token()
		if err != nil {
			return "", state{}, fmt.Errorf("%s: %s", key, d.reason(err))
		}
		switch key {
		case "name", "status":
			s, ok := v.(string)
			if !ok {
				return "", state{}, fmt.Errorf("%s: expected a string", key)
			}
			if key == "name" {
				name = s
			} else {
				status = s
			}
		default:
			switch v.(type) {
			case nil, string, bool:
			default:
				return "", state{}, fmt.Errorf("%s: expected text, true, false or null", key)
			}
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return "", state{}, fmt.Errorf("%s, expected }", d.reason(err))
	}
	// Only themes can have a grouping directory.
	kind := typ
	if kind == "" {
		kind = model.ComponentTheme
	}
	if !seen["name"] {
		return "", state{}, errors.New("name: missing field")
	}
	if report.ValidComponent(kind, name) != nil {
		return "", state{}, errors.New("name: invalid slug")
	}
	if !seen["status"] {
		return "", state{}, errors.New("status: missing field")
	}
	switch status {
	case "active", "inactive":
		return name, state{active: status == "active"}, nil
	case "must-use", "dropin", "active-network":
		if typ == model.ComponentTheme {
			return "", state{}, errors.New("status: plugin status in a theme list")
		}
		return name, state{active: true, kind: model.ComponentPlugin}, nil
	case "parent":
		if typ == model.ComponentPlugin {
			return "", state{}, errors.New("status: theme status in a plugin list")
		}
		return name, state{active: true, kind: model.ComponentTheme}, nil
	default:
		return "", state{}, errors.New("status: unknown status")
	}
}

// Unmatched returns distinct names absent from the corresponding list
// of installed software and whether to suggest dropping .php.
// An ambiguous bare name is still installed.
func (f *File) Unmatched(inv *model.Inventory) ([]string, bool) {
	single := false
	plugins, themes := map[string]bool{}, map[string]bool{}
	for _, p := range inv.Plugins {
		plugins[p.Slug] = true
		if !strings.Contains(p.EntryID, "/") {
			single = true
		}
	}
	for _, t := range inv.Themes {
		themes[t.Slug] = true
	}
	missing := map[string]bool{}
	dropPHP := false
	miss := func(name string, plugin bool) {
		missing[name] = true
		if slug, ok := strings.CutSuffix(name, ".php"); plugin && ok && (plugins[slug] || single) {
			dropPHP = true
		}
	}
	for name := range f.plugins {
		if !plugins[name] {
			miss(name, true)
		}
	}
	for name := range f.themes {
		if !themes[name] {
			miss(name, false)
		}
	}
	for name, row := range f.untyped {
		if (row.kind == model.ComponentTheme || !plugins[name]) && (row.kind == model.ComponentPlugin || !themes[name]) {
			miss(name, row.kind != model.ComponentTheme)
		}
	}
	return slices.Sorted(maps.Keys(missing)), dropPHP
}

// Metadata describes this list for one site. A list shared by scan-all
// can have a different age and different matches on each site.
func (f *File) Metadata(inv *model.Inventory, maxAge time.Duration) *model.WPCLIMeta {
	name := filepath.Base(f.path)
	if !advisory.ValidIdentifier(name) {
		name = "withheld"
	}
	if maxAge == 0 {
		maxAge = policy.DefaultMaxWPCLIAge
	}
	collected, _ := report.ParseTime(inv.CollectedAt)
	missing, drop := f.Unmatched(inv)
	m := &model.WPCLIMeta{File: name, ExportedAt: f.exported.Format(time.RFC3339Nano), Unmatched: len(missing), Stale: collected.Truncate(time.Second).Sub(f.exported.Truncate(time.Second)) > maxAge}
	if drop {
		m.Warning = model.Str(model.WPCLIDropPHP)
	} else if m.Unmatched > 0 {
		m.Warning = model.Str(model.WPCLIUnmatched)
	}
	return m
}

// Apply matches exact installed names. A bare array cannot disambiguate a
// plugin and a theme of the same name. Require a typed list for those.
func (f *File) Apply(inv *model.Inventory) {
	ambiguous := map[string]bool{}
	if f.untyped != nil {
		plugins := map[string]bool{}
		for _, p := range inv.Plugins {
			plugins[p.Slug] = true
		}
		for _, t := range inv.Themes {
			ambiguous[t.Slug] = plugins[t.Slug]
		}
	}
	lookup := func(list map[string]state, kind, slug string) *bool {
		if f.untyped != nil {
			list = f.untyped
		}
		if row, ok := list[slug]; ok && !ambiguous[slug] && (row.kind == "" || row.kind == kind) {
			return &row.active
		}
		return nil
	}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		if p.Kind == model.PluginMustUse {
			p.Active = new(true)
		} else {
			p.Active = lookup(f.plugins, model.ComponentPlugin, p.Slug)
		}
	}
	for i := range inv.Themes {
		t := &inv.Themes[i]
		t.Active = lookup(f.themes, model.ComponentTheme, t.Slug)
	}
	for item := range inv.Installations() {
		if item.Active != nil {
			inv.Extend13()
			return
		}
	}
}
