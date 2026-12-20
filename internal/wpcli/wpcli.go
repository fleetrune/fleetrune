// Package wpcli reads saved WP-CLI lists. Nothing in the list is a path
// to open or a component to add to the inventory.
package wpcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

var errInvalid = errors.New("expected a WP-CLI plugin or theme list with valid names and statuses")

type state struct {
	active bool
	kind   string // empty if the status fits either kind
}

// File keeps only the names and states. An array alone has no type.
type File struct {
	path                     string
	plugins, themes, untyped map[string]state
}

// Budget bounds the lists held before scan-all creates its output.
type Budget struct {
	bytes, entries int
}

func (b *Budget) Load(path string, roots []string) (*File, error) {
	data, resolved, err := optionfile.ReadNoFollow(path, roots, policy.MaxWPCLIBytes)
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
	f.path = resolved
	return f, nil
}

func (f *File) CheckOutside(root string) error {
	return optionfile.CheckOutside(f.path, []string{root})
}

func parse(data []byte) (*File, error) {
	if len(data) > policy.MaxWPCLIBytes || !utf8.Valid(data) {
		return nil, errInvalid
	}
	data = bytes.Trim(data, " \r\n\t")
	if len(data) == 0 {
		return nil, errInvalid
	}
	f := &File{}
	d := json.NewDecoder(bytes.NewReader(data))
	left := policy.MaxComponents
	switch data[0] {
	case '[':
		f.untyped = readList(d, "", &left)
		if f.untyped == nil {
			return nil, errInvalid
		}
	case '{':
		d.Token()
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, errInvalid
			}
			switch {
			case key == "plugins" && f.plugins == nil:
				f.plugins = readList(d, model.ComponentPlugin, &left)
				if f.plugins == nil {
					return nil, errInvalid
				}
			case key == "themes" && f.themes == nil:
				f.themes = readList(d, model.ComponentTheme, &left)
				if f.themes == nil {
					return nil, errInvalid
				}
			default:
				return nil, errInvalid
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') || f.plugins == nil && f.themes == nil {
			return nil, errInvalid
		}
	default:
		// --status=active --field=name. An omitted name says nothing.
		if json.Valid(data) {
			return nil, errInvalid
		}
		f.plugins = map[string]state{}
		for name := range strings.SplitSeq(string(data), "\n") {
			name = strings.TrimSuffix(name, "\r")
			if len(f.plugins) >= policy.MaxComponents || report.ValidComponent(model.ComponentPlugin, name) != nil || f.plugins[name].active {
				return nil, errInvalid
			}
			f.plugins[name] = state{active: true}
		}
		return f, nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errInvalid
	}
	return f, nil
}

// Read tokens at a fixed depth. Reject duplicate keys, including escaped
// spellings, and discard the other columns of the default list.
func readList(d *json.Decoder, typ string, left *int) map[string]state {
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil
	}
	rows := map[string]state{}
	for d.More() {
		if *left == 0 {
			return nil
		}
		*left--
		if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
			return nil
		}
		seen := map[string]bool{}
		var name, status string
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok || seen[key] {
				return nil
			}
			seen[key] = true
			v, err := d.Token()
			if err != nil {
				return nil
			}
			switch key {
			case "name":
				name, _ = v.(string)
			case "status":
				status, _ = v.(string)
			case "version", "update", "update_version", "auto_update":
				switch v.(type) {
				case nil, string, bool:
				default:
					return nil
				}
			default:
				return nil
			}
		}
		if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
			return nil
		}
		// Only themes can have a grouping directory.
		kind := typ
		if kind == "" {
			kind = model.ComponentTheme
		}
		if _, duplicate := rows[name]; duplicate || report.ValidComponent(kind, name) != nil {
			return nil
		}
		switch status {
		case "active", "inactive":
			rows[name] = state{active: status == "active"}
		case "must-use", "dropin", "active-network":
			if typ == model.ComponentTheme {
				return nil
			}
			rows[name] = state{active: true, kind: model.ComponentPlugin}
		case "parent":
			if typ == model.ComponentPlugin {
				return nil
			}
			rows[name] = state{active: true, kind: model.ComponentTheme}
		default:
			return nil
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim(']') {
		return nil
	}
	return rows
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
			inv.Extend12()
			return
		}
	}
}
