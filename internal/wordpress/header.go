package wordpress

import (
	"bytes"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Header names, as WordPress spells them in get_plugin_data() and WP_Theme.
const (
	hdrPluginName = "Plugin Name"
	hdrThemeName  = "Theme Name"
	hdrVersion    = "Version"
	hdrRequiresPH = "Requires PHP"
	hdrRequiresWP = "Requires at least"
	hdrUpdateURI  = "Update URI"
	hdrTemplate   = "Template"
)

var (
	pluginHeaders = []string{hdrPluginName, hdrVersion, hdrRequiresPH, hdrRequiresWP, hdrUpdateURI}
	themeHeaders  = []string{hdrThemeName, hdrVersion, hdrTemplate, hdrRequiresPH, hdrRequiresWP}
)

// fileData reproduces WordPress's get_file_data() on the first bytes of a file.
// For each name it returns the cleaned value, or "" when the header is absent.
//
// WordPress converts CR to LF, then for each header takes the first line
// matching (case-insensitively, byte-wise)
//
//	^(?:[ \t]*<\?php)?[ \t/*#@]*NAME:(.*)$
//
// and keeps the capture only if it is truthy in PHP (not "" and not "0").
// The capture then goes through _cleanup_header_comment(). The returned values
// are raw and untrusted; callers must validate them before export.
func fileData(data []byte, names []string) []string {
	out := make([]string, len(names))
	done := make([]bool, len(names))
	remaining := len(names)
	for len(data) > 0 && remaining > 0 {
		line := data
		if k := bytes.IndexAny(data, "\r\n"); k >= 0 {
			line, data = data[:k], data[k+1:]
		} else {
			data = nil
		}
		rest := headerLineBody(line)
		for idx, name := range names {
			if done[idx] || len(rest) <= len(name) || rest[len(name)] != ':' {
				continue
			}
			if !strings.EqualFold(string(rest[:len(name)]), name) {
				continue
			}
			done[idx] = true
			remaining--
			raw := string(rest[len(name)+1:])
			if raw != "" && raw != "0" {
				out[idx] = cleanupHeaderComment(raw)
			}
		}
	}
	return out
}

// headerLineBody strips the prefix get_file_data allows before a header name.
func headerLineBody(line []byte) []byte {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if len(line)-i >= 5 && strings.EqualFold(string(line[i:i+5]), "<?php") {
		line = line[i+5:]
	}
	i = 0
	for i < len(line) {
		switch line[i] {
		case ' ', '\t', '/', '*', '#', '@':
			i++
			continue
		}
		break
	}
	return line[i:]
}

// cleanupHeaderComment mirrors WordPress's _cleanup_header_comment():
//
//	trim(preg_replace('/\s*(?:\*\/|\?>).*/', '', $str))
func cleanupHeaderComment(s string) string {
	cut := -1
	if k := strings.Index(s, "*/"); k >= 0 {
		cut = k
	}
	if k := strings.Index(s, "?>"); k >= 0 && (cut < 0 || k < cut) {
		cut = k
	}
	if cut >= 0 {
		// PCRE \s without /u: space, \t, \n, \v, \f, \r.
		s = strings.TrimRight(s[:cut], " \t\n\v\f\r")
	}
	// PHP trim() default set.
	return strings.Trim(s, " \t\n\r\x00\x0b")
}

// originHint derives the only thing exported from the Update URI header.
//
// WordPress.org only serves updates for a plugin whose Update URI is empty or
// points at wordpress.org / w.org (https://wordpress.org/plugins/<slug>/,
// w.org/plugin/<slug>). Any other value, including "false" which turns
// wordpress.org updates off, means the plugin is updated from somewhere else
// or not at all. The URI itself is never exported: it can carry license keys
// or private hosts.
func originHint(updateURI string) string {
	if updateURI == "" {
		return model.OriginUnknown
	}
	if officialUpdateHost(updateURI) {
		return model.OriginUnknown
	}
	return model.OriginCustomUpdateSource
}

// officialUpdateHost reports whether uri names wordpress.org or w.org as its
// host. It parses by hand because the scanner may not import net packages.
// Anything unusual (another scheme, user info, an empty host) is not official.
func officialUpdateHost(uri string) bool {
	rest := uri
	if k := strings.Index(rest, "://"); k >= 0 {
		scheme := strings.ToLower(rest[:k])
		if scheme != "http" && scheme != "https" {
			return false
		}
		rest = rest[k+3:]
	} else {
		rest = strings.TrimPrefix(rest, "//")
	}
	host := rest
	if k := strings.IndexAny(host, "/?#"); k >= 0 {
		host = host[:k]
	}
	if strings.Contains(host, "@") {
		return false
	}
	if k := strings.IndexByte(host, ':'); k >= 0 {
		host = host[:k]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "wordpress.org" || host == "w.org"
}

// headerValue validates one optional header. It returns nil for absent or
// invalid values, and reports invalid ones (present but outside the grammar).
func headerValue(raw string, valid func(string) bool) (v *string, invalid bool) {
	if raw == "" {
		return nil, false
	}
	if !valid(raw) {
		return nil, true
	}
	return model.Str(raw), false
}

// requirementValue reads a "Requires PHP" or "Requires at least" header.
// Real plugins write more than a number there: Classic Widgets 0.3 says
// "5.6 or later". The wording "or later" and a trailing "+" add nothing to a
// minimum, so only the version is kept. Any other text gives nil. It never
// makes a check partial: the requirement is extra information, and neither
// the list of components nor the advisory matching depends on it.
func requirementValue(raw string) *string {
	v := raw
	if f := strings.Fields(raw); len(f) == 3 {
		switch strings.ToLower(f[1] + " " + strings.TrimSuffix(f[2], ".")) {
		case "or later", "or higher", "or newer", "or greater", "or above", "or up",
			"and later", "and higher", "and newer", "and greater", "and above", "and up":
			v = f[0]
		}
	}
	v = strings.TrimSuffix(v, "+")
	if !validVersion(v) {
		return nil
	}
	return model.Str(v)
}

// parsePlugin turns a plugin entry file head into a record. hasName reports
// whether a non-empty Plugin Name header was present. The reasons slice lists
// problems with header values that were present but outside the grammar.
func parsePlugin(data []byte, slug, entryID, kind string) (p model.Plugin, hasName bool, reasons []string) {
	h := fileData(data, pluginHeaders)
	p = model.Plugin{
		Slug:       slug,
		EntryID:    entryID,
		Kind:       kind,
		OriginHint: originHint(h[4]),
	}
	var bad bool
	if p.Version, bad = headerValue(h[1], validVersion); bad {
		reasons = append(reasons, model.ReasonUnknownVersion)
	}
	p.RequiresPHP = requirementValue(h[2])
	p.RequiresWordPress = requirementValue(h[3])
	return p, h[0] != "", reasons
}

// parseTheme turns a style.css head into a record. A stylesheet without a
// Theme Name header is what WordPress lists as a broken theme: the record is
// kept with every field unknown, and the caller marks the check malformed.
func parseTheme(data []byte, slug string) (t model.Theme, hasName bool, reasons []string) {
	h := fileData(data, themeHeaders)
	t = model.Theme{Slug: slug}
	// A style.css without a Theme Name header is still a theme folder
	// WordPress lists (it names it after the folder). Report it with the
	// headers that are there; a missing name alone is not a problem.
	hasName = h[0] != ""
	var bad bool
	if t.Version, bad = headerValue(h[1], validVersion); bad {
		reasons = append(reasons, model.ReasonUnknownVersion)
	}
	if t.Parent, bad = headerValue(h[2], validThemeSlug); bad {
		reasons = append(reasons, model.ReasonMalformed)
	}
	// WP_Theme treats a Template equal to the theme's own stylesheet as "no
	// parent", so do we.
	if t.Parent != nil && *t.Parent == slug {
		t.Parent = nil
	}
	t.RequiresPHP = requirementValue(h[3])
	t.RequiresWordPress = requirementValue(h[4])
	return t, hasName, reasons
}
