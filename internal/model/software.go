package model

import (
	"slices"
	"strings"
)

// HelloDollySlug is the advisory slug of the plugin WordPress bundles as
// plugins/hello.php.
const HelloDollySlug = "hello-dolly"

// MatchSlug is the slug records are matched on. A theme one level deeper
// ("group/theme") is registered by WordPress under its directory name, which
// is what advisories use, so it matches on the last path element; findings
// keep the full slug.
//
// Matching ignores ASCII letter case: advisory slugs are lower case, and a
// folder named "Akismet" is still the akismet plugin. Missing it would be a
// silent false negative.
func MatchSlug(typ, slug string) string {
	if typ == ComponentTheme {
		if i := strings.LastIndexByte(slug, '/'); i >= 0 {
			slug = slug[i+1:]
		}
	}
	return LowerASCII(slug)
}

// LowerASCII lowers the letters A to Z and nothing else.
func LowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// SoftwareSlug is the name a package that provides the component has after its
// vendor: Composer installs a plugin or theme into a folder of that name.
func SoftwareSlug(typ, slug string, entry *string) string {
	if typ == ComponentPlugin && slug == "hello" && entry != nil && *entry == "hello.php" {
		return HelloDollySlug
	}
	return MatchSlug(typ, slug)
}

// InstalledSoftware lists the plugins and themes of inv by SoftwareSlug,
// plugins first, without entry IDs.
func InstalledSoftware(inv *Inventory) map[string][]ComponentRef {
	out := map[string][]ComponentRef{}
	add := func(typ, slug string, entry *string) {
		k := SoftwareSlug(typ, slug, entry)
		ref := ComponentRef{ComponentType: typ, Slug: slug}
		if !slices.ContainsFunc(out[k], func(r ComponentRef) bool { return r.ComponentType == typ && r.Slug == slug }) {
			out[k] = append(out[k], ref)
		}
	}
	for _, p := range inv.Plugins {
		add(ComponentPlugin, p.Slug, &p.EntryID)
	}
	for _, t := range inv.Themes {
		add(ComponentTheme, t.Slug, nil)
	}
	return out
}

// MissingSoftware returns the runtime packages of the WordPress Packagist mirror
// whose plugin or theme is not in inv. Their vendor says that they are one, and
// the advisories for plugins and themes are only compared with what was found in
// the folders. Development packages are often left out of a deployment.
//
// Format 1.1 depends on this rule: a report has the number of these packages,
// and one with another number is refused.
func MissingSoftware(inv *Inventory) []ComposerPackage {
	software := InstalledSoftware(inv)
	var out []ComposerPackage
	for _, p := range inv.Composer {
		vendor, name, _ := strings.Cut(LowerASCII(p.Name), "/")
		typ, listed := ComponentPlugin, inv.Plugins != nil
		switch vendor {
		case "wpackagist-plugin":
		case "wpackagist-theme":
			typ, listed = ComponentTheme, inv.Themes != nil
		default:
			continue
		}
		// Without a list the report already says that none was read.
		if listed && p.Group == ComposerRuntime &&
			!slices.ContainsFunc(software[name], func(r ComponentRef) bool { return r.ComponentType == typ }) {
			out = append(out, p)
		}
	}
	return out
}
