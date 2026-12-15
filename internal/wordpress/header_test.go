package wordpress

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestFileData(t *testing.T) {
	names := []string{"Plugin Name", "Version"}
	cases := []struct {
		name        string
		src         string
		plugin, ver string
	}{
		{"docblock", "<?php\n/**\n * Plugin Name: Hello\n * Version: 1.2\n */", "Hello", "1.2"},
		{"case insensitive", "<?php\n/*\nPLUGIN NAME: Hello\nversion: 1.2\n*/", "Hello", "1.2"},
		{"hash and at prefixes", "#@ Plugin Name: Hello\n@@Version:1.2", "Hello", "1.2"},
		{"tabs and slashes", "\t// Plugin Name:\tHello\t\n//\tVersion: 1.2", "Hello", "1.2"},
		{"php tag on same line", "<?php /* Plugin Name: Hello */\n<?PHP Version: 1.2 ?>", "Hello", "1.2"},
		{"cleanup star slash", " * Version: 1.2 */ trailing", "", "1.2"},
		{"cleanup close tag first", " * Version: 1.2 ?> a */ b", "", "1.2"},
		{"CR only", "Plugin Name: Hello\rVersion: 1.2\r", "Hello", "1.2"},
		{"CRLF", "Plugin Name: Hello\r\nVersion: 1.2\r\n", "Hello", "1.2"},
		{"first match wins", "Version: 1.0\nVersion: 2.0", "", "1.0"},
		{"first match wins even if empty", "Version:\nVersion: 2.0", "", ""},
		{"raw zero is empty", "Version:0\nVersion: 2.0", "", ""},
		{"spaced zero kept", "Version: 0", "", "0"},
		{"whitespace only", "Version:   \nVersion: 2.0", "", ""},
		{"must be at line start", "x Version: 1.0\n * Description: Version: 2.0", "", ""},
		{"other header prefix", "Stable Version: 1.0", "", ""},
		{"no colon", "Version 1.0", "", ""},
		{"space before colon", "Version : 1.0", "", ""},
		{"nul trimmed by php trim", "Version: \x001.2\x00", "", "1.2"},
		{"vertical tab", "Version:\x0b1.2\x0b", "", "1.2"},
		{"form feed kept by trim", "Version: \f1.2", "", "\f1.2"},
		{"no newline at end", "Version: 1.2", "", "1.2"},
		{"empty input", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := fileData([]byte(c.src), names)
			if got[0] != c.plugin || got[1] != c.ver {
				t.Errorf("fileData = %q, want [%q %q]", got, c.plugin, c.ver)
			}
		})
	}
}

func TestOriginHint(t *testing.T) {
	cases := map[string]string{
		"":                                       model.OriginUnknown,
		"https://wordpress.org/plugins/akismet/": model.OriginUnknown,
		"http://wordpress.org/plugins/akismet/":  model.OriginUnknown,
		"HTTPS://WordPress.ORG/plugins/akismet/": model.OriginUnknown,
		"w.org/plugin/akismet":                   model.OriginUnknown,
		"https://w.org/plugin/akismet":           model.OriginUnknown,
		"//wordpress.org/plugins/x/":             model.OriginUnknown,
		"https://wordpress.org.:443/plugins/x/":  model.OriginUnknown,
		"false":                                  model.OriginCustomUpdateSource,
		"https://example.com/updates/":           model.OriginCustomUpdateSource,
		"example.com/x":                          model.OriginCustomUpdateSource,
		"https://www.wordpress.org/plugins/x/":   model.OriginCustomUpdateSource,
		"https://wordpress.org.evil.test/":       model.OriginCustomUpdateSource,
		"https://wordpress.org@evil.test/":       model.OriginCustomUpdateSource,
		"https://evil.test/?wordpress.org":       model.OriginCustomUpdateSource,
		"ftp://wordpress.org/plugins/x/":         model.OriginCustomUpdateSource,
		"my-plugin":                              model.OriginCustomUpdateSource,
		"\x1b[31mhttps://wordpress.org/":         model.OriginCustomUpdateSource,
	}
	for in, want := range cases {
		if got := originHint(in); got != want {
			t.Errorf("originHint(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestParsePlugin(t *testing.T) {
	long := strings.Repeat("9", 5000)
	cases := []struct {
		name             string
		src              string
		hasName          bool
		version, php, wp string
		origin           string
		reasons          string
	}{
		{"full", "<?php\n/*\n * Plugin Name: X\n * Version: 1.0\n * Requires PHP: 7.4\n * Requires at least: 6.0\n * Update URI: https://example.com/x\n */",
			true, "1.0", "7.4", "6.0", model.OriginCustomUpdateSource, ""},
		{"no headers", "<?php echo 1;", false, "<nil>", "<nil>", "<nil>", model.OriginUnknown, ""},
		{"name only", "<?php /* Plugin Name: X */", true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, ""},
		{"wporg update uri", "Plugin Name: X\nUpdate URI: https://wordpress.org/plugins/x/", true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, ""},
		{"update uri false", "Plugin Name: X\nUpdate URI: false", true, "<nil>", "<nil>", "<nil>", model.OriginCustomUpdateSource, ""},
		{"ansi version", "Plugin Name: X\nVersion: \x1b[31m1.0\x1b[0m", true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, model.ReasonUnknownVersion},
		{"osc title", "Plugin Name: X\nVersion: 1.0\x1b]0;pwned\x07", true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, model.ReasonUnknownVersion},
		{"invalid utf8", "Plugin Name: X\nVersion: 1.0\xff\xfe", true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, model.ReasonUnknownVersion},
		{"very long", "Plugin Name: X\nVersion: " + long, true, "<nil>", "<nil>", "<nil>", model.OriginUnknown, model.ReasonUnknownVersion},
		{"requires in words", "Plugin Name: X\nVersion: 0.3\nRequires PHP: 5.6 or later\nRequires at least: 6.0+", true, "0.3", "5.6", "6.0", model.OriginUnknown, ""},
		{"bad requires is not a problem", "Plugin Name: X\nVersion: 1\nRequires PHP: seven\nRequires at least: \x1b[31m6", true, "1", "<nil>", "<nil>", model.OriginUnknown, ""},
		{"control chars in name ok", "Plugin Name: \x07\x1b[2J\nVersion: 2.0", true, "2.0", "<nil>", "<nil>", model.OriginUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, hasName, reasons := parsePlugin([]byte(c.src), "x", "x/x.php", model.PluginStandard)
			if hasName != c.hasName || deref(p.Version) != c.version || deref(p.RequiresPHP) != c.php ||
				deref(p.RequiresWordPress) != c.wp || p.OriginHint != c.origin {
				t.Errorf("got hasName=%v v=%s php=%s wp=%s origin=%s", hasName, deref(p.Version), deref(p.RequiresPHP), deref(p.RequiresWordPress), p.OriginHint)
			}
			if got := strings.Join(dedupe(reasons), ","); got != c.reasons {
				t.Errorf("reasons = %q, want %q", got, c.reasons)
			}
			assertPlugin(t, p)
		})
	}
}

func TestRequirementValue(t *testing.T) {
	for raw, want := range map[string]string{
		"": "<nil>", "7.4": "7.4", "7.4+": "7.4", "5.6 or later": "5.6", "5.6 OR Higher.": "5.6",
		"8.0+ and up": "8.0", "+": "<nil>", "or later": "<nil>", "x or later": "<nil>",
		"5.6 or 7.0": "<nil>", "5.6 or later or not": "<nil>", "PHP 7.4": "<nil>",
		"\x1b[31m7 or later": "<nil>", "7.4\xff or later": "<nil>",
		strings.Repeat("9", 100) + " or later": "<nil>",
	} {
		if got := deref(requirementValue(raw)); got != want {
			t.Errorf("requirementValue(%q) = %s, want %s", raw, got, want)
		}
	}
}

func dedupe(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func TestParseTheme(t *testing.T) {
	cases := []struct {
		name, slug, src      string
		hasName              bool
		version, parent, php string
		reasons              string
	}{
		{"full", "child", "/*\nTheme Name: Child\nVersion: 1.0\nTemplate: parent\nRequires PHP: 8.0\nRequires at least: 6.5\n*/",
			true, "1.0", "parent", "8.0", ""},
		{"no template", "solo", "/*\nTheme Name: Solo\nVersion: 2\n*/", true, "2", "<nil>", "<nil>", ""},
		{"template equals self", "solo", "Theme Name: Solo\nTemplate: solo", true, "<nil>", "<nil>", "<nil>", ""},
		{"nested template", "c", "Theme Name: C\nTemplate: group/base", true, "<nil>", "group/base", "<nil>", ""},
		{"bad template", "c", "Theme Name: C\nTemplate: ../../etc", true, "<nil>", "<nil>", "<nil>", model.ReasonMalformed},
		{"ansi template", "c", "Theme Name: C\nTemplate: \x1b[31mp", true, "<nil>", "<nil>", "<nil>", model.ReasonMalformed},
		{"no theme name", "broken", "/*\nVersion: 1.0\nTemplate: x\n*/", false, "1.0", "x", "<nil>", ""},
		{"bad version", "c", "Theme Name: C\nVersion: one", true, "<nil>", "<nil>", "<nil>", model.ReasonUnknownVersion},
		{"css comment end on line", "c", "/* Theme Name: C */\n/* Version: 3.1 */", true, "3.1", "<nil>", "<nil>", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			th, hasName, reasons := parseTheme([]byte(c.src), c.slug)
			if hasName != c.hasName || deref(th.Version) != c.version || deref(th.Parent) != c.parent || deref(th.RequiresPHP) != c.php {
				t.Errorf("got hasName=%v v=%s parent=%s php=%s", hasName, deref(th.Version), deref(th.Parent), deref(th.RequiresPHP))
			}
			if got := strings.Join(dedupe(reasons), ","); got != c.reasons {
				t.Errorf("reasons = %q, want %q", got, c.reasons)
			}
			if th.Slug != c.slug {
				t.Errorf("slug = %q", th.Slug)
			}
		})
	}
}
