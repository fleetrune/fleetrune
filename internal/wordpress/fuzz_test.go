package wordpress

import (
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func FuzzCoreVersion(f *testing.F) {
	for _, s := range []string{
		realShape, "", "<?php $wp_version = '6.7';", "<?php $wp_version = \"6.7\";",
		"<?php // $wp_version = '1';\n$wp_version = '2';", "<?php /* */ $wp_version = '1' . '2';",
		"<?php $s = <<<EOT\n$wp_version = '1';\nEOT;\n", "<?php $wp_version = '\x1b[31m1';",
		"<?= $wp_version ?>", "<?php ++$wp_version;", "<?php $s = <<<'A'\nA", "<?php #",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		v, res := parseCoreVersion(src)
		switch res {
		case coreFound:
			if !validVersion(v) {
				t.Fatalf("found version %q outside grammar", v)
			}
		case coreMissing, coreUnknown:
			if v != "" {
				t.Fatalf("non-empty value %q with result %v", v, res)
			}
		default:
			t.Fatalf("result %v", res)
		}
	})
}

func FuzzPluginHeader(f *testing.F) {
	for _, s := range []string{
		plug("Hello", "1.0"), "Plugin Name: X\nUpdate URI: https://wordpress.org/plugins/x/",
		"Plugin Name: X\nVersion: \x1b[31m1\nRequires PHP: 7.4 */\nRequires at least: 6.0 ?>",
		"<?php Plugin Name:\r\nVersion:0", "#@*/ plugin name: \x00x\x00",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, kind := range []string{model.PluginStandard, model.PluginMustUse} {
			p, _, reasons := parsePlugin(data, "slug", "slug/slug.php", kind)
			assertPlugin(t, p)
			for _, r := range reasons {
				if r != model.ReasonUnknownVersion && r != model.ReasonMalformed {
					t.Fatalf("reason %q", r)
				}
			}
		}
	})
}

func FuzzThemeHeader(f *testing.F) {
	for _, s := range []string{
		style("T", "1.0", "parent"), "Theme Name: X\nTemplate: a/b", "Theme Name: X\nTemplate: x",
		"/* Theme Name: \xff */\nVersion: 1\x00", "Template: ../../../etc",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, slug := range []string{"x", "group/x"} {
			th, _, reasons := parseTheme(data, slug)
			assertTheme(t, th)
			if th.Parent != nil && *th.Parent == slug {
				t.Fatalf("parent equals own slug")
			}
			// A missing Theme Name is not a problem in itself (the theme is
			// still listed); only invalid header values give reasons, at most
			// one per header.
			if len(reasons) > 4 {
				t.Fatalf("too many reasons: %v", reasons)
			}
			for _, r := range reasons {
				if r != model.ReasonUnknownVersion && r != model.ReasonMalformed {
					t.Fatalf("unexpected reason %q", r)
				}
			}
		}
	})
}
