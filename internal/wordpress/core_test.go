package wordpress

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func TestGrammar(t *testing.T) {
	long := strings.Repeat("a", 201)
	ids := []struct {
		s    string
		want bool
	}{
		{"akismet", true}, {"a", true}, {"my_plugin-2.0", true}, {"A.b", true},
		{"", false}, {".hidden", false}, {"-x", false}, {"a b", false}, {"a/b", false},
		{"a\x1b[31m", false}, {"caf\xc3\xa9", false}, {"a\x00", false}, {long, false},
		{strings.Repeat("a", 200), true}, {"$(id)", false}, {"a;b", false},
	}
	for _, c := range ids {
		if got := validIdentifier(c.s); got != c.want {
			t.Errorf("validIdentifier(%q) = %v", c.s, got)
		}
	}
	versions := []struct {
		s    string
		want bool
	}{
		{"6.7.1", true}, {"1", true}, {"6.8-beta1", true}, {"1.0+build.5", true}, {"2~rc1", true},
		{"v1.2", true}, {"0", true}, {strings.Repeat("1", 64), true},
		{"", false}, {"beta", false}, {"1.0 beta", false}, {"1.0\n", false}, {"1/2", false},
		{"\x1b[2J1.0", false}, {"1.0\x00", false}, {"1.0\xff", false}, {strings.Repeat("1", 65), false},
		{"1,0", false}, {"'1.0'", false},
	}
	for _, c := range versions {
		if got := validVersion(c.s); got != c.want {
			t.Errorf("validVersion(%q) = %v", c.s, got)
		}
	}
	slugs := []struct {
		s    string
		want bool
	}{
		{"twentytwentyfive", true}, {"group/theme", true}, {"a/b/c", false}, {"/a", false},
		{"a/", false}, {"a/.b", false}, {"..", false}, {strings.Repeat("a", 100) + "/" + strings.Repeat("b", 100), false},
	}
	for _, c := range slugs {
		if got := validThemeSlug(c.s); got != c.want {
			t.Errorf("validThemeSlug(%q) = %v", c.s, got)
		}
	}
}

// realShape follows the layout of WordPress's own version.php (doc blocks
// that mention $wp_version, followed by several assignments).
const realShape = `<?php
/**
 * WordPress Version
 *
 * Contains version information for the current WordPress release.
 *
 * @package WordPress
 * @since 1.2.0
 */

/**
 * The WordPress version string.
 *
 * Holds the current version number for WordPress core. Used to bust caches
 * and to enable development mode for scripts when running from the /src directory.
 *
 * @global string $wp_version
 */
$wp_version = '6.7.1';

/**
 * Holds the WordPress DB revision, increments when changes are made to the WordPress DB schema.
 *
 * @global int $wp_db_version
 */
$wp_db_version = 58975;

$tinymce_version = '49110-20201110';
$required_php_version = '7.2.24';
$required_mysql_version = '5.5.5';
`

func TestParseCoreVersion(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
		res  coreResult
	}{
		{"real shape", realShape, "6.7.1", coreFound},
		{"double quotes", `<?php $wp_version = "6.8";`, "6.8", coreFound},
		{"no spaces", `<?php $wp_version='6.8-RC2';`, "6.8-RC2", coreFound},
		{"lots of whitespace", "<?php\n\t$wp_version\n =\t'6.8' \n ;", "6.8", coreFound},
		{"comment between tokens", `<?php $wp_version /* x */ = /* y */ '6.8' /* z */;`, "6.8", coreFound},
		{"uppercase open tag", `<?PHP $wp_version = '6.8';`, "6.8", coreFound},
		{"same value twice", `<?php $wp_version = '6.8'; $wp_version = '6.8';`, "6.8", coreFound},
		{"after closing brace", `<?php if (1) { $x = 1; } $wp_version = '6.8';`, "6.8", coreFound},
		{"reads are fine", `<?php $wp_version = '6.8'; echo $wp_version; $a = $wp_version == '1';`, "6.8", coreFound},
		{"longer names ignored", `<?php $wp_version_old = '1.0'; $wp_versions = '2.0'; $wp_version = '6.8';`, "6.8", coreFound},
		{"after reopen", "<?php $a = 1; ?>html<?php $wp_version = '6.8';", "6.8", coreFound},
		{"CRLF", "<?php\r\n$wp_version = '6.8';\r\n", "6.8", coreFound},

		// Decoys that must not win.
		{"line comment decoy", "<?php\n// $wp_version = '1.0';\n$wp_version = '6.8';", "6.8", coreFound},
		{"hash comment decoy", "<?php\n# $wp_version = '1.0';\n$wp_version = '6.8';", "6.8", coreFound},
		{"block comment decoy", "<?php\n/* $wp_version = '1.0'; */\n$wp_version = '6.8';", "6.8", coreFound},
		{"string decoy", `<?php $s = '$wp_version = "1.0";'; $wp_version = '6.8';`, "6.8", coreFound},
		{"dq string decoy", `<?php $s = "\$wp_version = '1.0';"; $wp_version = '6.8';`, "6.8", coreFound},
		{"heredoc decoy", "<?php $s = <<<EOT\n$wp_version = '1.0';\nEOT;\n$wp_version = '6.8';", "6.8", coreFound},
		{"nowdoc decoy", "<?php $s = <<<'EOT'\n$wp_version = '1.0';\n  EOT;\n$wp_version = '6.8';", "6.8", coreFound},
		{"html decoy before tag", "$wp_version = '1.0';\n<?php $wp_version = '6.8';", "6.8", coreFound},
		{"html decoy after close", "<?php $wp_version = '6.8'; ?>\n$wp_version = '1.0';", "6.8", coreFound},
		{"line comment ends at close tag", "<?php // c ?>$wp_version = '1.0';", "", coreMissing},
		{"only comments", "<?php\n// $wp_version = '1.0';\n/* $wp_version = '2.0'; */", "", coreMissing},
		{"halt compiler", "<?php $wp_version = '6.8'; __halt_compiler(); $wp_version = '1.0';", "6.8", coreFound},

		// Missing.
		{"empty", "", "", coreMissing},
		{"no php", "$wp_version = '6.8';", "", coreMissing},
		{"only reads", `<?php echo $wp_version; if ($wp_version == '1') {}`, "", coreMissing},
		{"other variable", `<?php $wp_db_version = 1;`, "", coreMissing},

		// Dynamic or ambiguous.
		{"concatenation", `<?php $wp_version = '6.' . '8';`, "", coreUnknown},
		{"function call", `<?php $wp_version = get_version();`, "", coreUnknown},
		{"variable", `<?php $wp_version = $v;`, "", coreUnknown},
		{"constant", `<?php $wp_version = WP_V;`, "", coreUnknown},
		{"interpolation", `<?php $wp_version = "6.$x";`, "", coreUnknown},
		{"escape", `<?php $wp_version = '6.8\'';`, "", coreUnknown},
		{"parenthesised", `<?php $wp_version = ('6.8');`, "", coreUnknown},
		{"ternary", `<?php $wp_version = '6.8' ? 'a' : 'b';`, "", coreUnknown},
		{"no semicolon", "<?php $wp_version = '6.8' ?>", "", coreUnknown},
		{"unterminated", `<?php $wp_version = '6.8`, "", coreUnknown},
		{"reference", `<?php $wp_version =& $x;`, "", coreUnknown},
		{"append after literal", `<?php $wp_version = '6.8'; $wp_version .= '-x';`, "", coreUnknown},
		{"reassigned differently", `<?php $wp_version = '6.8'; $wp_version = '1.0';`, "", coreUnknown},
		{"dynamic first", `<?php $wp_version = f(); $wp_version = '6.8';`, "", coreUnknown},
		{"increment", `<?php $wp_version = '6.8'; $wp_version++;`, "", coreUnknown},
		{"pre increment", `<?php $wp_version = '6.8'; ++$wp_version;`, "", coreUnknown},
		{"index write", `<?php $wp_version = '6.8'; $wp_version[0] = '7';`, "", coreUnknown},
		{"null coalesce assign", `<?php $wp_version ??= '6.8';`, "", coreUnknown},
		{"inside braces", `<?php if (1) { $wp_version = '6.8'; }`, "", coreUnknown},
		{"inside function", `<?php function f() { $wp_version = '6.8'; }`, "", coreUnknown},
		{"braceless if", `<?php if (x) $wp_version = '6.8';`, "", coreUnknown},
		{"braceless else", `<?php if (x) $a = 1; else $wp_version = '6.8';`, "", coreUnknown},
		{"in expression", `<?php f($wp_version = '6.8');`, "", coreUnknown},
		{"short echo", `<?= $wp_version = '6.8'; ?>`, "", coreUnknown},

		// Literal outside the grammar.
		{"space", `<?php $wp_version = '6.8 beta';`, "", coreUnknown},
		{"ansi", "<?php $wp_version = '\x1b[31m6.8';", "", coreUnknown},
		{"nul", "<?php $wp_version = '6.8\x00';", "", coreUnknown},
		{"invalid utf8", "<?php $wp_version = '6.8\xff';", "", coreUnknown},
		{"no digit", `<?php $wp_version = 'trunk';`, "", coreUnknown},
		{"empty literal", `<?php $wp_version = '';`, "", coreUnknown},
		{"too long", `<?php $wp_version = '` + strings.Repeat("1", 65) + `';`, "", coreUnknown},
		{"newline in literal", "<?php $wp_version = '6.8\n';", "", coreUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, res := parseCoreVersion([]byte(c.src))
			if got != c.want || res != c.res {
				t.Errorf("parseCoreVersion = (%q, %v), want (%q, %v)", got, res, c.want, c.res)
			}
		})
	}
}

func TestCoreCheck(t *testing.T) {
	base := func(version string) *fsread.MemFS {
		return &fsread.MemFS{Files: map[string]string{
			"wp-includes/version.php":  version,
			"wp-content/plugins/x.txt": "",
			"wp-content/themes/x.txt":  "",
		}}
	}
	cases := []struct {
		name    string
		fs      fsread.FS
		version string
		status  string
		reason  string
	}{
		{"ok", base(coreFile), "6.7.1", model.CheckOK, ""},
		{"no assignment", base("<?php\n"), "<nil>", model.CheckPartial, model.ReasonMalformed},
		{"dynamic", base("<?php $wp_version = v();"), "<nil>", model.CheckPartial, model.ReasonUnknownVersion},
		{"truncated", base(coreFile + strings.Repeat(" ", policy.MaxCoreVersionBytes)), "<nil>", model.CheckPartial, model.ReasonLimitReached},
		{"unreadable", func() fsread.FS {
			m := base(coreFile)
			m.Denied = map[string]bool{"wp-includes/version.php": true}
			return m
		}(), "<nil>", model.CheckFailed, model.ReasonUnreadable},
		{"io error", &faultFS{inner: base(coreFile), faults: map[string]error{"wp-includes/version.php": nil}}, "6.7.1", model.CheckOK, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := mustScan(t, c.fs, Options{})
			if got := deref(r.WordPress.Version); got != c.version {
				t.Errorf("version = %s, want %s", got, c.version)
			}
			checkIs(t, r.Checks[0], model.CheckCore, c.status, c.reason)
		})
	}

	// Errors after detection: detection uses Kind, the read uses ReadHead.
	for _, c := range []struct {
		err    error
		reason string
	}{
		{fsread.ErrIO, model.ReasonUnreadable},
		{fsread.ErrDeadline, model.ReasonDeadline},
		{fsread.ErrNotExist, model.ReasonNotFound},
	} {
		f := &readFault{FS: base(coreFile), path: "wp-includes/version.php", err: c.err}
		r := mustScan(t, f, Options{})
		if r.WordPress.Version != nil {
			t.Errorf("%v: version should be nil", c.err)
		}
		checkIs(t, r.Checks[0], model.CheckCore, model.CheckFailed, c.reason)
	}
}

// readFault fails only reads of one path, so that layout detection succeeds.
type readFault struct {
	fsread.FS
	path string
	err  error
}

func (r *readFault) ReadHead(rel string, max int64) ([]byte, bool, error) {
	if rel == r.path {
		return nil, false, r.err
	}
	return r.FS.ReadHead(rel, max)
}
