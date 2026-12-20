# Synthetic site fixtures

Synthetic WordPress-like trees for scanner tests. Everything here was written
for FleetRune; nothing is copied from WordPress, plugins or customer sites.
Version numbers are realistic but fictional.

[wp-cli.json](../wp-cli.json) gives a few plugin and theme states for
`standard`. Unlisted ordinary plugins stay unknown.

The trees contain only regular files and directories. Symlinks, FIFOs, device
files and unreadable entries do not survive Git or zip reliably, so integration
tests must create those at run time (for example in a copy of a fixture).

The trees are generated, byte-exact, by `generate.py` (run
`python3 testdata/sites/generate.py testdata/sites` from the repository root;
it recreates the six fixture directories). Some files contain control
characters, invalid UTF-8 and a 1 MiB line: change the script, not the files.

`expected/<name>.json` holds the exact WordPress and Composer results for
`standard`, `bedrock`, `subdir` and `hostile`, in model JSON form:

| Key | Meaning |
| --- | --- |
| `options` | `core_dir` / `content_dir` overrides used (`""` = auto-detect) |
| `wordpress` | `layout` and `version` |
| `plugins`, `themes` | records, sorted as in the inventory |
| `checks` | the `core`, `plugins` and `themes` checks, in that order |
| `composer`, `composer_check` | the result with `--include-composer` (`null` / `failed not_found` when there is no `composer.lock`) |

`internal/wordpress/fixtures_test.go` checks these files against the parsers
(regenerate with `go test ./internal/wordpress -run TestFixtures -update` after
an intended change, and review the diff).

## Secret canaries

`FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK` appears in files the scanner must never
open: `wp-config.php`, `.env`, `auth.json`, `vendor/`, `wp-content/uploads/`,
`wp-content/debug.log`. It must never appear in any output, and a tracing test
should show those files are never opened.

`FLEETRUNE_CANARY_LOCKFILE_FIELD` appears inside `bedrock/composer.lock` in a
`source.url` and a `notification-url`. The lockfile is read when Composer is
opted in, but these fields must never reach the output.

The [component fixtures](../components/) have no core. `acme-theme`
has a theme header with `Text Domain` and a lockfile. `forms` has one plugin header in
`start.php` without `Text Domain`. Use `--slug=acme-forms` to match the sample dataset.

## Fixtures

### `standard/`

Standard layout: core in `.`, content in `wp-content`. Core `6.7.1`.
Expected: layout `standard`, all three checks `ok`.

Plugins (9 records from 6 directories / single files, plus 3 must-use files):

| kind | slug | entry_id | version | requires_php | requires_wordpress | origin_hint |
| --- | --- | --- | --- | --- | --- | --- |
| standard | acme-premium | acme-premium/acme-premium.php | 3.1.0 | null | null | custom_update_source |
| standard | agency-tools | agency-tools/agency-tools-cli.php | 2.0.0 | 8.1 | null | unknown |
| standard | agency-tools | agency-tools/agency-tools.php | 2.0.0 | null | null | unknown |
| standard | akismet | akismet/akismet.php | 5.3.5 | 5.6.20 | 5.8 | unknown |
| standard | contact-form-7 | contact-form-7/wp-contact-form-7.php | 6.0.1 | 7.4 | 6.6 | unknown |
| standard | hello | hello.php | 1.7.2 | null | null | unknown |
| standard | woocommerce | woocommerce/woocommerce.php | 9.4.2 | 7.4 | 6.5 | unknown |
| must_use | agency-loader | agency-loader.php | 1.0.0 | null | null | unknown |
| must_use | cache-control | cache-control.php | null | null | null | unknown |

Covers: a single-file plugin (`hello.php`), a plugin with two entry files
(`agency-tools`), a non-wordpress.org `Update URI` (`acme-premium`; the URI and
its `license=` parameter are never exported), a wordpress.org `Update URI`
(`contact-form-7`, still `unknown`), a header file two levels deep that must be
ignored (`woocommerce/includes/class-wc-deep.php`), header-less PHP files that
are not plugins (`akismet/class.akismet.php`, `agency-tools/uninstall.php`,
`plugins/index.php`), a must-use plugin with a header (`agency-loader`) and one
without (`cache-control`, reported with version null because WordPress loads
it anyway), and a 27-byte `mu-plugins/index.php` placeholder that is not
reported (WordPress hides it too).

Themes: `agency-base` 4.2.0; `agency-child` 1.3.0 with parent `agency-base`;
`twentytwentyfive` 1.0 (requires PHP 7.2, WordPress 6.7).

Composer: no `composer.lock`, so with opt-in the check is `failed not_found`.

### `bedrock/`

Bedrock layout: core in `web/wp`, content in `web/app`. Core `6.6.2`.
Expected: layout `bedrock`, all checks `ok` including composer.

Plugins: `akismet` 5.3.5, `query-monitor` 3.17.0, `wordpress-seo`
(`wordpress-seo/wp-seo.php`) 23.9; must-use `bedrock-autoloader` 1.0.4,
`disallow-indexing` 2.0.0, `register-theme-directory` (no header, version null).
Theme: `agency-theme` 2.1.0 (requires PHP 8.1).

`web/wp/wp-content/` holds a core-bundled `hello.php` and `twentytwentyfour`
that Bedrock does not use. They must not appear: the content directory is
`web/app`.

Composer (sorted by name, then group):

| name | version | group |
| --- | --- | --- |
| acme/private-toolkit | dev-main | runtime |
| composer/installers | v2.3.0 | runtime |
| roave/security-advisories | dev-latest | development |
| roots/bedrock-autoloader | 1.0.4 | runtime |
| roots/bedrock-disallow-indexing | 2.0.0 | runtime |
| roots/wordpress | 6.6.2 | runtime |
| squizlabs/php_codesniffer | 3.11.2 | development |
| vlucas/phpdotenv | v5.6.1 | runtime |
| wpackagist-plugin/akismet | 5.3.5 | runtime |
| wpackagist-plugin/query-monitor | 3.17.0 | development |
| wpackagist-plugin/wordpress-seo | 23.9 | runtime |

`composer.json`, `auth.json` (canary) and `vendor/` must never be opened.

### `subdir/`

WordPress in a subdirectory: core in `wp/` (`6.5.5`), content in `content/`.

- No overrides: `ErrUnsupportedLayout` (exit code 3).
- `--core-dir=wp --content-dir=content`: layout `custom`, plugins `akismet`
  (`akismet/akismet.php`, 5.3.3) and `hello` (`hello.php`, 1.7.2), theme
  `twentytwentyfour` 1.2 (requires PHP 7.0, WordPress 6.4); all checks `ok`.
- `--core-dir=wp` only: content defaults to `wp/wp-content`, which does not
  exist. Plugins and themes are `null`, both checks `failed not_found`; this is
  not a layout error.

### `ambiguous/`

Both candidates are valid: `wp-includes/version.php` (6.7.1) and
`web/wp/wp-includes/version.php` (6.4.3).

- No overrides, or only `--content-dir`: `ErrAmbiguousLayout` (exit code 3).
- `--core-dir=web/wp`: layout `custom`, version 6.4.3, content `web/app`,
  plugin `akismet` 5.3.5, theme `agency-theme` 2.1.0.
- `--core-dir=.`: layout `custom`, version 6.7.1, content `wp-content`,
  plugin `hello` 1.7.2, theme `twentytwentyfive` 1.0.

### `not-wordpress/`

A small PHP application. It has `wp-includes/`, `wp-content/plugins/` and
`web/wp/` folders but no `version.php`, so folder names alone must not make it
WordPress. Expected: `ErrUnsupportedLayout` (exit code 3), with and without
`--core-dir=web/wp`. No plugin file may be read.

### `hostile/`

Standard layout with hostile content. No file may be executed; nothing raw may
reach the output.

- `wp-includes/version.php`: `$wp_version = '6.7' . '.1';` after decoy
  assignments in a doc block, `//` and `#` comments and a string. Expected:
  version `null`, core check `partial unknown_version`.
- Plugins (`plugins` check `partial multiple`: `unsafe_entry`,
  `unknown_version` and `malformed` all apply):

  | slug | version | requires_php | requires_wordpress | origin_hint | why |
  | --- | --- | --- | --- | --- | --- |
  | ansi-version | null | null | null | unknown | Version wrapped in ANSI colour escapes |
  | bad-utf8 | null | null | null | unknown | invalid UTF-8 in name, version and Requires PHP |
  | control-chars | 2.0.0 | null | null | unknown | BEL/OSC escapes in Plugin Name (not exported); NUL and backspace inside Requires values |
  | dangerous | 1.0.0 | null | null | unknown | body writes `EXECUTED` next to itself and touches `/tmp/fleetrune-fixture-executed` if ever run |
  | huge | null | null | null | unknown | 1 MiB Description line; its Version header lies beyond the 8 KiB read limit |
  | injection-uri | 1.2.3 | null | null | custom_update_source | Update URI with a canary, ANSI escape and `$(id)`; never exported |
  | long-values | null | null | null | unknown | 5000-byte Version, 102-byte Requires PHP |
  | escape (must_use) | 1.0 | null | null | unknown | OSC title escape in Plugin Name |

  Skipped with `unsafe_entry`: directories `my plugin` (space) and
  `evil;$(touch pwned)&` (shell metacharacters). Not plugins:
  `headerless/readme.php`.
- Themes (`themes` check `partial malformed`): `broken` (style.css without
  Theme Name: all fields null), `evil-template` 1.0 (Template
  `../../../etc/passwd` rejected, parent null), `ok-theme` 1.0. The
  `no-stylesheet` directory has no style.css at either level: no record, adds
  `malformed`.

## Core checksums

`../checksums/checksums-6.7.1-en_US.json` has the version file of `standard`
and one excluded file. `../checksums/release/` has a larger synthetic list
for the same fixture. It covers the root, admin, includes, libraries, assets,
languages, bundled plugins and themes. Except for the version file, the sums
are for empty files. Most paths are missing on purpose.
