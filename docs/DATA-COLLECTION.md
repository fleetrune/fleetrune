# Data collection policy

This is the exact list of what `fleetrune scan` opens, how much of each file
it reads, what it keeps, and what it outputs. It is derived from the source
(`internal/policy/policy.go`, `internal/wordpress`, `internal/composer`,
`internal/advisory`, `internal/model/fields.go`) and from runs against the
fixtures. The same information is printed by `fleetrune scan --explain`,
`fleetrune scan DIR --dry-run` and `fleetrune scan --list-data-fields`.

The policy is compiled in. No flag, environment variable or file can add a
path or raise a limit. The only opt-ins are `--include-composer` (adds one
file) and `--advisories` (adds the dataset, which is outside the site).
`fleetrune scan-all` applies the same policy to each site; it also reads
its `--sites-file` (outside the sites, at most 1 MiB) and is the only
command that writes files: one inventory per site, into `--out`, which must
be outside every site ([USAGE.md](USAGE.md#fleetrune-scan-all)).

## What is opened

`CORE` and `CONTENT` are the core and content directories chosen by layout
detection ([USAGE.md](USAGE.md#layouts)): `.` and `wp-content` for standard
layouts, `web/wp` and `web/app` for Bedrock, or your `--core-dir` and
`--content-dir`.

| Path pattern (relative to the scan directory) | Action | Limit | Purpose |
| --- | --- | --- | --- |
| `wp-includes/version.php`, `web/wp/wp-includes/version.php` | file type checked (not opened) | | layout detection |
| `CORE/wp-includes/version.php` | read | first 64 KiB; a file larger than that yields no version | core version |
| `CONTENT/plugins/` | list | shares the 10,000-entry budget | find plugins |
| `CONTENT/plugins/*.php` | read | first 8 KiB each | single-file plugin headers |
| `CONTENT/plugins/*/` | list | shares the budget | files in each plugin folder |
| `CONTENT/plugins/*/*.php` | read | first 8 KiB each | plugin headers |
| `CONTENT/mu-plugins/` | list | shares the budget | must-use plugins |
| `CONTENT/mu-plugins/*.php` | read | first 8 KiB each | must-use plugin headers |
| `CONTENT/mu-plugins/*/` | list | shares the budget | files in each must-use subfolder |
| `CONTENT/mu-plugins/*/*.php` | read | first 8 KiB each | must-use plugins loaded by a loader (Bedrock's autoloader) |
| `CONTENT/themes/` | list | shares the budget | find themes |
| `CONTENT/themes/*/style.css` | type checked, then read | first 8 KiB each | theme headers |
| `CONTENT/themes/*/` | list, only when that folder has no `style.css` | shares the budget | grouped themes |
| `CONTENT/themes/*/*/style.css` | read, only where `*/style.css` is missing | first 8 KiB each | grouped theme headers |
| `composer.lock` (scan root) | read whole, **only with `--include-composer`** | refused above 16 MiB | Composer packages |
| the `--advisories` file (must be outside the scan directory) | streamed | refused above 256 MiB or 500,000 records | vulnerability matching |

Entry rules, mirroring what WordPress itself does (`get_plugins()`,
`get_mu_plugins()`, `search_theme_directories()`):

- Names starting with `.` are ignored; theme folders named `CVS` are ignored.
- A file or folder name must match `[A-Za-z0-9._-]`, 1 to 200 bytes, not
  starting with `.` or `-`. Other names (spaces, shell characters, non-ASCII)
  are not opened and make the check `partial unsafe_entry`.
- Symbolic links are never followed, at any level, and make the check
  `partial symlink_skipped`. FIFOs, sockets and devices are never opened
  and make the check `partial special_file`.
- In `plugins/`, a PHP file without a `Plugin Name` header is not a plugin
  and is not reported. In `mu-plugins/`, every PHP file is reported (WordPress
  runs them all), except an `index.php` of 30 bytes or less without headers.
  In a `mu-plugins/` subfolder, a PHP file is reported only with a
  `Plugin Name` header, as a loader such as Bedrock's autoloader would load
  it (slug: the subfolder; entry: `folder/file.php`). Deeper levels are not
  read.
- In `themes/`, a folder with a `style.css` is a theme, even if the
  `Theme Name` header is missing (WordPress shows it as broken; FleetRune
  lists it). A folder with no `style.css`, at its own level or one level
  down, is not a theme and produces no record.
- A plugin installed under a different folder name than its WordPress.org
  slug is listed under that folder name, and advisories (matched by folder
  name) do not match it. Reports say so under "Not covered".
- Nothing deeper than the patterns above is opened. A file two levels inside
  a plugin folder is never read, even if it has plugin headers.
- Every file is opened read-only (`O_RDONLY|O_CLOEXEC|O_NONBLOCK`, plus
  `O_NOATIME` on Linux where the kernel allows it). The code panics if asked
  for any write or create flag.

## What is kept from each file

Only these headers are parsed, with WordPress's own header grammar
(`get_file_data()`: first match per header, case-insensitive, in the first
8 KiB):

| File | Header | Kept as | Output |
| --- | --- | --- | --- |
| plugin entry | `Plugin Name` | presence only (decides whether the file is a plugin) | never |
| plugin entry | `Version` | string if it matches the version grammar, else unknown | `plugins[].version` |
| plugin entry | `Requires PHP` | same | `plugins[].requires_php` |
| plugin entry | `Requires at least` | same | `plugins[].requires_wordpress` |
| plugin entry | `Update URI` | one bit: set and not `wordpress.org`/`w.org` | `plugins[].origin_hint`; the URI itself never |
| `style.css` | `Theme Name` | presence only | never |
| `style.css` | `Version`, `Requires PHP`, `Requires at least` | as for plugins | `themes[]` fields |
| `style.css` | `Template` | parent theme slug, if it matches the slug grammar | `themes[].parent` |
| `version.php` | `$wp_version = '...';` | only a single literal assignment; anything computed, concatenated or ambiguous is unknown | `wordpress.version` |
| `composer.lock` | `packages[].name`, `packages[].version`, `packages-dev[]` the same | name and version if they match the grammars | `composer[]` |
| dataset | header and records | used for matching; title, attribution and reference copied into findings | `advisories`, `findings[]` |

Version grammar: 1 to 64 bytes of `[A-Za-z0-9.+_~-]` with at least one
digit. Everything else (spaces, escape codes, 5,000-byte values) becomes
unknown (`null`) and the check `partial unknown_version`. File content is
never evaluated: PHP is not run, CSS is not interpreted, JSON is decoded
with bounded depth and size.

Read past and never output: plugin and theme names, descriptions, authors,
author and plugin URIs, text domains, licence headers, licence keys, update
URLs, and anything after the headers.

## Never collected

The scanner does not open, and so cannot output:

- `wp-config.php`, `.env`, `.env.*`, `auth.json`, `composer.json`, any other
  configuration or credentials file
- the database, in any form (no connection, no SQL dumps)
- `uploads/` and all media, logs (`debug.log`), caches, backups
- `vendor/`, `node_modules/`, Git data (`.git/`, remotes)
- any PHP file other than the plugin entry candidates above
- anything outside the scan directory, except the `--advisories` file
- anything reached through a symbolic link below the scan directory
- FIFOs, sockets, device files

And it does not produce, at any point:

- hostnames, domains, IP addresses, URLs of the site
- absolute paths (error messages show relative paths as you typed them, and
  absolute paths by their last element only; warnings name a site by its
  label or the directory's base name)
- user accounts, email addresses, customer records
- environment variables, credentials, API keys
- file hashes, raw file content, raw OS error messages
- telemetry: the scanner has no network code

The fixtures plant a canary string in `wp-config.php`, `.env`, `auth.json`,
`vendor/`, `uploads/` and `debug.log`, and in `composer.lock` URL fields.
`TestA09NoSecretLeak` (tests/integration) and `TestNeverReadsSecrets`
(internal/wordpress) fail if it appears in any output or if those files are
opened.

## Output, field by field

Every field of `--format=json` (schema 1.0). Text and Markdown reports show
a subset of the same data, never more. `fleetrune scan --list-data-fields`
prints this list from the binary.

| Field | Type | Meaning | Source |
| --- | --- | --- | --- |
| `schema_version` | string | `"1.0"` | constant |
| `scanner_version` | string | FleetRune version | build |
| `collected_at` | string | Scan time, RFC 3339 UTC, from the local clock; not an attestation | clock |
| `label` | string/null | Your `--label`; null if not given; never derived from the site | you |
| `status` | string | `complete`, or `partial` when any check is partial or failed | derived |
| `wordpress.layout` | string | `standard`, `bedrock` or `custom` | detection |
| `wordpress.version` | string/null | Literal `$wp_version`; null when unknown | `version.php` |
| `plugins` | array/null | Plugins and must-use plugins; null when the plugins directory is missing or could not be read (never means "none") | listing |
| `plugins[].slug` | string | Folder name, or file name without `.php` for single-file and must-use plugins | file name |
| `plugins[].entry_id` | string | Entry file relative to `plugins/` or `mu-plugins/`, e.g. `woocommerce/woocommerce.php` | file name |
| `plugins[].kind` | string | `standard` or `must_use` | location |
| `plugins[].version` | string/null | `Version` header | header |
| `plugins[].requires_php` | string/null | `Requires PHP` header | header |
| `plugins[].requires_wordpress` | string/null | `Requires at least` header | header |
| `plugins[].origin_hint` | string | `custom_update_source` when `Update URI` points away from WordPress.org, else `unknown` | header (1 bit) |
| `plugins[].active` | null | Always null: activation is in the database | constant |
| `themes` | array/null | Themes; null when the directory could not be read | listing |
| `themes[].slug` | string | Theme folder name; `group/theme` for a theme one level deeper | file name |
| `themes[].version` | string/null | `Version` header | header |
| `themes[].parent` | string/null | `Template` header of a child theme | header |
| `themes[].requires_php` | string/null | `Requires PHP` header | header |
| `themes[].requires_wordpress` | string/null | `Requires at least` header | header |
| `themes[].active` | null | Always null | constant |
| `composer` | array/null | Packages; null unless `--include-composer` was given and the file was read | `composer.lock` |
| `composer[].name` | string | `vendor/package` | lockfile |
| `composer[].version` | string | Locked version, e.g. `v2.3.0`, `dev-main` | lockfile |
| `composer[].group` | string | `runtime` (`packages`) or `development` (`packages-dev`) | lockfile |
| `advisories` | object/null | The dataset used; null without `--advisories` | dataset |
| `advisories.source` | string | e.g. `wordfence` | dataset |
| `advisories.feed_updated_at` | string/null | Newest update time in the feed | dataset |
| `advisories.fetched_at` | string | When the dataset was downloaded | dataset |
| `advisories.records` | integer | Records in the dataset | dataset |
| `advisories.attribution` | string | Licence and copyright text the source requires in every report | dataset |
| `advisories.stale` | boolean | True when the dataset was fetched, or the feed last updated, longer ago than `--max-advisory-age` before the scan, or is dated more than 24 hours after it; set even when the check is `partial` | derived |
| `advisories.undetermined[]` | array | Components with advisories (and core, always) whose version could not be compared: `component_type`, `slug`, `entry_id` | derived |
| `findings` | array/null | Possible known vulnerabilities; null without a dataset; `[]` when none matched | derived |
| `findings[].component_type`, `slug`, `entry_id`, `installed_version` | | The matched component | inventory |
| `findings[].advisory_id`, `title`, `cve`, `severity`, `cvss`, `source`, `reference` | | From the advisory record; `severity` `unknown` is shown as an informational notice | dataset |
| `findings[].fixed_version` | string/null | The lowest patched version above the installed one, from the record's `fixed_versions` (one per maintained branch); null when none is above it | dataset + derived |
| `findings[].fixed_version_branch_dependent` | boolean | True when the record lists several fixes and `fixed_version` lies inside its affected ranges: it fixes its own branch only | derived |
| `findings[].confidence` | string | `slug_and_version`, or `low` for plugins with a custom update source | derived |
| `checks[]` | array | `id`, `status`, `reason` for `core`, `plugins`, `themes`, `composer`, `advisories`, in that order | derived |
| `checks[].skipped` | array | Entries the check refused, as `{reason, count}` with reason `special_file`, `symlink_skipped`, `unreadable` or `unsafe_entry`; `[]` when none. Counts only, never names | derived |

Exact types, lengths and patterns: [SCHEMA.md](SCHEMA.md) and
`fleetrune schema inventory`.

## What can still be sensitive

The allowlist keeps secrets and personal data out, but an inventory is still
information about a client's site:

- **The component list itself.** Which plugins and versions a site runs,
  and which are vulnerable, is exactly what an attacker wants. Treat
  inventories and reports as confidential client data.
- **Plugin and theme slugs** come from folder names. Custom plugins are
  often named after the client or a project (`acme-crm-sync`), and must-use
  plugins can reveal hosting setup.
- **Composer package names** (`--include-composer`) can name private
  repositories and internal packages (`acme/private-toolkit` in the
  fixture). That is why it is opt-in.
- **`--label`** is whatever you type; if it is a domain, the inventory now
  contains a domain.
- **`origin_hint: custom_update_source`** says the plugin is updated from
  somewhere other than WordPress.org: a hint that it is premium or custom.
- **Crafted metadata.** Names and versions are restricted to short ASCII
  grammars, but someone who controls the site's files could still encode a
  few bytes of data in a folder name or version string. An allowlist limits
  this; it cannot rule it out.
- **Advisory titles and links** in findings come from the dataset and are
  covered by its licence; see [ADVISORIES.md](ADVISORIES.md#licence-and-attribution).

## Reviewing a report before sharing it

1. Decide the format. Markdown reports are written for clients; JSON is for
   your own tools.
2. Look at what is in it, not just the summary:

   ```sh
   fleetrune scan testdata/sites/bedrock --include-composer --format=json | jq -r '.label, (.plugins[]?.slug), (.themes[]?.slug), (.composer[]?.name)'
   ```

3. Remove what the recipient should not see (a custom plugin, Composer
   packages). Check edited JSON with `fleetrune validate FILE`. `validate`
   cross-checks findings and `undetermined` entries against the component
   lists, so deleting a plugin with
   `jq 'del(.plugins[] | select(.slug=="x"))'` makes the file invalid until
   its findings and `undetermined` entries are removed too. A scan without
   `--include-composer` is the clean way to leave Composer data out.
4. Keep the attribution paragraph when findings are included.
5. Never attach snapshots: they contain whole plugin files.
