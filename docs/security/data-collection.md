---
title: "Data collection"
description: "Every file FleetRune opens, how much of it is read, what is kept, what is never collected, and every field in the output."
weight: 10
---

# Data collection

This is the exact list of what `fleetrune scan` opens, how much of each file
it reads, what it keeps, and what it outputs. It is derived from the source
(`internal/policy`, `internal/checksums`, `internal/wordpress`, `internal/composer`,
`internal/advisory`, `internal/model/fields.go`) and from runs against the
fixtures. To see the exact paths for one directory, without opening anything in
it, run `fleetrune scan DIR --dry-run`.

The path patterns and limits are compiled in; no flag, environment variable
or file changes them. Nine flags decide what they are applied to:

- `--core-dir` and `--content-dir` choose the core and content directories.
  They must be inside the scan directory. Point `--content-dir` only at the
  real content directory: given `wp-content/uploads`, FleetRune would look
  for `plugins/` and `themes/` in there.
- [`--releases`](../guides/find-updates.md) adds one local snapshot outside
  all sites. Only `fleetrune-advisories fetch --source=releases` contacts
  WordPress.org. It requests core offers and pages from both whole public
  directories. No site parameter, installed list or key goes with them.
  The inventory keeps the saved and reported counts for each directory.
  The newest release on the installed core branch comes from the same
  snapshot. Reasons for uncertain identities and the note for an unknown
  main file use fixed text. No plugin
  name or additional site file is needed.
  Public update times, duplicate and invalid row counts and reasons for
  skipped rows stay in the release file.
- [`--wp-cli`](../reference/cli/scan.md#wp-cli-lists) reads the saved list
  outside every site. The inventory keeps activation states, the file
  name without directories, its modification time, the count of unmatched
  names, a warning code and whether the file was stale. The scanner
  replaces an unsafe name with `withheld`. Extra columns stay out.
  Up to five unmatched names can appear on stderr.
- [`--core-checksums`](../guides/core-checksums.md) adds a local file or directory of responses and the
  listed files allowed below. A dry run shows the rules without opening the response.
- `--include-composer` adds one file, `composer.lock`.
- [`--component`](../reference/cli/scan.md#component-repositories) lists
  the repository root only. It checks the two core paths by type and
  reads the headers below and `composer.lock` if present. The slug
  comes from `--slug`, a valid `Text Domain` or the directory name, in
  that order. A note can name the domain and checkout folder. Plugin
  and theme display names stay private.
- `--composer-unversioned` records a branch review and its last day if given.
  It adds no reads. An expired or undated review can name the package
  on stderr.
  The scanner never reads a commit from the lockfile for this decision.
- `--advisories` reads up to eight WordPress datasets and one Composer
  dataset. Keep each file outside every site, including files named in
  `sites.txt`.
- `--exploited` adds the list of [known exploited
  vulnerabilities](../guides/known-exploited.md), outside the site, at most 8 MiB, read whole
  before the site is opened.
- `--accepted` adds your list of [accepted findings](../guides/accept-findings.md),
  also outside the site, at most 1 MiB. It is read whole, before the site is opened.

`fleetrune scan-all` applies the same policy to each site; it also reads
its `--sites-file` (outside the sites, at most 1 MiB) and writes one inventory
per site into `--out` outside every site ([scan-all](../reference/cli/scan-all.md)).

[`fleetrune rematch`](../reference/cli/rematch.md) reads the saved inventories
and the data files you name. It checks all those files. Each inventory
selects WordPress sources by name unless you give `--replace-advisories`.
`--advisory-age` selects a limit by source and reads no extra file.
`rematch --composer-advisories=FILE` reads
a separate local dataset for Composer packages. It opens no site files. Only `--out-dir` saves
files, one per site in a new or empty directory outside every site.

[`scan --plugin-coverage`](../guides/premium-and-custom-plugins.md) needs
no additional files. It compares plugin and theme slugs during the normal pass
through all WordPress datasets. The inventory keeps all plugin and theme
slugs with no record and, with release data, which of these were missing
from the public directories. Text and Markdown show up to ten per list.

With [`nightly.sh --notify=SERVICE`](../guides/schedule.md#without-mail),
a separate script reads the webhook URL. It posts the reason, counts,
up to five component rows and an optional report link. With
`NOTIFY_SITES=1` it can send up to five site labels with client IDs.
Keep the receiver private. The scanner has no part in delivery.

[Client reports](../guides/client-report.md) read saved inventories.
With `--sites=FILE`, fleet views and client reports also read the
scan list for labels and client IDs of sites without results.
No listed site is scanned. A directory can supply a default label.
With `--out-dir` they check for site directories as `accept` does
and save one Markdown file per client ID. `report --client-names`,
`fleet updates --client-names` and `fleet diff --client-names` read a
local file of client IDs and display names. The file must be regular,
at most 1 MiB and 5,000 lines. A final symbolic link is refused.
Only the heading uses the display name.

`fleet updates --since=DIR` lists the directory and reads its earlier
JSON inventories, up to 5,000 files of 8 MiB each. With `--client` the
command still reads the directory before selecting the earlier group.
An empty directory works for the first comparison.

See [Privacy](../privacy.md) for what the programs send and what this
documentation site records.

## What is opened

The separate [accept command](../reference/cli/accept.md) reads the
accepted file and, with `--from-report`, one inventory. For a direct
addition it can read the local `--exploited` list and up to two
`--advisories` datasets under the same file limits as a scan. It never
searches for these files. Before an edit,
it checks directory handles and the types of `wp-includes`, `wp-content`
and `web/wp/wp-includes` in the output directory and its parents. This
guards against writing in a site. It reads no file contents for that
check and lists no directories. The command writes the reason, including
any `--by` text. Both are visible in a report. Client and agency headings
go only to Markdown.

`CORE` and `CONTENT` are the core and content directories chosen by layout
detection ([Layouts](../reference/layouts.md)): `.` and `wp-content` for standard
layouts, `web/wp` and `web/app` for Bedrock, or your `--core-dir` and
`--content-dir`.

| Path pattern (relative to the scan directory) | Action | Limit | Purpose |
| --- | --- | --- | --- |
| `wp-includes/version.php`, `web/wp/wp-includes/version.php` | file type checked (not opened) | | layout detection |
| [Fixed layout hints](../reference/layouts.md) | type of `wp-includes/version.php` and possible content directories only, after failed detection without overrides | no listing or file contents | suggested options only |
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
| `.` (only with `--component`) | list | 10,000 entries | find header files |
| `style.css` and `*.php` (only with `--component`) | read regular files at the root, excluding hidden files and `wp-config.php` in any letter case | first 8 KiB each | theme and plugin headers |
| `composer.lock` (scan root) | read whole with `--include-composer` or `--component` | refused above 16 MiB | Composer packages |
| the `--advisories` files, up to eight for WordPress and one for Composer (outside every site) | streamed | each refused above 256 MiB or 500,000 records | vulnerability matching |
| `--releases` outside every site | stream once before scanning | 32 MiB and 150,000 directory entries | public release data |
| `--wp-cli` outside every site | whole file | 2 MiB and 5,000 entries | plugin and theme names and statuses, file name and modification time |
| `--core-checksums` outside every site | list at most 1,024 directory entries, read only `checksums-*.json` in a directory | 256 files and 32 MiB per run, 2 MiB and 10,000 entries each | paths and expected MD5 sums |
| listed files under `CORE` with that flag | read whole through the confined reader | 16 MiB each, 64 KiB for `version.php`, 128 MiB total | compare MD5 sums |

At the core root the allowed names are `index.php`, `xmlrpc.php`, `readme.html`,
`license.txt` and `wp-*.php` with one of these stems after `wp-`:
`activate`, `blog-header`, `comments-post`, `config-sample`, `cron`, `links-opml`,
`load`, `login`, `mail`, `settings`, `signup`, `trackback`. Below `wp-admin/`
and `wp-includes/` only the core file types in
[`internal/policy/checksums.go`](../../internal/policy/checksums.go) are eligible.
A path opened for comparison is at most 200 bytes, with the name rules below
on each part. Only `wp-includes/certificates/ca-bundle.crt` is read as a certificate.
There is no directory walk. The scanner skips `wp-content/`, `vendor/`,
`node_modules/`, uploads, logs, backups and cache directories. Under
`wp-includes/`, `SimplePie/Cache/`, `SimplePie/src/Cache/` and
`SimplePie/library/SimplePie/Cache/` hold core classes. These exact names
are allowed. A further cache directory is still excluded.
`wp-includes/sodium_compat/LICENSE` is the only extensionless file allowed.
These exceptions are only for hashing listed core files. On a case-insensitive
filesystem the same name with different capital letters may open the same file.
Credential names are refused regardless of case.

An absolute path, an empty, `.` or `..` part, backslash, NUL, invalid UTF-8 or
any part called `wp-config.php`, `.env`, `.env.*`, `auth.json` or `composer.json`
invalidates the input. Other paths outside the read rules count as not compared.
Only unexpected exclusions under `wp-admin/` and `wp-includes/` are named.
Paths with a part named `vendor`, `library`, `node_modules`, `wp-content`,
`tinymce`, `sodium_compat` or `SimplePie` in any case count without names.
The report quotes excluded paths only up to 200 bytes, with letters and digits
(ASCII), `_`, `.`, `,`, `+` and `-` in each part. Each part must start with
a letter, digit or `_`. These names come from the supplied file. No site
file is opened to check one.

A link to a response is resolved as for `--advisories`, up to eight links.
The directory and every target must be outside every site. This never permits
following links below the site root for a comparison.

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
- The [Windows build](../reference/limits-and-platforms.md#windows) refuses
  all reparse points, even above the scan directory. It opens files read-only
  with `FILE_OPEN_REPARSE_POINT`. An alternate stream is never selected.
  It checks the identity of the profile directories and their parents
  from open handles. These checks read only metadata.
- On Unix every file is opened read-only (`O_RDONLY|O_CLOEXEC|O_NONBLOCK`, plus
  `O_NOATIME` on Linux where the kernel allows it). The code panics if asked
  for any write or create flag.

## What is kept from each file

Only these headers are parsed, with WordPress's own header grammar
(`get_file_data()`: first match per header, case-insensitive, in the first
8 KiB):

| File | Header | Kept as | Output |
| --- | --- | --- | --- |
| plugin entry or `style.css` | `Text Domain` | only for `--component` without `--slug`, under the slug rules | plugin or theme slug, also in a plugin entry ID |
| plugin entry | `Plugin Name` | presence only (decides whether the file is a plugin) | never |
| plugin entry | `Version` | string if it matches the version grammar, else unknown | `plugins[].version` |
| plugin entry | `Requires PHP` | same; from "5.6 or later" or "5.6+" only `5.6` is kept | `plugins[].requires_php` |
| plugin entry | `Requires at least` | as `Requires PHP` | `plugins[].requires_wordpress` |
| plugin entry | `Update URI` | one bit: set and not `wordpress.org`/`w.org` | `plugins[].origin_hint`; the URI itself never |
| `style.css` | `Theme Name` | presence only | never |
| `style.css` | `Version`, `Requires PHP`, `Requires at least` | as for plugins | `themes[]` fields |
| `style.css` | `Update URI` | same host test as plugins | only the release decision, never the URI |
| `style.css` | `Template` | parent theme slug, if it matches the slug grammar | `themes[].parent` |
| `version.php` | `$wp_version = '...';` | only a single literal assignment; anything computed, concatenated or ambiguous is unknown | `wordpress.version` |
| `composer.lock` | `packages[].name`, `packages[].version`, `packages-dev[]` the same | name and version if they match the grammars | `composer[]` |
| `version.php` | `$wp_local_package` | literal package locale for choosing checksums | never |
| core checksums | release, paths and MD5 sums | version, counts, outcome, exception paths, coverage and [one digest of eligible paths](../reference/inventory-schema.md#what-12-adds) | `core_checksums`, `mismatched_checksum_version` |
| datasets | header and records | used for matching; title, attribution and reference copied into findings | `advisories`, `additional_advisories[]`, `composer_advisories`, `findings[]` |
| release file | time, offers, directories | directory counts, versions and requirements for installed components only | `release_data`, `release` |
| list of known exploited vulnerabilities | source, dates, CVE numbers | compared with the CVE numbers of the findings | `known_exploited`, `findings[].known_exploited` |
| accepted file | all fields | matched with the findings; reason and expiry date copied into those it covers | `findings[].accepted`, `findings[].expired_acceptance`, `findings[].suspended_acceptance` |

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

- the site's `wp-config.php`, `.env`, `.env.*`, `auth.json`, `composer.json`
- the database, in any form (no connection, no SQL dumps)
- `uploads/` and uploaded media, logs (`debug.log`), caches, backups
- `vendor/`, `node_modules/`, Git data (`.git/`, remotes)
- any PHP file outside the core and plugin rules above. Every PHP file
  directly in a plugin folder is a candidate, whatever its name, because
  WordPress does not fix the name of a plugin's main file. If a plugin keeps
  settings or keys in such a file (`plugins/NAME/config.php`), its first 8 KiB
  are read into memory, and only header values can be output
- anything outside the scan directory, except the files you name with
  `--advisories`, `--releases`, `--exploited`, `--accepted`, `--wp-cli` and `--core-checksums`
- anything reached through a symbolic link below the scan directory
- FIFOs, sockets, device files

It never puts these in the inventory:

- hostnames, domains, IP addresses, URLs of the site
- absolute paths (error messages show relative paths as you typed them, and
  absolute paths by their last element only; warnings of `scan` name a site by
  its label, or not at all without one; for a site without a label `scan-all`
  uses the directory's name, if needed with
  [up to three names above it](../reference/cli/scan-all.md#labels-and-file-names))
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

The [inventory schema](../reference/inventory-schema.md) lists the fields of
`--format=json` through 1.4. Text and Markdown reports show
a subset of the same data, never more.

Where the values come from:

| Fields | Source |
| --- | --- |
| `schema_version` | oldest format for the result |
| `plugins[].active`, `themes[].active` | saved WP-CLI list and plugin kind when requested, otherwise null |
| `wp_cli` | saved list file name and modification time, number of unmatched names, warning code and age check |
| `plugin_coverage` | installed slugs compared with the WordPress dataset and, with `--releases`, the release file |
| `scanner_version` | build that collected the components. Kept on rematch |
| `matched_by` | build that rematched the inventory. Absent on scans |
| `collected_at` | the local clock at collection. Kept on rematch |
| `matched_at`, `rematched`, `collection_stale` | on rematch only, the local clock, the command and the age test |
| `client` | the client ID you give (`--client` or a per-site option in `--sites-file`). Absent unless given |
| `label` | you (`--label` or `--sites-file`); in `scan-all` without one, names from the path you gave. Never the site's files |
| `checks[].reason_detail` | fixed name of an unreadable content subdirectory. A custom path is never copied |
| `wordpress.component` | `--component` on a repository scan |
| `wordpress.slug_source` | `flag`, `header` or `folder` on that scan |
| `composer_advisories.undetermined[].checked_by_hand` | `--composer-unversioned` for that package on this scan or site |
| `composer_advisories.undetermined[].until` | last UTC day of the review, if given |
| `wordpress.layout` | which of the two layouts was found, or your flags |
| `wordpress.version` | `version.php` |
| `plugins[].slug`, `entry_id`, `kind`; `themes[].slug` | file and folder names or the chosen repository slug |
| `plugins[].version`, `requires_php`, `requires_wordpress`, `origin_hint`; `themes[].version`, `parent`, `requires_php`, `requires_wordpress` | the headers listed above |
| `composer[]` | `composer.lock` |
| `advisories.source`, `feed_updated_at`, `fetched_at`, `records`, `attribution`; the same in `additional_advisories[]` and `composer_advisories` | the datasets |
| `release_data`, component `release` | timestamp and file name, age, staleness, directory counts and public release comparisons. Private file names can identify a site |
| `known_exploited` (at the top and in findings, only with `--exploited`) | the list of known exploited vulnerabilities |
| `findings[].advisory_id`, `title`, `cve`, `severity`, `cvss`, `source`, `reference`, `severity_source`, `other_cves`, `malicious`; `also_reported[]` | the matching records in the datasets |
| `accepted_file`; `findings[].accepted`, `expired_acceptance`, `suspended_acceptance` (only with `--accepted`) | you: `reason`, `expires` and `accept_exploited` in the accepted file |
| `findings[].component_type`, `slug`, `entry_id`, `installed_version`, `composer_group`, `installed_as` | the matched component of this inventory |
| `status`, `checks[]`, `missing_software`, `stale` and `undetermined` of the datasets, `findings[].fixed_version`, `fixed_version_branch_dependent`, `confidence` | worked out from the above |

`fleetrune scan --list-data-fields` describes each field:

<!-- BEGIN GENERATED: scan --list-data-fields -->

```text {class=flow}
Fields of 'fleetrune scan --format=json' and 'fleetrune rematch --format=json' (full schema:
fleetrune schema inventory)
null means unknown or not checked, never "none" or "safe"; [] means checked, none found.

schema_version  (string)
    A scan writes 1.0 by default or 1.1 with --accepted, --exploited or a Composer dataset. It
    writes 1.2 with --releases, --core-checksums or --no-composer-dev, when a check names an
    unreadable directory, when --include-composer=if-present finds no lockfile, when there are
    advisory records to check by hand, or instead of 1.1 when update_advice says more than
    update_to. A client ID from --client needs 1.3. A scan writes 1.4 with several WordPress
    datasets, --wp-cli, saved --plugin-coverage, --component or a Composer branch checked by hand. A
    rematch keeps the component scope, client ID, activation states and list details. It
    recalculates saved coverage, drops branch reviews and writes at least 1.2. The number in
    parentheses is the first format with that field.

scanner_version  (string)
    FleetRune version that collected the components. A rematch keeps it, even for an older scan.

collected_at  (string)
    When the scan ran, RFC 3339 UTC, from the local clock. Not a trusted attestation.

matched_at  (string)
    (1.2, rematch only) When the saved list was compared with advisory data, RFC 3339 UTC.

matched_by  (string)
    (1.2, rematch only) FleetRune version that made the latest comparison and wrote the inventory.

rematched  (boolean)
    (1.2, rematch only) Always true. The site was last read at collected_at.

collection_stale  (boolean)
    (1.2, rematch only) Present and true when the collection was older than --max-collection-age.
    Coverage is partial.

client  (string)
    (1.3) Client ID from --client. Absent when not given. A rematch keeps the ID.

plugin_coverage  (object)
    (1.4) Slugs with no advisory record, with --plugin-coverage and a WordPress dataset.

plugin_coverage.plugins  (array|null)
    Distinct plugin slugs, including must-use plugins. Null if the plugin list was unavailable.

plugin_coverage.themes  (array|null)
    Distinct theme slugs. Null if the theme list was unavailable.

plugin_coverage.not_listed  (object)
    Only with --releases. Slugs above also missing from the public directories.

plugin_coverage.not_listed.plugins  (array|null)
    Plugin slugs marked not_listed. Null if the plugin list was unavailable.

plugin_coverage.not_listed.themes  (array|null)
    Theme slugs marked not_listed. Null if the theme list was unavailable.

wp_cli  (object)
    (1.4) The saved activation list given to --wp-cli.

wp_cli.file  (string)
    File name without directories, or withheld for an unsafe name.

wp_cli.exported_at  (string)
    Modification time of the list in UTC. Copying can change it.

wp_cli.unmatched  (integer)
    Number of distinct names with no match.

wp_cli.warning  (string|null)
    unmatched or drop_php for a possible .php suffix. Null when all names matched.

wp_cli.stale  (boolean)
    The list was older than --max-wp-cli-age at collection.

label  (string|null)
    Your --label text (for example a site name); null when not given. For a site without a label,
    scan-all uses the name of its directory, with names above it when needed. Never read from the
    site's files.

status  (string)
    "complete", or "partial" when any check is partial or failed: lists may be missing items.

release_data  (object)
    (1.2) Present only with --releases. A rematch keeps it and every release object as collected.

release_data.generated_at  (string)
    Time of the directory fetch, RFC 3339 UTC.

release_data.age  (integer)
    Seconds from generation to scan. Negative for a future date.

release_data.stale  (boolean)
    Older than --max-release-age at scan time.

release_data.file  (string)
    File name alone, without directories.

release_data.plugins  (object)
    Plugin directory coverage.

release_data.plugins.records  (integer)
    Different plugin slugs saved.

release_data.plugins.results  (integer)
    Largest plugin total reported during the fetch.

release_data.themes  (object)
    Theme directory coverage.

release_data.themes.records  (integer)
    Different theme slugs saved.

release_data.themes.results  (integer)
    Largest theme total reported during the fetch.

wordpress  (object)
    WordPress core.

wordpress.component  (boolean)
    (1.4) True for one plugin or theme repository. Absent for a site.

wordpress.slug_source  (string)
    (1.4) How a component scan chose the slug: flag (--slug), header (Text Domain) or folder (a
    guess). Absent for a site.

wordpress.release  (object)
    (1.2) Published release comparison, only with --releases.

wordpress.release.latest  (string)
    Newest core release across all branches.

wordpress.release.branch_latest  (string)
    Newest release on the installed major.minor branch, when listed.

wordpress.release.state  (string)
    Result of the release comparison, independent of advisories.

wordpress.release.requires_wp  (string|null)
    WordPress version required by the listed release, if known.

wordpress.release.requires_php  (string|null)
    PHP version required by the listed release, if known. No PHP version is detected.

wordpress.layout  (string)
    "standard", "bedrock" or "custom" (--core-dir, --content-dir or --component).

wordpress.version  (string|null)
    Literal $wp_version from wp-includes/version.php; null when unknown. Self-reported, not proof of
    integrity.

plugins  (array|null)
    Installed plugins and must-use plugins; null when the plugins directory could not be read (never
    means "none").

plugins[].release  (object)
    (1.2) Published release comparison, only with --releases.

plugins[].release.latest  (string|null)
    Latest listed version, if known.

plugins[].release.state  (string)
    Result of the release comparison, independent of advisories.

plugins[].release.reason  (string)
    Why the source was not checked. Present only for not_checked_source.

plugins[].release.note  (string)
    Several entries with no unique main file.

plugins[].release.requires_wp  (string|null)
    WordPress version required by the listed release, if known.

plugins[].release.requires_php  (string|null)
    PHP version required by the listed release, if known. No PHP version is detected.

plugins[].slug  (string)
    Directory name, or file name without .php for single-file and must-use plugins. Not proof of a
    WordPress.org identity.

plugins[].entry_id  (string)
    Entry file relative to the plugins (or mu-plugins) directory, e.g. woocommerce/woocommerce.php.

plugins[].kind  (string)
    "standard" or "must_use".

plugins[].version  (string|null)
    Version header; null when missing or not in the version grammar.

plugins[].requires_php  (string|null)
    Requires PHP header; null when absent or not a version.

plugins[].requires_wordpress  (string|null)
    Requires at least header; null when absent or not a version.

plugins[].origin_hint  (string)
    "custom_update_source" when an Update URI header points somewhere other than WordPress.org, else
    "unknown". The URI itself is never exported.

plugins[].active  (boolean|null)
    Format 1.3 or later can give the state from --wp-cli. Must-use plugins are then active.
    Otherwise null.

themes  (array|null)
    Installed themes; null when the themes directory could not be read.

themes[].release  (object)
    (1.2) Published release comparison, only with --releases.

themes[].release.latest  (string|null)
    Latest listed version, if known.

themes[].release.state  (string)
    Result of the release comparison, independent of advisories.

themes[].release.reason  (string)
    Why the source was not checked. Present only for not_checked_source.

themes[].release.note  (string)
    Never present. Only plugin entries can have a note.

themes[].release.requires_wp  (string|null)
    WordPress version required by the listed release, if known.

themes[].release.requires_php  (string|null)
    PHP version required by the listed release, if known. No PHP version is detected.

themes[].slug  (string)
    Theme directory name; "group/theme" for a theme one level deeper.

themes[].version  (string|null)
    Version header from style.css; null when unknown.

themes[].parent  (string|null)
    Template header (parent theme slug) of a child theme; null otherwise.

themes[].requires_php  (string|null)
    Requires PHP header; null when absent or not a version.

themes[].requires_wordpress  (string|null)
    Requires at least header; null when absent or not a version.

themes[].active  (boolean|null)
    Format 1.3 or later can give the state from --wp-cli. Otherwise null.

composer  (array|null)
    Packages from composer.lock. Null unless --include-composer or --component was given and the
    file could be read.

composer[].release  (object)
    (1.2) Published release comparison, only with --releases.

composer[].release.latest  (string|null)
    Latest listed version, if known.

composer[].release.state  (string)
    Result of the release comparison, independent of advisories.

composer[].release.reason  (string)
    Why the source was not checked. Present only for not_checked_source.

composer[].release.note  (string)
    Never present. Only plugin entries can have a note.

composer[].release.requires_wp  (string|null)
    WordPress version required by the listed release, if known.

composer[].release.requires_php  (string|null)
    PHP version required by the listed release, if known. No PHP version is detected.

composer[].name  (string)
    Package name, vendor/package. May reveal private package names.

composer[].version  (string)
    Locked version, e.g. 1.2.3, v2.0.0 or dev-main.

composer[].group  (string)
    "runtime" (packages) or "development" (packages-dev).

composer_development_left_out  (boolean)
    (1.2) true when --no-composer-dev left the development packages of composer.lock out of composer
    and out of the check for vulnerabilities, whether or not there were any. A scan with the option
    needs at least 1.2.

missing_software  (integer|null)
    (1.1) How many plugins and themes composer.lock names for the live site (packages
    wpackagist-plugin/… and wpackagist-theme/… in the runtime group) that are not in plugins or
    themes. They were not compared with the advisories for plugins and themes. null when plugins,
    themes or composer.lock was not read. fleetrune-upload --remove-composer keeps the number.

advisories  (object|null)
    The first dataset that core, plugins and themes were matched against; null when --advisories
    gave none.

advisories.source  (string)
    Feed the dataset came from, e.g. "wordfence".

advisories.feed_updated_at  (string|null)
    Newest update time reported by the feed, RFC 3339 UTC; null if unknown.

advisories.fetched_at  (string)
    When the dataset was downloaded. Advisories published after this are missing.

advisories.stale  (boolean)
    true when fetched_at or feed_updated_at exceeded the age limit for this source at scan time.
    Kept even when the advisories check is partial for another reason.

advisories.records  (integer)
    Number of advisory records in the dataset.

advisories.attribution  (string)
    Copyright and licence text the source requires every report to carry.

advisories.undetermined  (array)
    Components that have advisories (and core, always) whose version is unknown or could not be
    compared: check them by hand. [] if none.

advisories.undetermined[].component_type  (string)
    "core", "plugin" or "theme".

advisories.undetermined[].slug  (string)
    Component slug; "wordpress" for core.

advisories.undetermined[].entry_id  (string|null)
    Plugin entry_id; null for core and themes.

advisories.undetermined[].details  (array)
    Advisories to check by hand, in dataset order. Since 1.2, only when there are records to check.

advisories.undetermined[].details[].advisory_id  (string)
    Advisory ID from the dataset.

advisories.undetermined[].details[].severity  (string)
    Severity in the dataset, or unknown.

advisories.undetermined[].details[].affected  (array)
    Affected ranges. A version in any one is affected.

advisories.undetermined[].details[].affected[].from  (string)
    Lower bound. Empty for no lower bound.

advisories.undetermined[].details[].affected[].from_inclusive  (boolean)
    Whether the lower bound is affected.

advisories.undetermined[].details[].affected[].to  (string)
    Upper bound. Empty for no upper bound.

advisories.undetermined[].details[].affected[].to_inclusive  (boolean)
    Whether the upper bound is affected.

advisories.undetermined[].details[].affected_versions  (array)
    Individual affected versions outside the ranges.

advisories.undetermined[].details[].incomplete  (boolean)
    True when the source names other affected versions it could not express.

advisories.undetermined[].details[].fixed_versions  (array)
    All listed fixes. Check which branch applies.

additional_advisories  (array)
    (1.4) Further WordPress datasets in command order. Absent with one or none.

additional_advisories[].source  (string)
    As for advisories.source.

additional_advisories[].feed_updated_at  (string|null)
    As for advisories.feed_updated_at.

additional_advisories[].fetched_at  (string)
    As for advisories.fetched_at.

additional_advisories[].stale  (boolean)
    As for advisories.stale.

additional_advisories[].records  (integer)
    As for advisories.records.

additional_advisories[].attribution  (string)
    As for advisories.attribution.

additional_advisories[].undetermined  (array)
    As for advisories.undetermined.

additional_advisories[].undetermined[].component_type  (string)
    As for advisories.undetermined[].component_type.

additional_advisories[].undetermined[].slug  (string)
    As for advisories.undetermined[].slug.

additional_advisories[].undetermined[].entry_id  (string|null)
    As for advisories.undetermined[].entry_id.

additional_advisories[].undetermined[].details  (array)
    As for advisories.undetermined[].details.

additional_advisories[].undetermined[].details[].advisory_id  (string)
    As for advisories.undetermined[].details[].advisory_id.

additional_advisories[].undetermined[].details[].severity  (string)
    As for advisories.undetermined[].details[].severity.

additional_advisories[].undetermined[].details[].affected  (array)
    As for advisories.undetermined[].details[].affected.

additional_advisories[].undetermined[].details[].affected[].from  (string)
    As for advisories.undetermined[].details[].affected[].from.

additional_advisories[].undetermined[].details[].affected[].from_inclusive  (boolean)
    As for advisories.undetermined[].details[].affected[].from_inclusive.

additional_advisories[].undetermined[].details[].affected[].to  (string)
    As for advisories.undetermined[].details[].affected[].to.

additional_advisories[].undetermined[].details[].affected[].to_inclusive  (boolean)
    As for advisories.undetermined[].details[].affected[].to_inclusive.

additional_advisories[].undetermined[].details[].affected_versions  (array)
    As for advisories.undetermined[].details[].affected_versions.

additional_advisories[].undetermined[].details[].incomplete  (boolean)
    As for advisories.undetermined[].details[].incomplete.

additional_advisories[].undetermined[].details[].fixed_versions  (array)
    As for advisories.undetermined[].details[].fixed_versions.

composer_advisories  (object|null)
    (1.1) The dataset that Composer packages were matched against; null when --advisories gave none:
    the packages were not checked.

composer_advisories.source  (string)
    Feed the dataset came from, e.g. "osv-packagist".

composer_advisories.feed_updated_at  (string|null)
    As for advisories.

composer_advisories.fetched_at  (string)
    As for advisories.

composer_advisories.stale  (boolean)
    As for advisories.

composer_advisories.records  (integer)
    As for advisories.

composer_advisories.attribution  (string)
    As for advisories: the credit and licence text of this source.

composer_advisories.undetermined  (array)
    Packages that have advisories but whose version has no place in Composer's version order, such
    as dev-main, or whose advisory could not be read completely: check them by hand. [] if none.

composer_advisories.undetermined[].checked_by_hand  (boolean)
    (1.4) True when the operator checked this branch by hand for this scan. Otherwise absent.

composer_advisories.undetermined[].until  (string)
    (1.4) Last day of the branch review in UTC (YYYY-MM-DD), at most 12 months after the scan.
    Absent without an expiry.

composer_advisories.undetermined[].component_type  (string)
    Always "composer".

composer_advisories.undetermined[].slug  (string)
    Package name, vendor/package.

composer_advisories.undetermined[].entry_id  (null)
    Always null.

composer_advisories.undetermined[].installed_version  (string)
    The version in composer.lock. A package that is there in two versions can have two entries.

composer_advisories.undetermined[].composer_group  (string)
    "runtime" or "development"; "runtime" when both groups have the package in this version.

composer_advisories.undetermined[].details  (array)
    Advisories to check by hand, in dataset order. Since 1.2, only when there are records to check.

composer_advisories.undetermined[].details[].advisory_id  (string)
    Advisory ID from the dataset.

composer_advisories.undetermined[].details[].severity  (string)
    Severity in the dataset, or unknown.

composer_advisories.undetermined[].details[].affected  (array)
    Affected ranges. A version in any one is affected.

composer_advisories.undetermined[].details[].affected[].from  (string)
    Lower bound. Empty for no lower bound.

composer_advisories.undetermined[].details[].affected[].from_inclusive  (boolean)
    Whether the lower bound is affected.

composer_advisories.undetermined[].details[].affected[].to  (string)
    Upper bound. Empty for no upper bound.

composer_advisories.undetermined[].details[].affected[].to_inclusive  (boolean)
    Whether the upper bound is affected.

composer_advisories.undetermined[].details[].affected_versions  (array)
    Individual affected versions outside the ranges.

composer_advisories.undetermined[].details[].incomplete  (boolean)
    True when the source names other affected versions it could not express.

composer_advisories.undetermined[].details[].fixed_versions  (array)
    All listed fixes. Check which branch applies.

known_exploited  (object|null)
    (1.1) The list of vulnerabilities known to be exploited that findings were compared with, by CVE
    number; null when --exploited was not given: nothing is known about it.

known_exploited.source  (string)
    Where the list came from, e.g. "cisa-kev".

known_exploited.released_at  (string)
    When its publisher released this edition, RFC 3339 UTC.

known_exploited.fetched_at  (string)
    When it was downloaded, RFC 3339 UTC.

known_exploited.stale  (boolean)
    true when it was fetched longer than --max-advisory-age before the scan, or released more than
    30 days before it.

known_exploited.entries  (integer)
    Number of CVE numbers on the list.

accepted_file  (boolean)
    (1.1) true when --accepted was given, whether or not an entry matched.

findings  (array|null)
    Possible known vulnerabilities, by installed version. null when no dataset was given; [] when
    none matched (which does not mean the site is secure).

findings[].component_type  (string)
    "core", "plugin" or "theme"; (1.1) also "composer".

findings[].slug  (string)
    Component slug; "wordpress" for core, vendor/package for a Composer package.

findings[].entry_id  (string|null)
    Plugin entry_id; null for anything else.

findings[].installed_version  (string)
    The version found on disk, or in composer.lock, that falls in an affected range.

findings[].advisory_id  (string)
    The source's advisory identifier.

findings[].title  (string)
    Advisory title from the dataset. Untrusted free text: escape before display.

findings[].cve  (string|null)
    CVE identifier; null when the advisory has none.

findings[].other_cves  (array)
    (1.1) Further CVE identifiers of the same vulnerability, ascending; [] when there is at most
    one.

findings[].severity  (string)
    "critical", "high", "medium", "low" or "unknown" (no rating in the dataset). The highest one
    when also_reported has entries.

findings[].cvss  (number|null)
    CVSS base score 0-10; null when the dataset has none.

findings[].severity_source  (string|null)
    (1.1) The source that severity and cvss are from when that is not source: the other dataset
    rates the same vulnerability higher. Else null. It stays when also_reported is left out, as
    fleetrune-upload --remove-composer does.

findings[].fixed_version  (string|null)
    Lowest listed fix above installed_version (for software with several maintained branches, the
    fix on the installed branch); null when no fix is listed for this version.

findings[].fixed_version_branch_dependent  (boolean)
    true when the advisory lists several fixes and fixed_version itself lies inside its affected
    ranges: it is the fix of its own branch (for WordPress core, for example 6.3.3 for 6.3.x), and
    newer branches have their own fix; see the advisory. Always false when fixed_version is null.

findings[].update_to  (string|null)
    (1.1) The version to update this component to: the highest fixed_version of its findings, when
    no advisory for the component covers that version, also none that does not match the installed
    one. Findings of the site for which nobody has a fix do not count here: they stay after the
    update. The same on each of its findings that has a fix, accepted or not. null when one covers
    that version, or may cover it, so that a later one can be needed, and on a finding without a
    fix, an informational one and one with malicious true. Another finding of a malicious package
    can have a value: do not offer it. Since 1.2, update_advice says which later one.

findings[].update_advice  (object|null)
    (1.2) The version to update this component to as the text report of the scan names it, also when
    update_to is null. The same on each of its findings that an update clears. null on a finding
    that no update clears, and when the scan does not know.

findings[].update_advice.version  (string)
    The version to update to. With state "none_known", the highest fixed_version: a later one is
    needed.

findings[].update_advice.instead_of  (string|null)
    The highest fixed_version of the component's findings when version is a later one, because an
    advisory covers it too ("6.7.2, not 6.7.1"); else null.

findings[].update_advice.state  (string)
    "clean": no advisory covers version, apart from findings without a fix that the site has
    already. "unfixed": version clears every finding that has a fix, but an advisory without a fix
    covers it too, and the data names no later version without it. "uncertain": as unfixed, but the
    data does not say of every advisory whether it covers version. "none_known": an advisory covers
    version, and every later fix in the data: look for a newer release.

findings[].source  (string)
    The source of the dataset the finding comes from.

findings[].reference  (string)
    https URL of the advisory page, or "".

findings[].confidence  (string)
    "slug_and_version", or "low" when the plugin has a custom update source and may be a different
    product with the same slug.

findings[].composer_group  (string|null)
    (1.1) For a Composer package "runtime" or "development", else null.

findings[].malicious  (boolean)
    (1.1) true when the installed package is itself malware: remove it, do not update it.

findings[].installed_as  (object|null)
    (1.1) For a Composer package, the installed plugin or theme with the package's name: probably
    the same software. Else null.

findings[].installed_as.component_type  (string)
    "plugin" or "theme".

findings[].installed_as.slug  (string)
    Its slug.

findings[].installed_as.entry_id  (null)
    Always null.

findings[].also_reported  (array)
    (1.1) For a plugin or theme, reports of the same vulnerability (a common CVE) about the Composer
    package of the same name. Since 1.4 also reports from other WordPress datasets for the same
    installed component. [] if none.

findings[].also_reported[].component_type  (string)
    "composer", or in 1.4 the same WordPress type as the finding.

findings[].also_reported[].slug  (string)
    Package name or the same WordPress slug.

findings[].also_reported[].composer_group  (string|null)
    "runtime" or "development" for a package, else null.

findings[].also_reported[].installed_version  (string)
    The installed version for that report.

findings[].also_reported[].advisory_id  (string)
    The advisory identifier in the other dataset.

findings[].also_reported[].severity  (string)
    The severity in the other dataset.

findings[].also_reported[].cvss  (number|null)
    The CVSS base score in the other dataset.

findings[].also_reported[].fixed_version  (string|null)
    The fixed version in the other dataset.

findings[].also_reported[].source  (string)
    The other dataset's source.

findings[].also_reported[].reference  (string)
    https URL of the other advisory page, or "".

findings[].known_exploited  (object|null)
    (1.1) The list's entry for one of this finding's CVE numbers. null when none is on the list,
    when the finding has no CVE number, or without --exploited: it never means "not exploited".

findings[].known_exploited.cve  (string)
    The CVE number on the list. Of several, the one with ransomware true, else the one added first.

findings[].known_exploited.date_added  (string)
    When the publisher added it to the list, YYYY-MM-DD.

findings[].known_exploited.ransomware  (boolean)
    true when the list says that ransomware campaigns use it; false when it does not know of any.

findings[].accepted  (object|null)
    (1.1) With --accepted, your entry that accepts this finding; null when it is not accepted. An
    accepted finding does not count for --fail-on.

findings[].accepted.reason  (string|null)
    The entry's reason; null when it was left out, as fleetrune-upload --remove-reasons does.
    Untrusted free text: escape before display.

findings[].accepted.expires  (string)
    Last day the entry counts, YYYY-MM-DD in UTC.

findings[].accepted.accept_exploited  (boolean)
    true when the entry says that it also covers a vulnerability known to be exploited
    (accept_exploited).

findings[].expired_acceptance  (object|null)
    (1.1) With --accepted, your entry for this finding when it had expired on the day of the scan,
    else null. The finding counts.

findings[].expired_acceptance.reason  (string|null)
    The entry's reason; null when it was left out, as fleetrune-upload --remove-reasons does.
    Untrusted free text: escape before display.

findings[].expired_acceptance.expires  (string)
    Last day the entry counted, YYYY-MM-DD in UTC.

findings[].expired_acceptance.accept_exploited  (boolean)
    As for accepted.

findings[].suspended_acceptance  (object|null)
    (1.1) With --accepted, your entry for this finding when the vulnerability is known to be
    exploited and the entry does not say accept_exploited, else null. The finding counts.

findings[].suspended_acceptance.reason  (string|null)
    The entry's reason; null when it was left out, as fleetrune-upload --remove-reasons does.
    Untrusted free text: escape before display.

findings[].suspended_acceptance.expires  (string)
    Last day the entry counts, YYYY-MM-DD in UTC.

findings[].suspended_acceptance.accept_exploited  (boolean)
    Always false.

mismatched_checksum_version  (string|null)
    (1.2) Release of a single file for another version. Otherwise null.

core_checksums  (object|null)
    (1.2) Comparison with the file given with --core-checksums. null when no comparison ran.

core_checksums.version  (string)
    Release named by the checksum file.

core_checksums.files  (integer)
    All paths in the supplied file, including those outside the read rules.

core_checksums.compared  (integer)
    Files read in full and compared, including those that differ.

core_checksums.different  (integer)
    Files that differ from the checksum in the supplied file.

core_checksums.missing  (integer)
    Listed core files that could not be found.

core_checksums.not_compared  (integer)
    Paths outside the read rules.

core_checksums.too_large  (integer)
    Files over the per-file size limit.

core_checksums.reason  (string|null)
    release_mismatch when wp-includes/version.php differs. Otherwise null.

core_checksums.different_paths  (array)
    Differing paths in natural order, relative to core.

core_checksums.missing_paths  (array)
    Missing paths in natural order, relative to core.

core_checksums.not_compared_paths  (array)
    Unexpected exclusions in wp-admin and wp-includes, in natural order.

core_checksums.too_large_paths  (array)
    Oversized paths in natural order.

core_checksums.not_read  (integer)
    Files left unread at the byte or time limit, including the first file that would exceed the site
    budget.

core_checksums.not_read_paths  (array)
    Those unread paths in natural order.

core_checksums.all_examined  (boolean)
    True if every listed core path within the read rules was compared or found missing.

core_checksums.path_set  (string)
    One SHA-256 digest of all eligible paths together. No file contents or checksums.

checks  (array)
    In order, core, plugins, themes, composer, advisories and (1.2) core_checksums.

checks[].id  (string)
    "core", "plugins", "themes", "composer", "advisories" or (1.2) "core_checksums".

checks[].status  (string)
    "ok", "partial", "skipped", "failed", or "stale" (advisories only: dataset older than its age
    limit, still used).

checks[].reason  (string|null)
    Stable reason code (see fleetrune scan --list-checks); null exactly when status is ok.

checks[].reason_detail  (string)
    Since 1.2, only for an unreadable plugins, mu-plugins or themes directory. Relative to the site
    for standard and Bedrock layouts, to the content directory for a custom layout.

checks[].skipped  (array)
    Directory entries the check refused to inspect, counted by reason; [] when none. Refused entries
    are not listed and were not checked for vulnerabilities. Their names are never exported.

checks[].skipped[].reason  (string)
    "special_file" (FIFO, socket or device), "symlink_skipped", "unreadable" or "unsafe_entry" (name
    outside the safe character set, or a directory in place of a file).

checks[].skipped[].count  (integer)
    How many entries were refused for this reason (1 or more).
```

<!-- END GENERATED -->

Exact types, lengths and patterns: [Inventory schema](../reference/inventory-schema.md).

## What can still be sensitive

The allowlist keeps secrets and personal data out, but an inventory is still
information about a client's site:

- **The component list itself.** Which plugins and versions a site runs,
  and which are vulnerable, is exactly what an attacker wants. Treat
  inventories and reports as confidential client data.
- **Plugin and theme slugs** can name a folder or a repository’s text domain. Custom plugins are
  often named after the client or a project (`acme-crm-sync`), and must-use
  plugins can reveal hosting setup.
- **Composer package names** (`--include-composer`) can name private
  repositories and internal packages (`acme/private-toolkit` in the
  fixture). That is why it is opt-in.
- **`--client`** gives the client ID in the inventory, reports, output file names
  and optional nightly sections. Use a short code if the name is private.
- **`--label`** is whatever you type; if it is a domain, the inventory now
  contains a domain.
- **Default labels of `scan-all`** are made from the path. For
  `/home/bakery/public_html` the label and the file name are `bakery-public_html`,
  so the inventory can now contain the name of a client or of a hosting account.
  Give each site a label in `--sites-file` if it should not.
- **Reasons of accepted findings** are whatever you wrote in the accepted file,
  copied word for word into every format. They can say how a site is protected.
- **`origin_hint: custom_update_source`** says the plugin is updated from
  somewhere other than WordPress.org: a hint that it is premium or custom.
- **Crafted metadata.** Names and versions are restricted to short ASCII
  grammars, but someone who controls the site's files could still encode a
  few bytes of data in a folder name or version string. An allowlist limits
  this; it cannot rule it out.
- **Advisory titles and links** in findings come from the dataset and are
  covered by its licence; see [licence and attribution](../guides/vulnerability-data.md#licence-and-attribution).

## Example scripts

These scripts run outside the scanner. Keep their inputs and the job
directory private. A [collection key](../guides/collect.md) can read
more than the scripts copy. Never put the key in a snapshot.

| Script | Reads and writes | What leaves the machine |
| --- | --- | --- |
| [Component workflow](../../examples/github-actions-component.yml) | Reads the checkout and cached datasets. Builds a pinned release. Only the fetch step gets the feed key. | Downloads the programs and data. Stores the daily cache, report summary and inventory artifact on the CI service. |
| [`snapshot-rsync.sh`](../../examples/snapshot-rsync.sh) | Lists folders and copies [whole files](../guides/scan-a-snapshot.md#what-is-copied) into a replacement local snapshot. `--composer` adds `composer.lock`. | For a remote source, rsync sends paths and copy requests over SSH. `--identity` selects the site key and disables the agent. A jump login uses its own key. A local copy needs no SSH. |
| [`snapshot-sftp.sh`](../../examples/snapshot-sftp.sh) | Lists the standard layout and replaces the local snapshot with the version file, plugin files and theme stylesheets. `--composer` adds `composer.lock`. | Sends list and read requests over SFTP. SSH uses your usual settings, keys or agent. A local source uses a local SFTP server. Neither copy script writes to the remote site. |
| [`setup-collector.sh`](../../examples/setup-collector.sh) | `keygen` writes a local key pair without a passphrase. `authorize` reads the public key and prints a restricted login line. `verify` reads the remote version file into a temporary directory. | Only `verify` connects. It uses the specified SSH key without an agent. It tests a read and asks the server to refuse a dry-run upload, a parent listing, a command, forwarding and a terminal. The private key stays local. |
| [`check-sites.sh`](../../examples/check-sites.sh) | Reads `hosting.txt` and writes snapshots. `--copy-only` writes `snapshots/.sites.txt` and stops. A normal run also takes local sites from `sites.txt`, writes `scan-list.txt` and scans with local data and optional lists. It replaces the day's JSON inventories. | Remote copies use the SSH settings of the selected copy script. `--identity` goes only to rsync. No report or API key goes to the site. |
| [`fetch-data.sh`](../../examples/fetch-data.sh) | Runs `wordfence.env` as shell code. Trust that file and keep it at mode 0600. The fetcher writes advisory, exploitation and release files in `data/`. | The script exports `WORDFENCE_API_KEY`. The fetcher sends it only to Wordfence as a bearer token in the `Authorization` header over HTTPS. The other feeds get no key. The script unsets it before fetching releases. No site data or SSH. |
| [`notify.sh`](../../examples/notify.sh) | Reads an alert on stdin and a secret URL from the environment or a private file. Discards the response and saves no report. | Posts the reason, counts, up to five component rows and an optional link to that URL. With `NOTIFY_SITES=1` it can include up to five site labels with client IDs. HTTPS is required except on loopback. No SSH or API key. `--check` sends nothing. |
| [`nightly.sh`](../../examples/nightly.sh) | Runs `check-sites.sh` and compares inventories with `reported/`. Writes a lock, comparison state, `last-run.log` and `last-report.txt`. It can write and retire separate rematches after failed copies. | Remote copies use the same SSH keys as `check-sites.sh`. The job prints alerts for cron to mail. Only `--notify` calls `notify.sh`. No feed key is needed. |
| [`upload-nightly.sh`](../../examples/upload-nightly.sh) | Marks earlier results with `.before`, runs `nightly.sh` and reads `upload-list.txt` and the current original scans. Saves the preview or result in `last-upload.txt`. | Copies can use SSH through the nightly job. Only `--send` sends [selected inventories](#what-fleetrune-upload-sends) and a bearer token to `--url`. The uploader takes the token from `--token-file` or `FLEETRUNE_CLOUD_TOKEN`. It needs no SSH key. |

## What fleetrune-upload sends

The scanner sends nothing. `fleetrune-upload`, an unreleased program on `next` for a hosted
service that is not publicly available yet, sends nothing either until you add
`--send`. Then each request holds:

- one inventory with the [fields listed above](#output-field-by-field).
  The uploader refuses component scans. It sends 1.3 and 1.4 site scans
  as 1.2. It combines the WordPress datasets into one summary with the
  oldest dates and all distinct notices. Separate dates and extra
  WordPress reports in `also_reported` stay local. Findings keep their
  source and the highest rating. It removes `client`, `wp_cli`, `plugin_coverage`,
  `checked_by_hand` and `until`. If the branch stays, the advisory check becomes
  partial again. The uploader sets
  `active` to `null` for every plugin and theme. The site label can also name a client
  or an account. The label, the Composer packages with the findings about them, and the
  reasons of accepted findings can be left out. The last two are not sent before you
  decide. The titles and links of findings come from the vulnerability data that you
  scanned with, and the marks of known exploited vulnerabilities from CISA's public list.
  The release comparison, requirements and release file name go with an inventory
  made with `--releases`. Use a neutral file name. A missing optional
  `composer.lock` is visible as `optional_not_found` even with `--remove-composer`.
  The versions to update to (`update_to`, and `update_advice` in format 1.2) hold only
  version numbers and a state, and are sent as the scanner wrote them. So is the core comparison
  of format 1.2: counts, one digest, and the paths that your checksum file lists under
  `wp-admin/`, `wp-includes/` or at the core root, for the files that differ, are missing or were
  not read. `--remove-composer` sets `composer_development_left_out` to `false` with the Composer
  check, as in a scan without `--include-composer`;
- the site id that your sites file gives for it, in the address;
- your token, and the program's name and version.

The service also sees the IP address of the connection. File names, the sites file,
other reports, the host name and the user name are not sent. To see the exact
bytes, use `--print-body`
([upload to FleetRune Cloud](../guides/upload-to-cloud.md)).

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
4. Read the reasons of accepted findings as the recipient will.
5. Keep the [source notices](../guides/vulnerability-data.md#licence-and-attribution)
   and links with the findings. In grouped reports the notices are visible
   once at the end of the same output. Include them in each separate copy.
6. Never attach snapshots: they contain whole plugin files.

## Before you give results to an AI assistant

Not a report and not an inventory, but a [brief](../guides/ai-assistant.md):
`fleetrune fleet brief` leaves out labels, paths, reasons and every component without a finding.
[How each value is treated](../reference/brief-and-answer.md#how-a-brief-is-made). The assistant's
company also gets what you type into the chat, and the assistant can read every file that your account
can, unless its sandbox prevents it ([what the company gets](../guides/ai-assistant.md#what-the-assistants-company-gets-and-what-not)).

## The same from the program

`fleetrune scan --explain` prints this policy in short form:

<!-- BEGIN GENERATED: scan --explain -->

```text {class=flow}
What 'fleetrune scan DIR' does

FleetRune parses a few small, fixed files below DIR as text and prints an
inventory. It never runs PHP or anything else, never writes to DIR, never
opens a network connection and never asks a question.

With --component, check both core paths below by type and refuse core.
List DIR only. Read the first 8 KiB of style.css and eligible *.php files
except wp-config.php. Require one Theme Name or Plugin Name. Use --slug,
then Text Domain, then the directory name for matching. Warn on the last
choice. Read composer.lock if present.

1. Which WordPress (nothing is read for this, only file types are checked)
   Standard layout: DIR/wp-includes/version.php, content in DIR/wp-content.
   Bedrock layout:  DIR/web/wp/wp-includes/version.php, content in DIR/web/app.
   Exactly one must exist. Both: the scan stops and asks for --core-dir.
   Neither: it stops; name the directories with --core-dir and --content-dir
   (relative to DIR; absolute paths and '..' are refused). Folder names alone
   never count. Without overrides, if neither exists, a fixed list of
   subdirectories is checked by type for suggestions. See --dry-run.
   No directory is listed for this. You choose the paths.

2. What is read (CORE and CONTENT are the directories chosen above)
   CORE/wp-includes/version.php      first 64 KiB; only a literal
                                     $wp_version = '...'; assignment is used
   CONTENT/plugins/*.php             first 8 KiB of each: plugin headers
   CONTENT/plugins/*/*.php           first 8 KiB of each: plugin headers
   CONTENT/mu-plugins/*.php          first 8 KiB of each: must-use plugins
   CONTENT/mu-plugins/*/*.php        first 8 KiB of each: must-use plugins in
                                     subfolders, listed only with a Plugin Name
                                     header (see below)
   CONTENT/themes/*/style.css        first 8 KiB: theme headers (one level
                                     deeper only where a theme folder has none;
                                     a folder with no style.css is not a theme)
   DIR/composer.lock                 with --include-composer or --component, up to
                                     16 MiB: package name, version, group
   The --wp-cli file                outside DIR, at most 2 MiB and 5,000 entries.
                                    Read names and statuses. Never run WP-CLI.
   The --core-checksums files       outside DIR, up to 256 files and 32 MiB in total.
                                    Each up to 2 MiB and 10,000 entries. List up to
                                    1,024 directory entries. Read checksums-*.json.
   Listed core files                only with --core-checksums, at the core root
                                    and under wp-admin/ and wp-includes/. Read
                                    whole, up to 16 MiB each (version.php 64 KiB)
                                    and 128 MiB in total. Skip vendor/.
   The --advisories files            outside DIR, streamed, up to 256 MiB
                                     each; up to eight for WordPress and one for
                                     Composer packages
   The --releases file               outside DIR, up to 32 MiB for core, plugins
                                     and themes. No site data leaves the scanner.
   The --exploited file              outside DIR, whole file up to 8 MiB: CVE
                                     numbers known to be exploited
   The --accepted file               outside DIR, whole file up to 1 MiB: the
                                     findings you accept, with reason and expiry
   Component scans can keep Text Domain as the slug. Other header fields
   kept are Version, Requires PHP, Requires at least, Template and
   whether an Update URI points away from WordPress.org. Plugin and
   theme names, descriptions, authors, URLs and licence keys are read past,
   never output. Directory listings count against a budget of 10,000
   entries. Run 'fleetrune scan DIR --dry-run' for the exact paths.
   Must-use plugins: WordPress itself loads only the files directly in
   mu-plugins/. Loaders such as Bedrock's autoloader also load one file in
   each subfolder, so a subfolder's PHP files that declare a Plugin Name are
   listed too (kind must_use, slug = the subfolder, entry = folder/file.php).
   Entries that are refused (symbolic links, special files, unsafe names,
   unreadable files) are counted per check in checks[].skipped and in the report; their names
   are hostile input and are never output.

3. Never read
   The site's wp-config.php, .env, auth.json, the database, uploads, logs, caches,
   composer.json, vendor/, Git data, other PHP files, anything outside DIR
   (except the files you name: datasets, --releases, --exploited, --accepted, --wp-cli and
   --core-checksums), and anything behind a symbolic link below DIR.
   FIFOs, sockets and devices are never opened.

4. What is output (to stdout only; scan creates no files. scan-all writes
   the same JSON into its --out directory, outside every site, and nowhere
   else)
   WordPress version and layout; each plugin's slug, entry file, kind,
   version, requirements and update-source hint; each theme's slug, version,
   parent and requirements; Composer packages when asked; dataset metadata,
   possible known vulnerabilities and components that could not be checked
   when --advisories is given; with --exploited, which findings are on that
   list, since when, and its dates; with --accepted, your reason and expiry date
   for the findings you accept. With --releases, the file name, age,
   directory counts, latest versions, requirements, the newest release
   on the installed core branch and reasons for unchecked sources.
   With --wp-cli, activation where known, file name, modification time,
   unmatched count and warning code. With --plugin-coverage, slugs with
   no advisory record. With --core-checksums, the release, counts
   and relative paths of exceptions. Expected exclusions count together.
   A component scan saves the slug source. A Composer branch review
   saves the last day if given. Warnings can name the package.
   For fleet diff, whether all eligible paths were examined and one digest
   of those paths together. Each check has a stable
   reason code. No absolute paths, hostnames, contents or secrets.
   Fields: fleetrune scan --list-data-fields

5. What FleetRune cannot know
   - Whether a plugin or theme is active from files alone. A saved
     --wp-cli list can be wrong or out of date.
   - Whether files are genuine. Only --core-checksums compares files, and
     only listed core files against the checksums you supply.
   - Whether a slug is the WordPress.org plugin of that name: premium and
     forked plugins can share slugs (flagged as low confidence when they
     declare their own update source).
   - Vulnerabilities missing from the dataset or published after it was
     fetched, and anything about the server, PHP or database.
   - Whether a vulnerability is exploited when it is not on the --exploited
     list, and whether code bundled inside plugins is vulnerable.
   - Plugins installed under a renamed folder: advisories are matched by
     folder name, so such a plugin is not matched.
   - Must-use code loaded by custom loaders beyond one subfolder level, and
     drop-ins (not followed).
   Unknown is reported as unknown (null), never as safe or absent.

6. Running it isolated
   FleetRune runs with your account's permissions. For the strongest
   guarantee scan a sanitized copy, read-only, with no network:
   see 'fleetrune help snapshots' (rsync, run as the site user, Docker with
   --read-only --network=none) and 'fleetrune help security'.
```

<!-- END GENERATED -->
