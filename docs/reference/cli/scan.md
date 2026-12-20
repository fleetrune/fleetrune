---
title: "fleetrune scan"
description: "Inventory one WordPress site and, with a dataset, list its possible known vulnerabilities. Every flag, with examples."
weight: 10
---

# fleetrune scan

Lists what is installed in one site and, with `--advisories`, which of it has
known vulnerabilities. Read-only and offline.

<!-- BEGIN GENERATED: help scan -->

```text {class=flow}
Usage: fleetrune scan DIR [flags]
       fleetrune scan --component DIR [--slug=NAME] [flags]
       fleetrune scan --explain | --list-checks | --list-data-fields

Lists WordPress core, plugins, must-use plugins and themes found in DIR (and
Composer packages if asked or in component mode), and matches them against a local advisory
dataset if one is given. DIR is the site directory itself: FleetRune never
searches for installations and never reads outside DIR except the datasets,
the list of exploited vulnerabilities, the accepted file, the WP-CLI list
and core checksums.

On Windows build from source and scan one site at a time on local NTFS.
Give DIR and input files without .. or reparse points (including junctions).
The scanner expands 8.3 names in those paths. Use long names below DIR, also
in --core-dir and --content-dir. Windows has no scan-all.

Text and Markdown show gaps in coverage and a work list before the details.
Count each advisory once per component. JSON keeps a finding per entry file.
The work list ranks unconfirmed advisories by severity. Check these by hand.
They count separately. Format 1.2 includes affected versions and fixes.
Stale data appears in the status line and on stderr, also in text mode.
Check the plugin's origin first when its own Update URI makes a match doubtful.

Output:
  --format=text|json|markdown   text for people (default), json for files and CI
                                (one document on stdout, nothing else), markdown
                                for tickets and maintenance reports. --format=md
                                is short for --format=markdown.
  --plugin-coverage             with --advisories, list plugin and theme slugs
                                without WordPress advisory records. Add --releases
                                to flag slugs missing from the public directory.
                                Text and Markdown show up to 10 per list. JSON
                                keeps every slug in 1.4. No effect on --fail-on.
  --all-findings                text: detail every finding. By default at most 3
                                per component, the worst first, and a line that
                                counts the rest by severity. json and markdown
                                always hold them all.
  --label=TEXT                  site name stored in the inventory (fleet views use it)
  --client=ID                   store the client ID for this site (format 1.3).
                                Use 1 to 100 letters A-Z or a-z, digits, dots,
                                underscores or hyphens. No leading dot or hyphen.
                                Case matters. The site label stays separate.
  --no-color                    no ANSI colour (also: NO_COLOR=1, TERM=dumb, or
                                output that is not a terminal)

Available releases:
  --releases=FILE               compare core and public plugins and themes offline.
                                Use releases.json from fleetrune-advisories fetch
                                --source=releases --out-dir=DIR. Keep it outside
                                every site. No API key or site data is sent.
                                Each directory needs 99% coverage. The report
                                shows the percentages. A missing slug gives
                                not_listed. The fetch may have missed it.
                                See the newest core release overall and on the
                                installed branch. Verify the origin of entries
                                marked "identity uncertain". With several
                                entries, one file named after the folder
                                (ignoring case) takes precedence. Without
                                a unique match, check each "main file unknown"
                                row before updating.
                                Updates do not count for --fail-on.
  --max-release-age=AGE         warn on old data (default 7d). The report shows
                                its age and still uses it. Dates before 2003-01-01
                                or more than 24h ahead stop the scan.

Plugin and theme activation:
  --wp-cli=FILE                 read a saved list outside every site. No final link.
                                Use wp plugin list --format=json or wp theme list
                                --format=json, or one object with plugins and themes
                                arrays. A plain list of active plugin names also works.
                                Match exact slugs. For hello.php use hello.
                                Unlisted entries stay unknown. Truncated JSON
                                errors give the line and byte column at the end.
                                A warning counts names missing from the inventory
                                and lists up to five. Must-use plugins count as
                                active. The scanner never runs WP-CLI.
                                Up to 2 MiB and 5,000 entries. Format 1.4 saves
                                the file name, modification time, unmatched count
                                and warning code. Severity and --fail-on stay the same.
  --max-wp-cli-age=AGE          mark older lists stale at scan time (default 7d).
                                Use a positive duration such as 36h or 14d.
                                Compare the file modification time and scan
                                time in whole seconds.
                                A later second counts as after the scan.
                                Copy with cp -p or rsync -t to keep it.

Core files:
  --core-checksums=FILE|DIR     compare listed core files with local MD5 checksums.
                                Keep them outside every site. Links are resolved
                                as for --advisories. Save a flat response as
                                checksums-VERSION.json or checksums-VERSION-LOCALE.json.
                                A directory uses only checksums-*.json. Each file
                                must list a core path. Skip wp-content/ and vendor/.
                                Select by release and package locale (en_US if
                                absent). No match makes the scan partial (1).
                                If version.php differs, compare the rest and
                                mark the scan partial. Check the release and locale.
                                Text and Markdown show up to 20 paths per kind.
                                JSON keeps the full lists. No download.
  --fail-on=checksums           exit 5 for a different or missing listed core file,
                                including version.php. Needs --core-checksums.
                                Combine with a severity or exploited, for example
                                --fail-on=high,exploited,checksums.

Vulnerability check:
  --advisories=FILE             dataset written by fleetrune-advisories; must be
                                outside DIR. On Unix it may be a link, such as
                                advisories.json -> advisories-2026-12-15.json; the
                                file it leads to is checked. Without this flag no
                                vulnerability check runs. Repeat for up to eight
                                WordPress datasets with distinct sources and one
                                Composer dataset (--include-composer or --component).
                                Each file has its own age. Several WordPress
                                datasets need inventory 1.4.
  --exploited=FILE              list of vulnerabilities known to be exploited, also
                                written by fleetrune-advisories (needs --advisories;
                                must be outside DIR). Findings on it are marked and
                                come first. See 'fleetrune help exploited'
  --fail-on=low|medium|high|critical|exploited
                                exit with code 5 when a finding is at or above this
                                severity (needs --advisories; informational notices,
                                which have no severity rating, never count), or with
                                'exploited' when one is known to be exploited,
                                whatever its severity (needs --exploited). Both:
                                --fail-on=high,exploited. Development packages count
                                like the others. With Wordfence data 'medium' and
                                'low' are hit on every site: see 'fleetrune help ci'
  --fail-on=incomplete          exit 6 for a partial scan, a skipped vulnerability
                                check, stale data (also the exploited list), an
                                unknown version, a requested check that did not
                                run, packages listed without Composer advisories or
                                a plugin or theme found only in composer.lock.
                                A guessed component slug counts too.
                                A missing must-use version header alone does not count.
                                Works alone or with other values, for example
                                --fail-on=high,incomplete. Exit 5 wins over 6.
  --accepted=FILE               findings you have reviewed and accepted, each with a
                                reason and an expiry date (needs --advisories). They
                                stay in every report, marked, but do not count for
                                --fail-on, unless they are known to be exploited and
                                the entry does not allow for that. Must be outside DIR; an invalid
                                file is an error. See 'fleetrune help accepted'
  --max-advisory-age=AGE        warn and mark the dataset stale when it was fetched,
                                or the feed was last updated, longer than this before
                                the scan (default 7d; e.g. 36h, 14d). A dataset dated
                                more than 24 hours after the scan counts as stale too.
                                This applies to each dataset and the --exploited list.
                                A scan in 1.2 or later refuses WordPress or Composer data fetched
                                more than 24 hours after the scan
  --advisory-age=SOURCE:AGE     set the limit for one dataset source, for example
                                local:30d. Repeat once per source. Other datasets
                                and --exploited keep --max-advisory-age.

What to read:
  --component                   scan one theme or plugin repository without core.
                                Look for Theme Name in style.css or Plugin Name in
                                one top-level PHP file. Read composer.lock if present.
                                No layout, checksum, release or WP-CLI options.
                                Writes inventory 1.4.
  --slug=NAME                   with --component, set the installed slug.
                                Otherwise use Text Domain in the header. If it
                                differs from the folder name, print both. Without
                                a usable value, warn and guess from the folder
                                name. A guess makes the scan partial (exit 1).
                                With --fail-on=incomplete it gives 6. A finding
                                that counts still gives 5.
  --composer-unversioned=PACKAGE record a dev branch checked by hand for this scan.
                                Give vendor/package@YYYY-MM-DD. The last day
                                counts in UTC, at most 12 months ahead.
                                After it the branch needs checking again.
                                Without a date the review never expires and
                                the scan warns. Repeat for other packages.
                                Needs a Composer dataset and a lockfile scan.
                                Keeps the work item and any findings (format 1.4).
                                Keep the reason in a comment above the site line.
  --include-composer            also read DIR/composer.lock (up to 16 MiB).
                                Off by default for sites. Package names can reveal
                                private code. To check them
                                for vulnerabilities, add a Composer dataset: see
                                'fleetrune help advisories'
  --include-composer=if-present as above, but a missing composer.lock is no gap.
                                An unreadable or invalid file still counts.
  --no-composer-dev             with --include-composer: leave out the development
                                packages (packages-dev), for a site deployed with
                                composer install --no-dev. The inventory says so
                                (composer_development_left_out, format 1.2)
  --core-dir=PATH               directory holding wp-includes/, relative to DIR
  --content-dir=PATH            directory holding plugins/ and themes/, relative to DIR
                                (default: wp-content next to core; web/app for Bedrock)
                                With no layout, see --dry-run for the paths
                                checked for suggestions. For an unreadable folder
                                check permissions or run as the site's user.
                                Values starting with '-' are refused (a forgotten PATH).
  --offline                     accepted for scripts that want to say so; FleetRune
                                is always offline

Explain instead of scanning (no site needed, nothing is opened):
  --dry-run                     show exactly which paths a scan of DIR would read
  --explain                     what is read, never read, output, and not knowable
  --list-checks                 the checks, their limits, statuses and reason codes
  --list-data-fields            every field of the JSON output and what it means

Examples:
  fleetrune scan ./example.com
  fleetrune scan ./example.com --advisories=$HOME/fleetrune/data/wordfence.json --fail-on=high
  fleetrune scan ./bedrock-site --include-composer --format=markdown > report.md
  fleetrune scan ./bedrock-site --include-composer \
    --advisories=$HOME/fleetrune/data/wordfence.json \
    --advisories=$HOME/fleetrune/data/osv-packagist.json \
    --exploited=$HOME/fleetrune/data/cisa-kev.json
  fleetrune scan --component . --slug=sample-theme --advisories=../wordfence.json
  fleetrune scan ./project --core-dir=public/wp --content-dir=public/content

Write output files outside DIR: scan itself writes nothing, but a shell
redirect into the site tree would. On Linux and macOS, use scan-all to
save many inventories.

Exit codes: 0 complete, 1 partial, 2 usage error or unusable input file,
3 no or ambiguous WordPress layout, 4
cannot scan, 5 finding or checksum threshold hit, 6 incomplete coverage with --fail-on=incomplete.
See 'fleetrune help exit-codes'.
```

<!-- END GENERATED -->

## Details

- **`DIR`** is the site directory itself: the one holding `wp-includes/` or, for
  Bedrock, `web/`. Exactly one directory, never the current directory
  implicitly. On [Windows](../limits-and-platforms.md#windows) give a local
  NTFS directory without links or junctions, also in its parents.
  On Linux and macOS `DIR` may itself be a symbolic link (deploy tools use `current`
  links); it is resolved once, and no link below it is followed. `/`, your home
  directory and any directory above it are refused.
- **`--client`** stores a [client ID](../../guides/scan-many-sites.md#group-sites-by-client)
  in format 1.3 or later. Use 1 to 100 ASCII letters, digits, dots, underscores or
  hyphens. No leading dot or hyphen. Client IDs are case-sensitive.
- **`--label`** takes 1 to 100 printable characters, without control or
  invisible formatting characters. Without it the label is `null`.
- **`--advisories`**: without it the vulnerability check is `skipped` with
  reason `no_dataset`. Repeat it for [up to eight WordPress sources](../matching.md#several-wordpress-datasets)
  and optionally one [Composer dataset](../../guides/check-composer-packages.md).
  The first WordPress file takes precedence for a shared CVE. Each file
  has its own age and notice. The
  Composer dataset needs `--include-composer` or `--component`. A scan with only that one is partial, because
  core, plugins and themes were not checked.
- **`--plugin-coverage`** needs `--advisories`. JSON saves every slug in `plugin_coverage`.
  It counts plugin and theme slugs without a record in any WordPress
  dataset, even for another version. Text and Markdown show up to ten names per list.
  Without release data this includes free software. Add `--releases`
  to flag slugs [missing from the public directory](../../guides/find-updates.md)
  (`not_listed`) and, separately, those with a custom update source.
  A directory snapshot can miss entries. Neither list proves a component
  is private. [Check the source](../../guides/premium-and-custom-plugins.md).
  Read saved lists with [`fleet coverage`](fleet.md#coverage). A component with no findings can have records
  for other versions.
- **`--exploited`**: marks findings that attackers are
  [known to use](../../guides/known-exploited.md). It needs `--advisories`.
- **`--fail-on`**: one severity, `exploited`, `checksums`, `incomplete` or a comma-separated
  list such as `high,exploited,checksums,incomplete`. With
  [`incomplete`](../exit-codes.md#incomplete-coverage) a gap gives 6 even
  when the inventory says `complete`. Each can occur once. `checksums`
  needs `--core-checksums` and works without advisories. With Wordfence data use `high`.
  [Why lower levels hit on every site](../matching.md#findings-without-a-fix).
- **`--accepted`**: findings you have reviewed, with a reason and an expiry date.
  It needs `--advisories`.
  [How to write the file](../../guides/accept-findings.md),
  [every rule](../accepted-file.md).
- **`--max-advisory-age`** takes a Go duration (`36h`, `90m`) or whole days
  (`14d`); it must be positive and at most 3,650 days.
  Set a different limit for one dataset with `--advisory-age=SOURCE:AGE`.
  Use the exact `source` in the file. The same duration limits apply.
  Repeat for different sources. An absent source has no effect.
  [How staleness is decided](../../guides/vulnerability-data.md#staleness).
- **`--include-composer=if-present`** makes an absent lockfile optional.
  Use `--include-composer` to count its absence as a coverage gap.
  Both use the same read rules. A refused file still fails the check.
- A scan writes [inventory](../inventory-schema.md) 1.0 by default or 1.1
  with `--accepted`, `--exploited` or a Composer dataset. It writes 1.2 with
  `--releases`, `--core-checksums` or `--no-composer-dev`, when
  `--include-composer=if-present` finds no lockfile, when the report
  lists advisories to check by hand, or instead of 1.1
  when `update_advice` says more than `update_to`. A client ID needs 1.3.
  Saved coverage, `--wp-cli`, component scans and
  [branches checked by hand](../../guides/check-composer-packages.md#check-a-branch-by-hand) need [1.4](../inventory-schema.md#what-14-adds).
  A [rematch](rematch.md) writes at least 1.2. A plain scan without data still gives 1.0.
- **`--core-dir`** and **`--content-dir`**: rules and examples are in
  [layouts](../layouts.md).

## Component repositories

Use `scan --component DIR` for a single theme or plugin. The scanner
refuses a standard or Bedrock core. It lists only the top directory and
requires one nonempty `Theme Name` in `style.css` or `Plugin Name` in
a PHP file. It checks the first 8 KiB. No header or several candidates
give exit 3. A missing or invalid version makes the scan partial.

Use the installed directory name as the slug. The scanner tries these
in order and saves the choice in `wordpress.slug_source`.

1. `flag` means you gave `--slug=NAME`.
2. `header` means the theme stylesheet or main plugin file gave a valid
   `Text Domain`. If it differs from the folder name, stderr names both.
3. `folder` means the scanner guessed from the last part of `DIR`. It
   warns and makes the scan partial (exit 1), even with no matches.
   The plugin or theme check gives `slug_guess`, or `multiple` with
   another problem. With `--fail-on=incomplete` the guess gives 6.
   A finding that counts gives 5 in either case.

Use 1 to
200 ASCII letters, digits, underscores, dots or hyphens. A dot or hyphen
cannot come first. The plugin entry ID including the slug must fit in
200 bytes. The plugin or theme name identifies the file and stays out of
the report. A translation domain can differ from the installed slug.
Set `--slug` when you know it.

```sh
fleetrune scan --component testdata/components/forms --slug=acme-forms \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

With `--plugin-coverage` the saved list covers only the type found in
the repository. [Cloud](../../guides/upload-to-cloud.md#report-formats)
has no site for component scans. Keep these reports local.

The scan reads `composer.lock` if present. Add a Composer dataset to
check its packages. To record a
[branch checked by hand](../../guides/check-composer-packages.md#check-a-branch-by-hand),
use `--composer-unversioned=vendor/package@YYYY-MM-DD` as for a site.
Use `--include-composer` to count a missing file as
a gap. Leave out `--core-dir`, `--content-dir`, `--core-checksums`,
`--releases` and `--wp-cli`. See [CI for a theme](../../guides/ci.md#theme-and-plugin-repositories).

## WP-CLI lists

`--wp-cli=FILE` reads one local file before the scan. Use a regular UTF-8
file outside every site. A final symlink is refused. The limit is 2 MiB
and 5,000 rows. One bad row refuses the file (exit 2). The scanner
never runs WP-CLI. See [how to save the lists](../../guides/scan-a-snapshot.md#plugin-and-theme-activation).

The inventory keeps the file name without directories, modification time,
unmatched count, warning code and whether the list was stale at the scan.
`--max-wp-cli-age=AGE` sets the limit (default `7d`, positive, up to 3,650
days). A list exactly that old still counts as current. Both times
are compared in whole seconds. A later second shows as “after the scan”.
There is no extra allowance for clock differences.

A warning counts names with no match in the inventory and lists up to
five. Check that the export came from this site and that the scan found
all its files. The warning leaves the exit code unchanged. If a PHP
warning or notice precedes the JSON, export again on the trusted host
with `--skip-plugins --skip-themes` and redirect stderr separately.
A name such as `hello.php` can prompt a reminder to drop `.php` when the
shorter slug matches a plugin or the site has a single-file plugin.
The scanner never changes the name for you. For truncated JSON, the line
and byte column start at 1 and point just past the last byte.
For an unexpected column, export only `--fields=name,status`.

- Give the JSON array from `wp plugin list --format=json --skip-plugins --skip-themes`
  or `wp theme list --format=json --skip-plugins --skip-themes`.
  A bare array has no type. A name
  shared by a plugin and a theme stays unknown. To distinguish them,
  give an object with a `plugins` array, a `themes` array or both.
- Each row needs `name` and `status`. Use the exact slug, including case,
  without `.php` for a single-file plugin. For a nested theme include
  the group folder. The same plugin folder can have several entry files.
  One row applies to all of them. The usual `version`, `update`,
  `update_version` and `auto_update` columns are ignored. Other columns,
  duplicate keys, repeated names in one list and unknown statuses are refused.
- `active`, `active-network`, `must-use`, `dropin` and a theme's `parent`
  count as active. Only `inactive` gives false. With a list, must-use
  plugins always count as active. Drop-ins outside the plugin directories
  are still [outside the scan](../../faq.md#are-drop-ins-such-as-object-cachephp-scanned).
  A list never adds an installation or supplies a version.
- A plain list from `wp plugin list --status=active --field=name`
  marks only the plugins named, one per line. Use JSON for an empty list.
  A missing name in either format leaves the state unknown.

```sh
fleetrune scan testdata/sites/standard --wp-cli=testdata/wp-cli.json --format=json
```

## Release data

`--releases=FILE` takes one [local snapshot](../../guides/find-updates.md)
outside every site. The limit is 32 MiB and 150,000 plugins and themes.
A broken file or less than 99% coverage in either directory stops the run
before scanning. The report shows the share of each directory saved.
A smaller gap gives no warning. A missing slug gives `not_listed`.
The fetch may have missed it. For core, the report shows the newest
release across branches and on the installed branch if listed. For an
[uncertain identity](../../guides/find-updates.md#check-the-source) it
gives a reason and skips the public comparison. Use `--max-release-age=AGE` to change the seven-day
limit independently of advisory age. Give whole days or a duration such
as `36h`. The limit must be positive and at most 3,650 days.
Old data still gives a comparison. The report gives the generation time
and age at the scan. Every format warns on stderr when the data is old.
A generation time before 2003-01-01 UTC or more than 24 hours ahead
stops the scan with exit 2.

## Core checksums

`--core-checksums=FILE` takes one local JSON object from the core checksums
API, version 1.0. [Get the file and read the result](../../guides/core-checksums.md).
Here is a flat response for one file in the standard fixture.

```json
{"checksums":{"wp-includes/version.php":"8d30332292157d028380d4e2b9cd70ab"}}
```

- Save this form as `checksums-6.7.1-en_US.json`. The `checksums-` prefix
  and `-en_US` locale suffix are optional. Use two or three lowercase
  letters for the language. Further parts start with an underscore and
  contain letters and digits. The scanner takes the version
  and optional locale from the name. A browser suffix such as ` (1)` is refused.
- A single version key can also hold the map, as in
  `{"checksums":{"6.7.1":{...}}}`, `{"6.7.1":{"checksums":{...}}}` or
  `{"6.7.1":{...}}`. The key supplies the version and may include a locale, as in `6.7.1-en_US`. Use numbers separated
  by dots, up to 64 bytes. [Release spellings](../matching.md#two-spellings-of-one-release)
  such as `6.9` and `6.9.0` compare equal.
- Each value in the map is an MD5 sum of 32 hexadecimal digits. Duplicate
  keys, extra fields, trailing data, an empty map, invalid UTF-8, unsafe paths
  and credential names stop the scan. A list without a core path the scanner
  can compare also stops it (exit 2). Other excluded entries count as
  `not_compared`. Keep inputs outside all sites. As for `--advisories`, a
  symbolic link is resolved first (up to eight links). The target is checked
  and opened without following another final link.
- `--core-checksums=DIR` reads only `checksums-*.json` directly in that
  directory. Other names are ignored, even for files with a version key.
  Name flat responses `checksums-VERSION.json` or `checksums-VERSION-LOCALE.json`.
  Two responses for the same release and locale stop the run. The scanner
  prefers an exact locale, then a file without one. A missing
  `$wp_local_package` means `en_US`.
- No matching release in the directory gives `partial no_checksums_for_version`.
  A wrong single file gives `partial version_mismatch`. An unmatched package
  locale gives `partial locale_mismatch`. Each gives exit 1.
- Only listed files in the [core path rules](../../security/data-collection.md#what-is-opened)
  are compared. The scanner compares `wp-includes/version.php` first.
  If it differs, the scan is partial and the comparison continues.
  Keep it in the list. A custom list without it has no check for a wrong
  release or locale beyond the version and locale labels.
  There is no search for extra files.
  [Limits](../limits-and-platforms.md#limits) apply to the file and to each scan.

## Examples, one per flag

The samples have fixed dates. Use the ten-year limit only for these files.

```sh
fleetrune scan testdata/sites/standard
fleetrune scan testdata/sites/standard --format=json
fleetrune scan testdata/sites/standard --format=markdown --label="Standard demo"
fleetrune scan testdata/sites/bedrock --label=shop --client=north --format=json
fleetrune scan testdata/sites/standard --no-color
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
fleetrune scan testdata/sites/bedrock --include-composer
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content
fleetrune scan testdata/sites/bedrock --offline
fleetrune scan testdata/sites/bedrock --dry-run --include-composer --advisories=testdata/advisories/sample-advisories.json
fleetrune scan --explain
fleetrune scan --list-checks
fleetrune scan --list-data-fields
```

With `--fail-on=incomplete` the lack of advisory data gives 6:

<!-- docs-check: exit 6 -->
```sh
fleetrune scan testdata/sites/bedrock --fail-on=incomplete
```

`--fail-on` (exit code 5 here: the standard fixture has two findings at
high or above):

<!-- docs-check: exit 5 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --fail-on=high > /dev/null
fleetrune: --fail-on=high: 2 possible known vulnerabilities at or above high
```

Two datasets, and the list of known exploited vulnerabilities:

<!-- docs-check: exit 5 -->
```console
$ fleetrune scan testdata/sites/bedrock --include-composer --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --advisories=testdata/advisories/sample-composer-advisories.json --exploited=testdata/advisories/sample-exploited.json --fail-on=high,exploited > /dev/null
fleetrune: --fail-on=high,exploited: 2 findings at or above high or known to be exploited
```

With `--accepted` and the same limit, the exit code is 1 until the
entries expire. After that it is 5 again.

Give the sample entries 90 days from today in a temporary copy.

```sh
accepted=$(mktemp -d)/accepted.json
jq '.accepted[].expires = (now + 90 * 86400 | strftime("%Y-%m-%d"))' examples/accepted.json > "$accepted"
```

```console
$ fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" --fail-on=high > /dev/null
fleetrune: --fail-on=high: none open at or above high; 2 accepted and not counted
```

Error and warning messages never print the exit code; the shell's `$?`
has it.

With the same sample limit, the Bedrock scan exits 0.

```sh
fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

## Look before you scan

`--dry-run` takes a directory, prints the paths a scan of it would read and
exits 0 without opening anything in it. `--explain`, `--list-checks` and
`--list-data-fields` describe the tool itself. They take no directory, cannot
be combined with each other, and accept only `--no-color` and `--offline`
alongside. Their output is on the pages
[data collection](../../security/data-collection.md) and [output](../output.md).

## Next

- [How to read a report](../../start/read-a-report.md)
- [Output formats and reason codes](../output.md)
- [`fleetrune scan-all`](scan-all.md) for more than one site
