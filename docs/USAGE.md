# Usage reference

Complete reference for `fleetrune` and `fleetrune-advisories` 0.1. Every
example runs from the root of a clone, against the synthetic fixtures in
`testdata/`. The built-in help says the same things more briefly:
`fleetrune help`, `fleetrune help <command|topic>`,
`fleetrune-advisories --help`.

Contents:

- [Commands at a glance](#commands-at-a-glance)
- [fleetrune scan](#fleetrune-scan)
- [fleetrune scan-all](#fleetrune-scan-all)
- [Layouts](#layouts)
- [Output formats and streams](#output-formats-and-streams)
- [Partial results and reason codes](#partial-results-and-reason-codes)
- [fleetrune fleet](#fleetrune-fleet)
- [fleetrune validate, schema, version, help](#fleetrune-validate-schema-version-help)
- [fleetrune-advisories](#fleetrune-advisories)
- [Environment variables](#environment-variables)
- [Exit codes](#exit-codes)
- [Argument parsing rules](#argument-parsing-rules)

## Commands at a glance

| Command | What it does | Touches |
| --- | --- | --- |
| `fleetrune scan DIR` | Inventory one site; optionally match a dataset | `DIR` (read-only), the dataset file |
| `fleetrune scan --explain` / `--list-checks` / `--list-data-fields` | Describe the tool | nothing |
| `fleetrune scan DIR --dry-run` | Show the paths a scan of `DIR` would read | nothing (not even `DIR`) |
| `fleetrune scan-all --out=OUT DIR...` | Scan several sites, save `OUT/LABEL.json` each, print a fleet summary | each `DIR` (read-only), the dataset, the sites file; writes only into `OUT` |
| `fleetrune fleet summary\|find\|components\|findings\|diff` | Questions across saved inventories | the inventory files you name |
| `fleetrune validate FILE` | Check one inventory file | that file |
| `fleetrune schema inventory\|advisories` | Print a built-in JSON Schema | nothing |
| `fleetrune version`, `fleetrune help` | Version, help pages | nothing |
| `fleetrune-advisories fetch` | Download the Wordfence feed, write a dataset | network, the `--out` file |
| `fleetrune-advisories convert` | Normalize a feed file you already have | `--in`, `--out` |
| `fleetrune-advisories inspect FILE` | Validate and summarize a dataset | that file |

`fleetrune` with no arguments prints an overview and exits 0.

## fleetrune scan

```text
fleetrune scan DIR [flags]
fleetrune scan --explain | --list-checks | --list-data-fields
```

`DIR` is the site directory itself (the one holding `wp-includes/` or, for
Bedrock, `web/`). Exactly one directory; FleetRune never searches below it
for other installations and never uses the current directory implicitly.
`DIR` may itself be a symbolic link (deploy tools use `current` links); it is
resolved once, and no link below it is followed. `/`, your home directory and
any directory above your home directory are refused.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--format=text\|json\|markdown` | `text` | Output format; see [Output formats](#output-formats-and-streams). |
| `--label=TEXT` | none (`null`) | Site name stored in the inventory and used by fleet views. 1 to 100 printable characters; no control or invisible formatting characters. Never derived from the site. |
| `--no-color` | off | No ANSI colour in text output. |
| `--all-findings` | off | Text: detail every finding. By default at most three per component, the worst first, then a line that counts the rest by severity. Markdown and JSON always hold them all. |
| `--advisories=FILE` | none | Match against this dataset. Must be outside `DIR`. Without it the vulnerability check is `skipped` with reason `no_dataset`. |
| `--fail-on=low\|medium\|high\|critical` | none | Exit 5 when a finding is at or above this severity. Needs `--advisories`. Informational notices (advisories with no severity rating, `unknown` in JSON) never count. With Wordfence data use `high`: `medium` and `low` [hit on every site](ADVISORIES.md#findings-without-a-fix). |
| `--max-advisory-age=AGE` | `7d` | The dataset is stale when its `fetched_at` **or** its `feed_updated_at` is older than this. A Go duration (`36h`, `90m`) or whole days (`14d`); must be positive, at most 3650 days. |
| `--include-composer` | off | Also read `DIR/composer.lock` (16 MiB limit). Off by default because package names can reveal private code. |
| `--core-dir=PATH` | detected | Directory holding `wp-includes/`, relative to `DIR`. A value starting with `-` is refused as a probable missing value (`--core-dir --format=json`). |
| `--content-dir=PATH` | see [Layouts](#layouts) | Directory holding `plugins/` and `themes/`, relative to `DIR`. Same `-` rule. |
| `--offline` | (always) | Accepted so scripts can say it; FleetRune has no online mode. |
| `--dry-run` | off | Print the read plan for `DIR` and exit 0. Opens nothing in `DIR`. |
| `--explain` | | What is read, never read, output and unknowable. No `DIR`. |
| `--list-checks` | | The five checks, their limits, statuses and reason codes. No `DIR`. |
| `--list-data-fields` | | Every field of the JSON output with its meaning. No `DIR`. |

`--explain`, `--list-checks` and `--list-data-fields` take no directory,
cannot be combined with each other, and accept only `--no-color` and
`--offline` alongside.

### Examples, one per flag

```sh
fleetrune scan testdata/sites/standard
fleetrune scan testdata/sites/standard --format=json
fleetrune scan testdata/sites/standard --format=markdown --label="Standard demo"
fleetrune scan testdata/sites/standard --no-color
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json
fleetrune scan testdata/sites/bedrock --include-composer
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content
fleetrune scan testdata/sites/bedrock --offline
fleetrune scan testdata/sites/bedrock --dry-run --include-composer --advisories=testdata/advisories/sample-advisories.json
fleetrune scan --explain
fleetrune scan --list-checks
fleetrune scan --list-data-fields
```

`--fail-on` (exit code 5 here: the standard fixture has three findings at
high or above):

<!-- docs-check: exit 5 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --fail-on=high > /dev/null
fleetrune: --fail-on=high: 3 possible known vulnerabilities at or above high
```

Error and warning messages never print the exit code; the shell's `$?`
has it.

`--max-advisory-age` (accepts the sample dataset for 10 years, so it is
never reported stale):

```sh
fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

## fleetrune scan-all

```text
fleetrune scan-all --out=DIR [flags] SITE_DIR...
fleetrune scan-all --out=DIR --sites-file=FILE [flags]
fleetrune scan-all --out=DIR --dry-run SITE_DIR...
```

Scans each site directory in turn, exactly like `fleetrune scan`, and saves
each inventory (the same JSON as `scan --format=json`) as `DIR/LABEL.json`.
It never searches for sites. Arguments and `--sites-file` can be combined;
the arguments come first, then the sites from the file.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--out=DIR` | required | Where the inventories go. Must be outside every site directory, compared by device and inode (another spelling, letter case or symlink of a site is refused, exit 2). Created with mode 0700 if missing; its parent must exist. It must belong to you and not be writable by group or others, and no other user may be able to rename it or a directory above it (exit 2; directories with the sticky bit, such as `/tmp`, are accepted above it). Checked on the opened directory, on Linux and macOS. Files are mode 0600, written to a temporary file and renamed. The only place the scanner writes. |
| `--sites-file=FILE` | none | One site per line: `LABEL<TAB>DIR`, `LABEL DIR` or `DIR`. `#` starts a comment; blank lines are ignored. With a tab the label may contain spaces; otherwise the label is the first word and the rest of the line is the directory, so a directory containing spaces needs a label in front of it. Relative directories are relative to the current directory. A regular file of at most 1 MiB and 5,000 lines (FIFOs and devices are refused). |
| `--advisories=FILE` | none | As for `scan`; must be outside every site. |
| `--include-composer` | off | As for `scan`. A site without `composer.lock` gets `composer: skipped not_found`, not a partial scan. |
| `--fail-on=SEVERITY` | none | Exit 5 when any site has a finding at or above it. |
| `--max-advisory-age=AGE` | `7d` | As for `scan`. |
| `--offline` | (always) | As for `scan`. |
| `--dry-run` | off | Print, per site, the layouts looked for, the paths that would be read and the output file name. Opens no site and writes nothing; `--out` is checked but not created. |

Labels and file names: a site's label is the one in the sites file, else
the directory's base name. The file name is the label reduced to
`[A-Za-z0-9._-]` (other characters become `-`; at most 100 characters; empty becomes `site`); two sites with the same file name
(compared without case) get `-2`, `-3`, and a site without its own label
takes that suffixed name as its label too. An existing file of the same name
in `--out` is replaced.

Per-site layout flags (`--core-dir`, `--content-dir`) are not available;
scan such a site with `fleetrune scan` into the same directory.

Output: one status line per site on stdout as soon as it is done
(`LABEL: STATUS, WordPress X, N plugins, N themes, N possible known
vulnerabilities -> FILE`), then `Wrote N inventories ...` and the fleet
summary (`fleetrune fleet summary` of the sites just scanned). Warnings and
errors go to stderr, each prefixed with the site's label.

Each site has its own 30-second deadline. A site that cannot be scanned is
reported and the run continues; an invalid advisory dataset stops the run
(exit 2), because it would fail every site.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/scan-all" --advisories=testdata/advisories/sample-advisories.json testdata/sites/standard testdata/sites/bedrock
```

Check the list and the file names first with `--dry-run`:

```console
$ fleetrune scan-all --dry-run --out="$HOME/fleetrune-demo/new" testdata/sites/standard testdata/sites/bedrock
Dry run for: fleetrune scan-all (2 sites)
Nothing was opened, read or written. This explains what a run would do; it is not a guarantee that
WordPress will be found in each directory.
Output directory: new (would be created with mode 0700)

Site 1 of 2: standard -> standard.json
Directory: testdata/sites/standard
[...]
```

The layout is listed as candidates, not as a result: finding out which one a
site uses means looking into the site, and a dry run does not.

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan-all --out=testdata/sites/standard/inventories testdata/sites/standard
fleetrune: error: --out is inside a site directory that would be scanned
  scan-all never writes into a site. Pick a directory outside every site, e.g. --out="$HOME/fleetrune/$(date +%F)"
```

## Layouts

FleetRune recognises two layouts by looking for one regular file. It never
guesses from folder names, never follows `include` statements in PHP and
never searches deeper.

| Layout | Detected when this file exists | Core dir | Content dir |
| --- | --- | --- | --- |
| `standard` | `DIR/wp-includes/version.php` | `.` | `wp-content` |
| `bedrock` | `DIR/web/wp/wp-includes/version.php` | `web/wp` | `web/app` |
| `custom` | you gave `--core-dir` and/or `--content-dir` | as given | as given, or the default below |

Rules:

- Exactly one of the two candidates must exist. Both: exit 3 ("found two
  WordPress installations"). Neither: exit 3 ("no supported WordPress layout
  found"). `version.php` must be a regular file; a symbolic link there does
  not count.
- With `--core-dir`, that directory must contain `wp-includes/version.php`,
  or the scan exits 3. With `--content-dir` only, the core is detected as
  above and the layout is reported as `custom`.
- Default content directory when only `--core-dir` is given: `web/app` if
  the core dir is `web/wp`, otherwise `<core-dir>/wp-content`.
- Paths are relative to `DIR`, use `/`, and may not start with `/`, contain
  `..`, or contain empty or `.` parts. A lone `.` means `DIR` itself.
- A missing or unreadable content directory is not a layout error: the
  plugins and themes checks become `failed` with `not_found` or `unreadable`
  and their lists are `null` (never "zero plugins").

### Standard

```console
$ fleetrune scan testdata/sites/standard --format=json | jq -c .wordpress
{"layout":"standard","version":"6.7.1"}
```

### Bedrock

Detected automatically. Bedrock's own `web/wp/wp-content/` (bundled themes
and plugins it does not use) is ignored, because content is `web/app`.
Composer packages are listed only with `--include-composer`:

```sh
fleetrune scan testdata/sites/bedrock --include-composer
```

If your Bedrock fork moved things, name both directories, for example
`--core-dir=public/wp --content-dir=public/app`.

### WordPress in a subdirectory

The `subdir` fixture has core in `wp/` and content in `content/` (the
"Giving WordPress its own directory" setup with a moved content directory).
Without overrides:

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/subdir
fleetrune: error: no supported WordPress layout found
  Looked for wp-includes/version.php in . (standard layout) and in web/wp (Bedrock).
  It must be a regular file: a symbolic link there is not followed and does not count.
  If WordPress lives in a subdirectory, say where core and wp-content are, for example:
    fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=wp-content
    fleetrune scan testdata/sites/subdir --core-dir=public/wp --content-dir=public/content
  FleetRune never searches below the directory you give; see 'fleetrune scan testdata/sites/subdir --dry-run'.
```

The suggested directories are generic examples. Look at the site (the
`WP_CONTENT_DIR` constant in `wp-config.php`, or simply `ls`) and pass the
real ones:

```console
$ fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content --format=json | jq -c '{wordpress, checks: [.checks[] | "\(.id)=\(.status)"]}'
{"wordpress":{"layout":"custom","version":"6.5.5"},"checks":["core=ok","plugins=ok","themes=ok","composer=skipped","advisories=skipped"]}
```

With only `--core-dir=wp`, content defaults to `wp/wp-content`, which does not
exist here, so plugins and themes are `failed not_found` and the scan exits 1:

```sh
fleetrune scan testdata/sites/subdir --core-dir=wp
```

### Two installations in one directory

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/ambiguous
fleetrune: error: found two WordPress installations in this directory; pick one
    .       standard layout: wp-includes/version.php, content in wp-content
    web/wp  Bedrock layout: web/wp/wp-includes/version.php, content in web/app
  Often one of them is a leftover copy; scan the one the web server uses:
    fleetrune scan testdata/sites/ambiguous --core-dir=.
    fleetrune scan testdata/sites/ambiguous --core-dir=web/wp --content-dir=web/app
```

```sh
fleetrune scan testdata/sites/ambiguous --core-dir=web/wp
fleetrune scan testdata/sites/ambiguous --core-dir=.
```

Passing only `--content-dir` does not resolve the ambiguity; the core must
be chosen with `--core-dir`.

### Not WordPress

A directory with `wp-includes/` and `wp-content/` folders but no
`version.php` is not WordPress to FleetRune:

<!-- docs-check: exit 3 -->
```sh
fleetrune scan testdata/sites/not-wordpress
```

## Output formats and streams

| Format | stdout | For |
| --- | --- | --- |
| `text` (default) | A report for people: status, vulnerabilities, plugins, themes, Composer, what is not covered, attribution | terminals, logs |
| `json` | Exactly one JSON document (schema 1.0, indented), nothing else | files, `jq`, CI, fleet views |
| `markdown` | A maintenance report with tables | tickets, client reports |

- `fleetrune scan` writes nothing but stdout and stderr. It creates no
  files; a shell redirect does. Write output **outside** the site directory.
  (`scan-all` is the one command that writes files, and only into `--out`.)
- On error (exit 2, 3, 4) nothing is written to stdout. If writing to stdout
  fails (full disk, a closed pipe such as `| head`), the command says
  `could not write the output` and exits 4; a truncated report is never a
  success.
- stderr carries warnings and errors, in the form `fleetrune: error:
  MESSAGE` or `fleetrune: warning: SITE: MESSAGE`, followed by indented
  hints. SITE is the `--label`, else the directory's base name (never a full
  path). For `json` and `markdown`, a warning is printed for each check that
  is `partial`, `failed` or `stale`, even when stderr is not a terminal, so
  CI logs show them. A partial check's warning says how many entries were
  refused and why.
- When stderr is a terminal, a "scanning DIR (read-only, offline)..." line is
  printed first, and for `json`/`markdown` a one-line summary at the end.
- Colour is used only for `text`, only when stdout is a terminal, and never
  when `--no-color`, `NO_COLOR` (non-empty) or `TERM=dumb` is set. The
  environment can switch colour off, never on.
- Text width is `COLUMNS` when it is a number from 40 to 300, else 100. It
  applies to reports, fleet views and every help page (`help`, `--explain`,
  `--list-checks`). FleetRune does not ask the terminal for its size, and
  most shells do not export `COLUMNS`, so `export COLUMNS` if you want the
  output to fit a narrow or wide window. Prose is re-wrapped at word
  boundaries; a value such as `8 KiB` is never split; command examples are
  never broken (they may run past the width). Table cells are never cut:
  a cell wider than its column continues on the next line, and names and
  versions give up width last. The fleet summary leaves out optional
  columns (PLUGINS, THEMES, SCANNED) and says so when the width is too
  small.
- Text and Markdown strip control and bidirectional-override characters from
  every string that came from the site or the dataset. JSON escapes them.
- The scan JSON must stay below 8 MiB; a larger inventory is not printed
  (exit 4).

## Partial results and reason codes

Every inventory has five checks, always in this order: `core`, `plugins`,
`themes`, `composer`, `advisories`. Each has a status and a reason.

| Status | Meaning | Makes the inventory `partial`? |
| --- | --- | --- |
| `ok` | Finished. Reason is `null`. | no |
| `partial` | Finished, but something eligible was skipped, limited or could not be compared. The list may be incomplete. | yes |
| `failed` | No usable result. The list is `null`, never `[]`. | yes |
| `skipped` | Not requested (`composer` without `--include-composer`, `advisories` without `--advisories`). | no |
| `stale` | `advisories` only: the dataset was fetched, or the feed last updated, longer ago than `--max-advisory-age`. It was still used. | no |

The inventory `status` is `partial` exactly when some check is `partial` or
`failed`, and then the exit code is 1 (or 5 if `--fail-on` was hit). A
partial inventory is a valid, usable document: the observations in it are
real, the lists may just be missing items.

When the advisories check is both stale and partial, the status is
`partial` and the reason `multiple`. Staleness is not lost: the report and
the stderr warning still say the data is stale, and the JSON has
`advisories.stale: true` whatever the check status.

Each check also has a `skipped` array: how many entries it refused, by
reason (`special_file`, `symlink_skipped`, `unreadable`, `unsafe_entry`), for example
`[{"reason": "unsafe_entry", "count": 2}]`; `[]` when nothing was refused.
The names of refused entries are never output.

| Reason | Meaning | Typical cause | What to do |
| --- | --- | --- | --- |
| `not_enabled` | Optional check not requested | `composer` without `--include-composer` | Nothing, or add the flag |
| `no_dataset` | No vulnerability check was run | `advisories` without `--advisories` | Fetch a dataset and pass it |
| `stale_dataset` | Dataset older than the allowed age, or dated more than 24 hours after the scan | No fetch for over 7 days, a feed that stopped updating, or a wrong clock | `fleetrune-advisories fetch`; `fleetrune-advisories inspect` says which rule applies |
| `not_found` | An expected file or directory is missing | Wrong `--content-dir`; `version.php` missing in a given core dir; no `composer.lock` with `--include-composer` (then the composer check is `skipped`, not `failed`) | Check the layout with `--dry-run` |
| `unreadable` | Permission denied or I/O error | Scanning as a user who cannot read some plugin folders | Run as the site's user, or scan a snapshot ([PERMISSIONS.md](PERMISSIONS.md)) |
| `symlink_skipped` | A symbolic link was refused | A plugin, theme or `mu-plugins` file that is a symlink (shared plugins, deploy tools) | Scan the link target as its own site, or replace the link in a snapshot; see [RECIPES.md](RECIPES.md#sites-deployed-with-a-current-symlink) |
| `unsafe_entry` | A name is not allowed, or a folder stands where a file should be (or the reverse) | Plugin folders with spaces or shell characters | Rename or remove the entry; FleetRune only accepts `[A-Za-z0-9._-]` names |
| `special_file` | A FIFO, socket or device among the plugins or themes; never opened | Left by a program running in that directory; not part of WordPress | Remove it, or scan a snapshot |
| `limit_reached` | A size, count or time limit was hit | Over 10,000 directory entries, 5,000 components, 20,000 findings, `composer.lock` over 16 MiB, `version.php` over 64 KiB | Look for clutter in `plugins/`; limits cannot be raised |
| `malformed` | Metadata present but not parseable | `version.php` without `$wp_version`; broken `composer.lock`; a `style.css` that cannot be parsed | Inspect the named component by hand |
| `unknown_version` | A version is missing or outside the grammar | No `Version:` header; a version with spaces or escape codes; a computed `$wp_version` | Check the component's real version by hand |
| `undetermined` | `advisories` only: some versions could not be compared | Unknown version of a component that has advisories; unknown core version; plugins or themes list unavailable | Check each "could not be checked" component by hand |
| `deadline_exceeded` | The 30-second deadline was hit | Very slow or network storage | Scan a local snapshot |
| `multiple` | More than one of the above | Any combination | Read the report; check each component it names |

The hostile fixture shows several at once:

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan testdata/sites/hostile --format=json > /dev/null
fleetrune: warning: core check is partial (unknown_version): one or more versions are missing or not in a recognised format.
fleetrune: warning: plugins check is partial (multiple): more than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions. 2 plugin folders or files were not inspected (2 with names outside the safe character set, or folders in place of files). They are not listed below and were not checked for vulnerabilities. Rename or resolve them and rescan, or check them by hand.
fleetrune: warning: themes check is partial (malformed): metadata was present but could not be parsed.
```

(With `--label`, each warning names the site: `fleetrune: warning: Acme
Ltd: ...`. `scan-all` always names it, by label or directory base name.)

Themes: a folder with a `style.css` is a theme even without a `Theme Name`
header (WordPress lists it as broken; FleetRune lists it). A folder with no
`style.css` at either level is not a theme and produces no record.

`fleetrune scan --list-checks` prints the checks, their limits and every
reason code.

## fleetrune fleet

```text
fleetrune fleet COMMAND FILES-OR-DIRS... [flags]
```

Works on saved inventories (`fleetrune scan --format=json`), never on sites.

- A directory argument stands for the `*.json` files directly in it: sorted,
  regular files only (symbolic links are not followed), hidden files skipped,
  no subdirectories. File arguments are used as given.
- Every file is strictly validated as an inventory (unknown fields,
  duplicate keys, broken grammars and files over 8 MiB are refused). Files
  that fail are listed on stderr as `fleetrune: warning: skipped FILE:
  REASON` and the exit code becomes 1. Files are opened without following
  symlinks and without blocking (a FIFO is refused at once). At most 5,000
  files per command.
- A site's name is its `label`, else the file name without `.json`, with
  control and invisible characters removed and runs of spaces collapsed
  (at most 100 characters). Duplicate names get ` (2)`, ` (3)`. Keep one inventory per site in a directory (date
  the directories), or `summary` will count the same site twice.
- The summary's `file` field (JSON and CSV) is the path as you gave it,
  or only the file name when you gave an absolute path, so a shared CSV
  does not reveal your home directory.

| Command | Flags | Shows |
| --- | --- | --- |
| `summary FILES...` | | One row per site: WordPress, counts, findings by severity, status, scan date and age, dataset age; top vulnerable components; WordPress versions |
| `find SLUG-OR-GLOB FILES...` | `--type=plugin\|theme\|composer\|core\|any` (default `plugin`, or `composer` when the query contains `/`), `--version=CONSTRAINT` | Which sites have a component, at which version, with findings |
| `components FILES...` | `--drift` | Every plugin and theme with the versions in use; `--drift` keeps those with more than one version |
| `findings FILES...` | `--min-severity=informational\|low\|medium\|high\|critical`, `--fail-on=low\|medium\|high\|critical` | Every finding, grouped by advisory, worst first; informational notices last; exit 5 when `--fail-on` is hit |
| `diff BEFORE.json AFTER.json` | | Updated, added and removed components, resolved and new findings |

`fleet` with no subcommand prints its help on stderr and exits 2;
`fleet --help` prints it on stdout and exits 0.

Informational notices (advisories with no severity rating) are never
counted as vulnerabilities: the summary and findings totals leave them out
and say how many there are, `TOP VULNERABLE COMPONENTS` skips them, and
`--fail-on` ignores them. The CSV summary has an `informational` column.

Attribution: every text and Markdown view that shows findings ends with the
advisory source's attribution (each distinct text once). JSON output has it
in an `attribution` array. In CSV, `findings` and `diff` have it in their
last column, `attribution`: the full text on the first row it covers, empty
on the others, once per distinct text. Every CSV view that shows or counts
findings also prints it on stderr as `fleetrune: note: attribution required
by the advisory data source ...`. Keep it in copies you pass on
([ADVISORIES.md](ADVISORIES.md#licence-and-attribution)).

Status words: the summary shows `complete` or `partial` (the inventory
status), with a line explaining `partial`.

Common flags: `--format=text|markdown|csv|json` (default `text`) and
`--no-color`. Flags may come before or after the file arguments, but the
subcommand must come first.

`find` details:

- The pattern may contain `*`, which matches any run of characters
  including `/` (for Composer names like `wpackagist-plugin/*`). Matching is
  ASCII case-insensitive. Allowed characters: letters, digits, `. _ - / *`.
- `--type=core` matches WordPress core (slug `wordpress`).
- `--version` takes `<`, `<=`, `>`, `>=`, `=`, `==` or `!=` followed by a
  version; no operator means `=` (`--version=8.2` is exactly 8.2). The
  version must start with a digit (or `v` and a digit) and have no empty
  parts; anything else (`~8.2`, `8..2`, `-1`) is a usage error, exit 2.
  Quote it in the shell (`--version='<6.0.2'`).
- The version filter uses display ordering (numeric parts as numbers,
  `dev < alpha < beta < RC < release < pl`), not the advisory matcher.
  Components whose version is unknown are always shown, with a note, because
  they cannot be excluded.
- A site whose list for the asked type is not available is reported, for
  example "2 sites could not answer because their plugin list is missing:
  bakery, clinic."

```sh
fleetrune fleet summary testdata/inventories
fleetrune fleet summary testdata/inventories --format=csv
fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2'
fleetrune fleet find 'woo*' testdata/inventories
fleetrune fleet find wordpress testdata/inventories --type=core --version='<6.7'
fleetrune fleet components testdata/inventories --drift
fleetrune fleet findings testdata/inventories --min-severity=high
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json --format=markdown
```

<!-- docs-check: exit 5 -->
```console
$ fleetrune fleet findings testdata/inventories --fail-on=critical > /dev/null
fleetrune: --fail-on=critical: 3 findings at or above critical
```

Text and Markdown views, and the text and Markdown report of `scan`, list
names in natural order: `plugin-2` before `plugin-10`, `shop-9` before
`shop-10`. JSON and CSV keep byte order ([SCHEMA.md](SCHEMA.md#sorting)), so
scripts and diffs are not affected.

`diff` notes when the two inventories used different advisory data (then
some finding changes come from the data, not the site). It warns on stderr
when the labels differ (probably two different sites) and when BEFORE was
scanned after AFTER (arguments swapped); the diff is still printed.

CSV output has a header row and one record per line. A cell that starts
with `=`, `+`, `-`, `@`, a tab or a carriage return (after optional spaces)
gets a leading `'` so spreadsheet programs do not run it as a formula
(`TestCSVInjection` in `internal/fleet`).

## fleetrune validate, schema, version, help

```console
$ fleetrune validate testdata/inventories/clinic.json
testdata/inventories/clinic.json: valid FleetRune inventory (schema 1.0, partial, scanned 2026-12-13 10:00 UTC)
```

It takes any number of files and directories (a directory stands for the
`*.json` files directly in it, as in the `fleet` views) and prints one line
per file: valid files on stdout, invalid ones as errors on stderr. Exit 0
only when every file is valid.

```console
$ fleetrune validate testdata/inventories
testdata/inventories/acme-shop.json: valid FleetRune inventory (schema 1.0, complete, scanned 2026-12-15 09:00 UTC)
[...]
```

`validate` applies strict JSON decoding (no unknown or duplicate keys), every
limit and grammar of the schema, and the cross-field rules (status matches
the checks; findings present exactly when advisories are). Exit 0 valid,
4 at least one invalid, 2 usage. Absolute paths are shown by base name only.
`--no-color` is accepted for symmetry; the output is never coloured.

<!-- docs-check: exit 4 -->
```console
$ fleetrune validate testdata/advisories/sample-advisories.json
fleetrune: error: testdata/advisories/sample-advisories.json: invalid: not a valid FleetRune inventory (unknown field "format")
```

Besides the schema, `validate` checks that the document is consistent:
every finding's installed version is the version of the component it names,
every undetermined component exists, each check appears once, and the
`skipped` counts are positive and not repeated. The error names the JSON
path (`findings[0].installed_version: differs from the component's
version`).

```sh
fleetrune schema inventory > "$HOME/fleetrune-inventory-v1.json"
fleetrune schema advisories
fleetrune version
fleetrune help exit-codes
```

`fleetrune schema` prints the JSON Schemas (draft 2020-12) compiled into the
binary; they are the files in `schemas/`. Help topics: `advisories`,
`exit-codes`, `security`, `snapshots`, `ci`; commands: `scan`, `scan-all`,
`fleet`, `validate`, `schema`, `version`. `fleetrune --version`, `-v` and
`version` are the same, and print the same version as
`fleetrune-advisories --version` (`0.1.0-dev` for a source build).

## fleetrune-advisories

The only FleetRune program with network code. It takes no website path and
sends the feed provider nothing but the API key and the request.

```text
fleetrune-advisories fetch   --source=wordfence --out=FILE [--timeout=5m]
fleetrune-advisories convert --source=wordfence --in=FEED.json --out=FILE
fleetrune-advisories inspect FILE [--max-age=7d]
fleetrune-advisories --version | --help
```

| Flag | Applies to | Meaning |
| --- | --- | --- |
| `--source=wordfence` | fetch, convert | Required. The only source in 0.1. |
| `--out=FILE` | fetch, convert | Required. Written atomically (temporary file, then rename) with mode 0600. An existing directory, symlink or device at that path is refused; the parent directory must exist. Checked before any download. |
| `--in=FILE` | convert | A Wordfence v3 production feed file. Opened without following a symlink and without blocking; a FIFO or device is refused. Its modification time becomes the dataset's `fetched_at` (never later than now). |
| `--timeout=DURATION` | fetch | Overall download limit, 1s to 1h, default `5m`. The response is limited to 1 GiB after decompression. |
| `--max-age=AGE` | inspect | Staleness threshold, as `--max-advisory-age` for `scan`: default `7d`. |

There is deliberately no flag for the API key and no flag or variable to
change the feed URL (a configurable endpoint would be a way to send your key
elsewhere).

<!-- docs-check: skip (needs a real Wordfence API key and network access) -->
```sh
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste the key, press Enter; not shown, not in history
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/advisories.json" --timeout=15m
unset WORDFENCE_API_KEY
```

```sh
fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-advisories.json"
fleetrune-advisories inspect "$HOME/fleetrune-advisories.json"
fleetrune-advisories --version
```

`fetch` and `convert` print what they wrote to stdout
(`Wrote FILE: N records from M advisories ...`); progress and errors go to
stderr as `fleetrune-advisories: error: MESSAGE` with indented hints.
`inspect` prints a `Status:` line: `current`, or `STALE` with the rule that
applies (fetched too long ago, the feed not updated for too long, or both),
using the same rule as `scan`; it accepts `--max-age` before or after the
file. `fleetrune-advisories` with no arguments prints its usage to stderr and
exits 2. Ctrl-C or SIGTERM during `fetch` or `convert` stops cleanly ("interrupted;
nothing was written", exit 4): the temporary file is removed and an existing
dataset is left as it was.

## Environment variables

| Variable | Read by | Effect |
| --- | --- | --- |
| `NO_COLOR` | `fleetrune` | Any non-empty value turns colour off ([no-color.org](https://no-color.org)). |
| `TERM` | `fleetrune` | `dumb` turns colour off. |
| `COLUMNS` | `fleetrune` | Text width for reports, help tables and fleet views, if 40 to 300; otherwise 100. |
| `HOME` | `fleetrune scan`, `scan-all` | Your home directory, and every directory above it, is refused as a scan directory (compared by device and inode). Without relying on `HOME`, `/root`, the usual home parents (`/home`, `/Users`, `/var/home`, `/usr/home`) and any directory directly below them owned by you are refused too, so unsetting or changing `HOME` does not get round it. |
| `WORDFENCE_API_KEY` | `fleetrune-advisories fetch` | The API key. Required for `fetch`; printable ASCII without spaces, up to 1024 characters. Never printed. `convert` and `inspect` ignore it. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower-case forms) | `fleetrune-advisories fetch` | Standard Go proxy settings for the download. |

Nothing else configures FleetRune: no config file, no other variables. No
variable can widen what the scanner reads or raise a limit. Variables of
the Go runtime (`GODEBUG`, `GOMAXPROCS`, `GOGC`, `GOMEMLIMIT`, `GOTRACEBACK`)
are honoured by every Go program, these included; they change performance
and diagnostics, not what is read or written (`TestEnvironmentIgnored` in
`tests/security`).

## Exit codes

`fleetrune scan`:

| Code | Meaning | stdout |
| --- | --- | --- |
| 0 | Complete for every selected check (findings do not change this without `--fail-on`). Also: `--dry-run`, `--explain`, `--list-*`. | report |
| 1 | Partial: some check is `partial` or `failed`. | report |
| 2 | Invalid usage; `DIR` missing or not a directory; bad `--core-dir`/`--content-dir`/`--label`; dataset inside `DIR`; dataset unreadable, invalid or over limits. | empty |
| 3 | No supported layout, or two found and none chosen, or `--core-dir` without `wp-includes/version.php`. | empty |
| 4 | Cannot scan: `/`, home or above; `DIR` cannot be opened or its path is longer than the OS accepts; unsupported OS; output over 8 MiB; writing to stdout failed; internal error. | empty (or truncated, for a write failure) |
| 5 | `--fail-on` hit. Wins over 1. | report |

`fleetrune scan-all`: the codes above for the whole run, the most serious
winning: 5 (`--fail-on` hit on any site), then 4 (a site could not be
scanned or written, or stdout failed), then 1 (a partial scan), then 0.
2 for usage errors, `--out` inside a site, and an invalid dataset.

`fleetrune fleet`: 0 all inputs loaded; 1 some files skipped; 2 usage
(including no subcommand); 4 nothing could be loaded, or writing to stdout
failed; 5 `findings --fail-on` hit (wins over 1).

`fleetrune validate`: 0 valid; 2 usage; 4 invalid.
`fleetrune schema`, `help`, `version`: 0, or 2 for usage errors, or 4 when
writing to stdout fails.

`fleetrune-advisories`:

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 2 | Invalid usage (also no command), or an input or output path that cannot be used (missing or read-only directory, a FIFO for `--in`) |
| 3 | API key missing, malformed or rejected |
| 4 | Network or feed server error, including rate limiting (HTTP 429) and timeouts; interrupted by Ctrl-C or SIGTERM; writing to stdout failed |
| 5 | Invalid or oversized feed or dataset |
| 6 | Writing the dataset to disk failed (full disk, I/O error); the previous dataset, if any, is unchanged |

A pipeline that should fail only on findings and accept partial scans:

<!-- docs-check: skip (fragment: "..." stands for your scan arguments) -->
```sh
code=0; fleetrune scan ... || code=$?; [ "$code" -eq 1 ] && code=0; exit "$code"
```

## Argument parsing rules

- Flags go after the command: `fleetrune scan DIR --format=json`, not
  `fleetrune --format=json scan DIR`. For `fleet`, after the subcommand.
- Flags may come before or after positional arguments. After a literal `--`,
  everything is positional (for a directory whose name starts with `-`).
- `--flag=value` and `--flag value` both work; `-flag` works too. Use `=` when
  a value contains spaces: `--label="Acme Ltd"`.
- Boolean flags take no value (`--no-color`, not `--no-color=yes`).
- Unknown flags and bad values are errors (exit 2). Error messages name the
  flag but never echo its value, in case it was a pasted secret.
- `fleetrune-advisories` uses Go's standard flag parsing (only `inspect`
  also accepts flags after its file), and its error for a bad flag is
  generic ("invalid arguments for fetch (unknown flag or bad value)").
