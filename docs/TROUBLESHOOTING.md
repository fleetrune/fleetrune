# Troubleshooting

Every error message FleetRune prints, what causes it, and what to do. The
messages below were produced by running each case on 15 December 2026;
paths are shortened. Search this page for the text you see.

Every error has the same shape: `fleetrune: error: <message>` (or
`fleetrune-advisories: error: ...`) followed by indented hints. Messages do
not print the exit code; `echo $?` shows it.

- **Usage errors** end with "Run 'fleetrune help ...' for usage.": the
  command line is wrong. Exit code 2. Nothing was read.
- **Other errors** have hints about the cause: the command was understood
  but could not complete. Nothing was written to stdout.

Warnings (`fleetrune: warning: ...`) go to stderr while a scan still
produces an inventory; see [Partial results](#partial-results-and-warnings).
Scan warnings name the site (`fleetrune: warning: Acme Ltd: ...`) when it
has a `--label`, and in `scan-all` always.

- [fleetrune scan: usage errors](#fleetrune-scan-usage-errors)
- [fleetrune scan: errors](#fleetrune-scan-errors)
- [Layout errors (exit 3)](#layout-errors-exit-3)
- [Advisory dataset errors](#advisory-dataset-errors)
- [Partial results and warnings](#partial-results-and-warnings)
- [fleetrune scan-all](#fleetrune-scan-all)
- [fleetrune fleet](#fleetrune-fleet)
- [fleetrune validate, schema, help, version](#fleetrune-validate-schema-help-version)
- [fleetrune-advisories](#fleetrune-advisories)
- [Surprises that are not errors](#surprises-that-are-not-errors)

## fleetrune scan: usage errors

All exit 2.

| Message | Cause | Fix |
| --- | --- | --- |
| `unknown flag --bogus (flags go after the command, e.g. fleetrune scan DIR --format=json)` | a flag before the command (`fleetrune --format=json scan ...`) | put flags after `scan` |
| `unknown command "scann"` | typo | `fleetrune help` lists commands |
| `scan needs the WordPress directory to scan: fleetrune scan DIR` | no directory | give one |
| `scan takes exactly one directory, got 2 arguments (put flag values after '=', e.g. --label="Acme Ltd")` | two directories, or `--label Acme` with a space | one directory per scan; always `--flag=value` |
| `unknown flag --bogus` | misspelled flag | `fleetrune help scan` |
| `--format must be text, json or markdown` | e.g. `--format=csv` (CSV exists only in `fleet` views) | |
| `--format needs a value (--format=VALUE)` | `--format` with nothing after `=`, or `--format json` | `--format=json` |
| `--label needs a value (--label=VALUE)` | `--label` or `--label=` | |
| `--label must be 1 to 100 printable characters (no control or invisible formatting characters)` | tab, newline, escape codes, zero-width characters, over 100 characters | plain text; quote spaces: `--label="Acme Ltd"` |
| `--fail-on needs --advisories=FILE: without a dataset there is nothing to fail on (see 'fleetrune help advisories')` | `--fail-on` alone | add `--advisories=FILE` |
| `--fail-on must be low, medium, high or critical (informational notices never count)` | e.g. `--fail-on=severe` | |
| `--max-advisory-age must be a positive duration such as 7d, 36h or 90m` | `1w`, `0`, negative, or over 3,650 days | `7d`, `36h` |
| `--core-dir must be a relative path inside the scan directory, using '/' (no leading '/', no '..', no empty or '.' parts except a lone '.')` | absolute path, `..`, `a//b`, `./a` | relative to the scan directory: `--core-dir=public/wp`; `--core-dir=.` for the root itself. Same message for `--content-dir` |
| `--content-dir="--format=json" looks like a flag; give the directory as --content-dir=PATH` | `--content-dir --format=json`: the value was forgotten, so the next flag became the value | `--content-dir=PATH`. Same for `--core-dir` |
| `--explain describes the tool and takes no directory; to see what a scan of a directory would read, use: fleetrune scan DIR --dry-run` | `fleetrune scan --explain DIR` | use `--dry-run` for a directory |
| `use one of --explain, --list-checks and --list-data-fields at a time` | two of them | one |
| `--explain cannot be combined with --format` | | `--explain` prints text only |
| `--no-color takes no value` | `--no-color=yes` | `--no-color` |

## fleetrune scan: errors

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `the scan directory does not exist` | 2 | wrong path | check the path |
| `the scan path is not a directory` | 2 | a file, e.g. a backup `.zip` | extract archives first; FleetRune does not read archives |
| `refusing to scan the filesystem root, your home directory or a directory above it` | 4 | `/`, `/System/Volumes/Data` (macOS), `~`, `/home`, `/Users`, `/root`, your own directory under `/home` or `/Users` | scan one site directory. If a site really lives in your home directory root (some shared hosts), see [below](#scanning-a-site-that-is-your-home-directory) |
| `the scan directory path is longer than the operating system accepts` | 4 | a path component over 255 bytes or a path over the OS limit; usually a pasted value or a missing quote | check the path |
| `the scan directory could not be opened (permission denied)` | 4 | your user cannot read it | run as the site's user (`sudo -u www-data fleetrune scan ...`) or scan a snapshot ([PERMISSIONS.md](PERMISSIONS.md)) |
| `the scan directory could not be opened` | 4 | other I/O error (network filesystem, removed during start) | retry; scan a local snapshot |
| `scanning is not supported on this operating system` | 4 | Windows or another OS without confined opens | use a Linux container or WSL; `fleet`, `validate` and `schema` work on any OS |
| `the inventory is larger than the 8 MiB output limit; nothing was written` | 4 | thousands of components with long names, or a huge number of findings | scan a snapshot without unrelated directories; report it if it happens on a real site |
| `could not render the report; nothing was written` / `could not write the output` | 4 | stdout closed or disk full (for example `> /full/disk/file`), or a pipe whose reader stopped early (`\| head` on a long output) | check the redirect target; in a pipeline, let the reader consume everything (`\| sed -n 1,20p` instead of `head`) |
| `internal error: the inventory failed validation (...); please report this` | 4 | a bug | please open an issue with a synthetic reproduction ([CONTRIBUTING.md](../CONTRIBUTING.md#reporting-bugs)) |

Example:

```text
$ fleetrune scan /
fleetrune: error: refusing to scan the filesystem root, your home directory or a directory above it
  FleetRune scans exactly one WordPress directory and never searches for installations,
  so it refuses directories that hold far more than a site. Pass the site directory itself,
  e.g. fleetrune scan ~/sites/example.com, or a snapshot of it (see 'fleetrune help snapshots').
```

### Scanning a site that is your home directory

The home-directory guard does not depend on `$HOME` alone: it also refuses
`/root`, the usual home parents and any directory directly below them that
you own, so changing `HOME` no longer gets round it. When a site's root
really is an account's home directory (some shared hosts), scan the
`public_html` (or equivalent) directory if WordPress is there, or a
snapshot ([RECIPES.md](RECIPES.md#scan-a-remote-site-from-a-safe-snapshot)).
Scanning that home directory as another user (one who does not own it)
also works; the scan reads only the fixed WordPress paths.

## Layout errors (exit 3)

FleetRune never searches for WordPress. It looks in exactly two places,
unless you say where core is.

**No layout found:**

```text
$ fleetrune scan testdata/sites/subdir
fleetrune: error: no supported WordPress layout found
  Looked for wp-includes/version.php in . (standard layout) and in web/wp (Bedrock).
  It must be a regular file: a symbolic link there is not followed and does not count.
  If WordPress lives in a subdirectory, say where core and wp-content are, for example:
    fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=wp-content
    fleetrune scan testdata/sites/subdir --core-dir=public/wp --content-dir=public/content
  FleetRune never searches below the directory you give; see 'fleetrune scan testdata/sites/subdir --dry-run'.
```

Causes: you pointed at the parent of the site (`/var/www` instead of
`/var/www/example.com`), WordPress is in a subdirectory, `version.php` is a
symlink, or it is a Bedrock repository before `composer install` (no
`web/wp`). Fix: point at the right directory or pass `--core-dir` (and
`--content-dir` if content is not `<core>/wp-content`). The suggested
paths in the hint are examples, not detected values.

**Two installations:**

```text
$ fleetrune scan testdata/sites/ambiguous
fleetrune: error: found two WordPress installations in this directory; pick one
    .       standard layout: wp-includes/version.php, content in wp-content
    web/wp  Bedrock layout: web/wp/wp-includes/version.php, content in web/app
  Often one of them is a leftover copy; scan the one the web server uses:
    fleetrune scan testdata/sites/ambiguous --core-dir=.
    fleetrune scan testdata/sites/ambiguous --core-dir=web/wp --content-dir=web/app
```

Fix: run one of the suggested commands. Check the web server's document
root to know which one is live.

**Override points nowhere:**

```text
$ fleetrune scan testdata/sites/standard --core-dir=web/wp
fleetrune: error: no WordPress core found: --core-dir=web/wp has no wp-includes/version.php
  --core-dir is the directory that contains wp-includes/ and wp-admin/, relative to the scan directory.
  Preview the paths a scan would read: fleetrune scan testdata/sites/standard --core-dir=web/wp --dry-run
```

## Advisory dataset errors

All exit 2: FleetRune never silently falls back to a scan without the
vulnerability check you asked for.

```text
$ fleetrune scan testdata/sites/standard --advisories=/missing/advisories.json
fleetrune: error: the advisory dataset could not be read (missing, not a regular file, or no permission)
  Check the --advisories path (ls -lL it); it must name a regular file, directly or through a symbolic link, not a directory or FIFO.
  FleetRune does not fall back to a scan without the vulnerability check.
  Fetch a fresh dataset: fleetrune-advisories fetch --source=wordfence --out=advisories.json
  Inspect a dataset with: fleetrune-advisories inspect FILE; see 'fleetrune help advisories'.
```

| Message | Cause | Fix |
| --- | --- | --- |
| `the advisory dataset could not be read (missing, not a regular file, or no permission)` | wrong path, a directory, a FIFO, a link whose target is missing | check the path; `ls -lL` it |
| `the advisory dataset path leads through more than 8 symbolic links, or they form a loop` | a chain or loop of links | point `--advisories` at the dataset itself, or at a link that leads straight to it |
| `the advisory dataset file is incomplete: it ends in the middle (an interrupted download or copy?)` | a truncated file | copy it again, or re-fetch |
| `the advisory dataset is over the size or record limit` | over 256 MiB or 500,000 records | report it if it is a real feed |
| `the advisory dataset is not a valid FleetRune dataset` | not JSON, or the wrong format (for example the raw Wordfence feed instead of a converted dataset, or a dataset from an earlier 0.1 pre-release build) | `fleetrune-advisories inspect FILE`; re-fetch, or `convert` a raw feed |
| `the advisory dataset is not a valid FleetRune dataset (record 3, field "severity")` | one record breaks the format (hand-made or third-party datasets) | fix that record. The scanner and `fleetrune-advisories inspect` both count records from 1 |
| `the advisory dataset must be outside the scan directory` | dataset inside the site tree (checked by device and inode, so another spelling or letter case is caught too) | move it, e.g. to `~/fleetrune/advisories.json`. A site must not be able to supply its own advisory data |

For a non-JSON file, `jq . FILE >/dev/null` shows where the JSON breaks.

## Partial results and warnings

A partial scan exits 1 and still writes a complete, valid inventory. Each
incomplete check gets one stderr line, which says how many entries were
not inspected and why:

```text
fleetrune: warning: Acme Ltd: plugins check is partial (symlink_skipped): one or more symbolic links were not followed. 1 plugin folder or file was not inspected (1 symbolic link). It is not listed below and was not checked for vulnerabilities. Rename or resolve it and rescan, or check it by hand.
```

The same counts are in the JSON as `checks[].skipped`
(`[{"reason":"symlink_skipped","count":1}]`). Names of refused entries are
never printed, because they are hostile input.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `symlink_skipped` | a plugin, must-use plugin or theme entry is a symlink; not followed | find it: `find DIR/wp-content/plugins DIR/wp-content/mu-plugins DIR/wp-content/themes -maxdepth 2 -type l` (adjust for Bedrock); see [RECIPES.md](RECIPES.md#sites-deployed-with-a-current-symlink) |
| `unsafe_entry` | a name outside `[A-Za-z0-9._-]` (spaces, non-ASCII, shell characters), or a folder where a file should be | `ls -b` the directory; rename, or accept that entry is not listed |
| `special_file` | a FIFO, socket or device in `plugins/` or `themes/`; never opened | `find DIR/wp-content -type p -o -type s`; remove it, or scan a snapshot |
| `unreadable` | permission denied on a file or directory | run as a user that can read it |
| `not_found` | an expected directory is missing (`themes/`, `plugins/`). A missing `composer.lock` with `--include-composer` gives composer `skipped not_found`, which is not partial | normal for some setups |
| `malformed` | metadata present but unparseable (a `style.css` that cannot be parsed, a broken `composer.lock`, `version.php` without `$wp_version`) | look at that file; often an unfinished upload |
| `unknown_version` | a `Version` header present but not a version (`Version: latest`), or core version not a single literal | check the file; core: `wp-includes/version.php` modified or obfuscated |
| `limit_reached` | over 10,000 directory entries, 5,000 components or 20,000 findings | usually a directory full of something else (backups, cache) in `plugins/`; scan a snapshot |
| `deadline_exceeded` | the scan took over 30 seconds (slow network filesystem) | scan a local snapshot |
| `undetermined` | components with advisories whose version is unknown | listed in `advisories.undetermined`; check those by hand |
| `multiple` | more than one of the above in one check | look at the JSON for details (`checks[].skipped`); the text names no entries |
| `stale_dataset` | dataset fetched, or feed last updated, longer ago than `--max-advisory-age`, or dated more than 24 hours after the scan (status `stale`, not partial; exit unaffected) | fetch a new dataset; `fleetrune-advisories inspect` says which age triggered |

### Stale and partial at the same time

With an old dataset on a site that also has an undetermined version, the
advisories check becomes `partial` with reason `multiple`. The staleness is
still reported: the stderr warning and the text report say the data is
stale, and the JSON has `advisories.stale: true`:

```console
$ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --format=json | jq -c '.advisories | {fetched_at, stale}'
{"fetched_at":"2026-12-15T00:00:00Z","stale":false}
```

(`false` here because the sample dataset was still current; its feed date
turns it stale on 21 December 2026.) Check a dataset before scanning with `fleetrune-advisories inspect`.

## fleetrune scan-all

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `scan-all needs --out=DIR, the directory the inventories are written to (outside every site)` | 2 | no `--out` | add `--out=DIR` outside every site |
| `scan-all needs at least one site directory (arguments or --sites-file=FILE); it never searches for sites` | 2 | no sites | name the sites |
| `--out is inside a site directory that would be scanned` | 2 | `--out` below one of the sites (also via a symlink or another letter case) | choose a directory outside every site |
| `--out: the output directory belongs to another user` / `can be written by group or others` | 2 | others could change or replace the inventories | use a directory under your home, or `chmod go-w` it |
| `--out: a directory above the output directory belongs to another user or can be written by group or others, ...` | 2 | another user could rename the output directory and put their own in its place | the same; a sticky directory (`/tmp`) above it is accepted |
| `--out: the output directory's parent does not exist` | 2 | only the last component of `--out` is created | create the parent first |
| `--out: the output directory is not writable` | 4 | no permission | fix the permissions or choose another `--out` |
| `--sites-file not found` / `is not a regular file` / `is larger than 1 MiB` / `has more than 5,000 lines` | 2 | | |
| `--sites-file line N: invalid characters` / `no directory after the label` / `invalid label (...)` | 2 | that line | fix it; a directory containing spaces needs a label in front of it |
| `SITE: the advisory dataset is inside this site directory` | 2 | | keep the dataset outside every site |
| `SITE: the scan directory does not exist` (or any other `scan` error), then `SITE: not scanned (see the error above)` on stdout | 4 (run continues) | that site's own scan error | run that one site with `fleetrune scan` to see all hints |
| `SITE: could not write SITE.json into the output directory` | 4 (run continues) | disk full, or `--out` changed during the run | free space; the other sites' files are complete |

A site that fails does not stop the run; the exit code is the most serious
outcome over all sites (5 > 4 > 1 > 0). An invalid dataset stops the run
before the first site (exit 2), since it would fail every site.

## fleetrune fleet

Usage errors (exit 2):

| Message | Fix |
| --- | --- |
| `unknown fleet subcommand "bogus" (use summary, find, components, findings or diff)` | |
| `fleet needs a subcommand before flags: summary, find, components, findings or diff` | `fleetrune fleet summary DIR --format=csv`, not `fleetrune fleet --format=csv summary DIR` |
| `fleet summary needs at least one inventory file or directory` | give files or a directory |
| `fleet diff takes exactly two inventory files: BEFORE.json AFTER.json` | |
| `fleet needs a subcommand: summary, find, components, findings or diff` | `fleetrune fleet` alone; the help is printed on stderr |
| `--min-severity must be informational, low, medium, high or critical` | |
| `--format must be text, markdown, csv or json` | |
| `fleet find: invalid type (use plugin, theme, composer, core or any)` | singular: `--type=plugin` |
| `fleet find: invalid slug pattern (letters, digits, . _ - / and * only)` | `*` is the only wildcard; quote it in the shell: `'woo*'` |
| `fleet find: invalid version constraint (examples: 8.2, <8.2.1, >=6.0, !=1.2.3)` | one comparison per `--version`, a version starting with a digit; quote it: `--version='<8.2.1'` (unquoted `<` is a shell redirect) |

Files that cannot be loaded are skipped with a line each, and the view is
built from the rest:

```text
fleetrune: warning: skipped wrong.json: not a valid FleetRune inventory (unknown field "format")
fleetrune: warning: skipped notjson.json: not valid JSON
fleetrune: warning: skipped nope.json: file not found
```

| Skip reason | Cause |
| --- | --- |
| `file not found` | wrong path |
| `not valid JSON` | truncated or not JSON (a text report saved as `.json`, for example) |
| `not a valid FleetRune inventory (unknown field "format")` | another JSON file in the directory (an advisory dataset, `package.json`), or an inventory from a newer FleetRune. Only a field name the schema could know is shown; `fleetrune validate FILE` gives the same answer |
| `not a valid FleetRune inventory (...)` with another reason | a rule from [SCHEMA.md](SCHEMA.md) is broken, often after hand-editing |
| `not a regular file` | a directory, FIFO, device or symlink given as a file (fleet input files are opened without following a symlink and without blocking) |
| `file could not be read` | permissions or I/O |
| `file changed while it was being opened` | the file was replaced during loading (a scan writing into the same directory) |
| `inventory is larger than the 8 MiB limit` | not produced by `fleetrune scan` |
| `too many inventory files (limit 5000)` | more than 5,000 files in one call |

A directory argument contributes its own `*.json` regular files (not
hidden, not recursive). The same file given twice is loaded twice. If
nothing loads:

```text
fleetrune: error: no inventory could be loaded; nothing to show
fleetrune: error: no inventory files found (a directory contributes its *.json files)
  Create inventories with: fleetrune scan DIR --label=NAME --format=json > NAME.json
fleetrune: error: fleet diff needs both inventories to load
```

These exit 4.

## fleetrune validate, schema, help, version

| Message | Exit | Cause |
| --- | --- | --- |
| `FILE: invalid: not a valid FleetRune inventory (unknown field "format")` | 4 | not an inventory, or from a newer FleetRune |
| `FILE: cannot read: file not found` (and the other fleet skip reasons) | 4 | |
| `FILE: invalid: not a valid FleetRune inventory (<field>: <rule>)` | 4 | a schema rule broken, e.g. `(status: must be "partial" when a check is partial or failed)` after hand-editing, or a consistency rule (`findings[0].installed_version: differs from the component's version`) |
| `schema takes one name: inventory or advisories` | 2 | |
| `unknown schema "x" (use inventory or advisories)` | 2 | |
| `help takes one command or topic` | 2 | |
| `no help for "bogus"; commands: scan, scan-all, fleet, validate, schema, version; topics: advisories, ci, exit-codes, security, snapshots` | 2 | |
| `could not write the output` | 4 | stdout closed or disk full, for any command | see [scan errors](#fleetrune-scan-errors) |
| `version takes no arguments` | 2 | |

## fleetrune-advisories

Errors print `fleetrune-advisories: error: <message>` and indented hints.

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `a command is required: fetch, convert or inspect` (after the help text, on stderr) | 2 | no command | `fleetrune-advisories --help` |
| `unknown command (use fetch, convert or inspect)` | 2 | typo | |
| `invalid arguments for fetch (unknown flag or bad value)` | 2 | unknown flag, including `--key` (the key is accepted only from the environment) | |
| `fetch takes no positional arguments` | 2 | e.g. a site path. The fetcher never reads sites | |
| `--source is required (supported: wordfence)` / `unsupported --source (supported: wordfence)` | 2 | | `--source=wordfence` |
| `--out is required` / `--in is required` | 2 | | |
| `--timeout must be between 1s and 1h` | 2 | | |
| `inspect takes exactly one dataset file` | 2 | | |
| `output path exists and is not a regular file (directory, symlink or device); refusing to replace it` | 2 | `--out` is a directory or a symlink | give a file path; remove the symlink |
| `output directory does not exist or is not writable` | 2 | | create the directory |
| `--in is not a readable regular file` | 2 | missing, a symlink, a FIFO or device | pass the real file |
| `WORDFENCE_API_KEY is not set` | 3 | | `read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY` |
| `WORDFENCE_API_KEY is not a valid key (expected printable characters without spaces)` | 3 | stray space, newline or quote when pasting | paste again |
| `the feed rejected the API key` | 3 | wrong, revoked or expired key (HTTP 401/403) | create a new key under Integrations |
| `the feed rate limit was reached` | 4 | HTTP 429; "The server asked to retry after ..." if the server said so | wait; once a day is enough |
| `the download timed out` | 4 | slow connection; default limit 5 minutes | `--timeout=15m`; check `HTTPS_PROXY` |
| `the feed redirected to another location; refused` | 4 | proxy or captive portal | fix the network path |
| `the feed server reported an error` / `the feed answered with an unexpected HTTP status` | 4 | 5xx or another status | try later |
| `network error while downloading the feed` | 4 | no connection, DNS, TLS failure, proxy | check connection, DNS, `HTTPS_PROXY`/`NO_PROXY` |
| `reading --in failed` | 4 | I/O error on the input file | |
| `interrupted; nothing was written` | 4 | Ctrl-C or SIGTERM during `fetch` or `convert` | run it again; the temporary file was removed and an existing dataset is unchanged |
| `could not write the output` | 4 | stdout closed or disk full while printing | |
| `download failed` | 4 | any other download error | retry |
| `feed exceeds size limits` | 5 | over 1 GiB decompressed, or too deep | report it: the feed has grown past FleetRune's limits |
| `feed content is not valid Wordfence feed JSON` | 5 | an HTML error page, a cut-off download, the wrong file for `convert`, or a feed format change | re-download; if it persists, the feed format may have changed (please report) |
| `the normalized dataset exceeds the scanner's limits (...)` | 5 | more than 500,000 records or 256 MiB after conversion | report it |
| `the normalized dataset failed validation: ...` "This is a bug; please report it." | 5 | a bug | report with the FleetRune version |
| `writing the output file failed; the previous dataset, if any, is unchanged` | 6 | disk full, an I/O error or permissions changed during the write (the `--out` checks happen before downloading; this is a later failure) | free space; the previous dataset is untouched |
| `FILE: cannot read the file (missing, not a regular file, or no permission)` | 2 | `inspect` | |
| `FILE: not a valid FleetRune advisory dataset: the file is incomplete ...` | 5 | `inspect` on a truncated file | copy it again or re-fetch |
| `FILE: not a valid FleetRune advisory dataset: advisory dataset invalid (record 3, field "severity")` | 5 | `inspect` on a broken dataset (records counted from 1) | |

A failed `fetch` never replaces an existing dataset at `--out`.

## Surprises that are not errors

- **"check the clocks"** next to the dataset date: the dataset's
  `fetched_at` is later than the scan time, by at most 24 hours: one of the
  clocks is wrong. Beyond 24 hours the dataset counts as stale.
- **The sample dataset is stale** from 21 December 2026, 7 days after its
  fixed `feed_updated_at`. Use `--max-advisory-age=3650d` with the samples.
- **`--include-composer` on a site without `composer.lock`** gives composer
  `skipped not_found`; the scan is not partial.
- **A symlinked plugin disappears from a snapshot.** `rsync --no-links`
  (`RSYNC_LINKS=drop`, and the command in `fleetrune help snapshots`) drops
  symlinks, so the snapshot scan says `ok` where the live site says
  `symlink_skipped`.
- **Text output is 100 columns wide** regardless of the terminal unless
  `COLUMNS` is exported (40 to 300). This applies to help pages too.
- **`fleet find SLUG` searches plugins only** (Composer packages when the
  query contains `/`). Use `--type=theme`, `--type=core` or `--type=any`
  for the others.
- **`fleet diff OLD NEW` with the files swapped** gives a warning on stderr
  ("BEFORE was scanned after AFTER"); the diff is still printed.
- **`... | head` can print "could not write the output"** and exit 4 when
  the output is larger than the pipe buffer (64 KiB on Linux) and `head`
  exits before FleetRune has written everything. That is the write-failure
  check working; use `sed -n 1,20p`, which reads to the end, or ignore exit
  4 in that pipeline.
- **A source build reports version `0.1.0-dev`** for both programs; release
  builds set the version at link time.
- **Inactive plugins have findings.** Activation is in the database, which
  FleetRune never reads.
