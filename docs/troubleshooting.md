---
title: "Troubleshooting"
description: "FleetRune's error messages with their cause, exit code and fix. Search this page for the text you see."
weight: 60
---

# Troubleshooting

FleetRune's error messages, what causes them, and what to do. Search this page for a part of
the text you see. `...` stands for text that depends on your files. Automatic tests compare the
messages with the programs.

Every error has the same shape: `fleetrune: error: <message>` (or
`fleetrune-advisories: error: ...`) followed by indented hints. Messages do
not print the exit code; `echo $?` shows it.

- **Usage errors** end with "Run 'fleetrune help ...' for usage.": the
  command line is wrong. Exit code 2. Some commands check their input files before reporting it.
- **Other errors** have hints about the cause: the command was understood
  but could not complete. Check for partial output before using it.

Warnings (`fleetrune: warning: ...`) go to stderr while the command still
produces a result. The text report of `scan` says the same in the report
itself instead; see [partial results](#partial-results-and-warnings).
Scan warnings name the site (`fleetrune: warning: Acme Ltd: ...`) when it
has a `--label`, and in `scan-all` always.

## fleetrune scan: usage errors

All exit 2.

| Message | Cause | Fix |
| --- | --- | --- |
| `unknown flag --bogus (flags go after the command, e.g. fleetrune scan DIR --format=json)` | a flag before the command (`fleetrune --format=json scan ...`) | put flags after `scan` |
| `unknown command "scann"` | typo | `fleetrune help` lists commands |
| `scan needs the WordPress directory to scan: fleetrune scan DIR` | no directory | give one |
| `scan takes exactly one directory, got 2 arguments (put flag values after '=', e.g. --label="Acme Ltd")` | two directories, or a value with a space and no quotes (`--label Acme Ltd`) | one directory per scan; quote the value: `--label="Acme Ltd"` |
| `the scan directory must not be empty` | an empty argument, often an unset variable (`fleetrune scan "$DIR"`) | set the variable |
| `unknown flag --bogus` | misspelled flag | `fleetrune help scan` |
| `--format must be text, json or markdown` | e.g. `--format=csv` (CSV exists only in `fleet` views) | |
| `--format needs a value (--format=VALUE)` | `--format` as the last word, or with nothing after `=` | `--format=json` |
| `--label needs a value (--label=VALUE)` | `--label` as the last word, or `--label=` | `--label="Acme Ltd"` |
| `--label must be 1 to 100 printable characters (no control or invisible formatting characters)` | tab, newline, escape codes, zero-width characters, over 100 characters | plain text; quote spaces: `--label="Acme Ltd"` |
| `--fail-on needs --advisories=FILE: without a dataset there is nothing to fail on (see 'fleetrune help advisories')` | a severity without data | add `--advisories=FILE` |
| `--fail-on must be low, medium, high or critical (informational notices never count), exploited or checksums, such as high,exploited,checksums; scan, scan-all and fleet findings also take incomplete` | e.g. `--fail-on=severe` | |
| `--max-advisory-age must be a positive duration such as 7d, 36h or 90m` | `1w`, `0`, negative, or over 3,650 days | `7d`, `36h` |
| `--core-dir must be a relative path inside the scan directory, using '/' (no leading '/', no '..', no empty or '.' parts except a lone '.')` | absolute path, `..`, `a//b`, `./a` | relative to the scan directory: `--core-dir=public/wp`; `--core-dir=.` for the root itself. Same message for `--content-dir` |
| `--content-dir="--format=json" looks like a flag; give the directory as --content-dir=PATH` | `--content-dir --format=json`: the value was forgotten, so the next flag became the value | `--content-dir=PATH`. Same for `--core-dir` |
| `--explain describes the tool and takes no directory; to see what a scan of a directory would read, use: fleetrune scan DIR --dry-run` | `fleetrune scan --explain DIR` | use `--dry-run` for a directory |
| `use one of --explain, --list-checks and --list-data-fields at a time` | two of them | one |
| `--explain cannot be combined with --format` | | `--explain` prints text only |
| `--plugin-coverage needs --advisories` | no WordPress dataset | give `--advisories=FILE` for WordPress. Use `--format=json` to save coverage with `scan` |
| `--no-composer-dev needs --include-composer` | the scan would skip the lockfile | add `--include-composer` |
| `--fail-on with checksums needs --core-checksums` | no comparison requested | supply a [checksum file](#core-checksum-errors) or directory |
| `give --wp-cli once, with both lists in one file` | separate exports given twice | combine the lists in one [WP-CLI file](#wp-cli-lists) |
| `--max-wp-cli-age must be a positive duration such as 7d, 36h or 90m` | invalid age for a [WP-CLI list](#wp-cli-lists) | use `7d` or `36h` |
| `--max-release-age must be a positive duration` | invalid [release data](#release-data) age | use a duration such as `7d` or `36h` |
| `--no-color takes no value` | `--no-color=yes` | `--no-color` |

## fleetrune scan: errors

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `the scan directory does not exist` | 2 | wrong path | check the path after the message. An absolute path shows only its last name |
| `the scan path is not a directory` | 2 | a file, e.g. a backup `.zip` | extract archives first; FleetRune does not read archives |
| `refusing to scan the filesystem root, your home directory or a directory above it` | 4 | `/`, `/System/Volumes/Data` (macOS), `~`, `/home`, `/Users`, `/root`, your own directory under `/home` or `/Users` | scan one site directory. If a site really lives in your home directory root (some shared hosts), see [below](#scanning-a-site-that-is-your-home-directory) |
| `the scan directory path is longer than the operating system accepts` | 4 | a path component over 255 bytes or a path over the OS limit; usually a pasted value or a missing quote | check the path |
| `the scan directory could not be opened (permission denied)` | 4 | your user cannot read it | run as the site's user (`sudo -u www-data fleetrune scan ...`) or scan a snapshot ([Permissions](security/permissions.md)) |
| `the scan directory could not be opened` | 4 | a Windows reparse point in the path or another I/O error | retry; scan a local snapshot |
| `scanning is not supported on this operating system` | 4 | OS without confined opens | use a Linux container or WSL |
| `the scan directory is not a safe local NTFS path` | 4 | refused root, drive or name, or the scanner could not check the long path on the handle | give the site itself on local NTFS without `..`. Check [Windows path limits](reference/limits-and-platforms.md#windows) and [permissions](security/permissions.md) |
| `scan-all cannot check the owner and permissions of --out on Windows` | 4 | `scan-all` is unavailable, including previews | use `scan` once per site and save stdout outside every site |
| `the inventory is larger than the 8 MiB output limit; nothing was written` | 4 | thousands of components with long names, or a huge number of findings | scan a snapshot without unrelated directories; report it if it happens on a real site |
| `could not render the report; nothing was written` / `could not write the output` | 4 | stdout closed or disk full (for example `> /full/disk/file`), or a pipe whose reader stopped early (`\| head` on a long output) | check the redirect target; in a pipeline, let the reader consume everything (`\| sed -n 1,20p` instead of `head`) |
| `internal error: the inventory failed validation (...); please report this` | 4 | a bug | please open an issue with a synthetic reproduction ([CONTRIBUTING.md](../CONTRIBUTING.md#reporting-bugs)) |

Example:

<!-- docs-check: exit 4 -->
```console
$ fleetrune scan /
fleetrune: error: refusing to scan the filesystem root, your home directory or a directory above it
  FleetRune scans exactly one WordPress directory and never searches for installations,
  so it refuses directories that hold far more than a site. Pass the site directory itself,
  e.g. fleetrune scan ~/sites/example.com, or a snapshot of it (see 'fleetrune help snapshots').
```

### Scanning a site that is your home directory

The home-directory guard does not depend on `$HOME` alone: it also refuses
`/root`, the usual home parents and any directory directly below them that
you own, so changing `HOME` does not get round it. When a site's root
really is an account's home directory (some shared hosts), scan the
`public_html` (or equivalent) directory if WordPress is there, or a
snapshot ([Scan a snapshot](guides/scan-a-snapshot.md)).
Scanning that home directory as another user (one who does not own it)
also works; the scan reads only the fixed WordPress paths.

## Component slugs

For `using Text Domain ... as the slug`, compare both names in the note
with the installed folder. For `the component slug is a guess from the
folder name`, no usable `Text Domain` was found. Check the first 8 KiB
of the theme stylesheet or main plugin file. Give `--slug=NAME` to set
the installed slug. A guess gives 6 with `--fail-on=incomplete` even
if no advisory matched.

For `needs a usable plugin or theme slug` (exit 2), check the
[slug rules](reference/cli/scan.md#component-repositories). For a plugin
count the slash and file name in the 200 bytes of the entry ID.

In the [component workflow](guides/ci.md#theme-and-plugin-repositories),
set `COMPONENT_SLUG` to override the header. For “Set FLEETRUNE_REF
to the full SHA” or “Choose a FleetRune commit with Text Domain support”,
use a reviewed 40-character commit SHA with `wordpress.slug_source`.
For “Not checked”, check the fetch log, key and daily cache. If the
job names data older than `MAX_DATA_AGE`, renew the named dataset.

## Layout errors (exit 3)

In a theme or plugin repository, `scan .` looks for a site.
Use [`scan --component .`](reference/cli/scan.md#component-repositories) on `next`.
If that also gives 3, check for one name header in the first 8 KiB
of `style.css` or a top-level PHP file. Give the component directory
itself. Check `--slug` against the installed folder.

FleetRune recognises two layouts automatically. If neither matches, it
can suggest flags for [common subdirectories](reference/layouts.md).
Check the paths before trying them.

**No layout found:**

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/subdir
fleetrune: error: no supported WordPress layout found
  Found core and possible content directories. Check the paths and try:
    fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content
```

Causes: you pointed at the parent of the site (`/var/www` instead of
`/var/www/example.com`), WordPress is in a subdirectory, `version.php` is a
symlink, or it is a Bedrock repository before `composer install` (no
`web/wp`). Fix: point at the right directory or pass `--core-dir` (and
`--content-dir` if content is not `<core>/wp-content`). The suggested
paths in the hint are examples, not detected values.

**Two installations:**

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

Fix: run one of the suggested commands. Check the web server's document
root to know which one is live.

**Override points nowhere:**

<!-- docs-check: exit 3 -->
```console
$ fleetrune scan testdata/sites/standard --core-dir=web/wp
fleetrune: error: no WordPress core found: --core-dir=web/wp has no wp-includes/version.php
  --core-dir is the directory that contains wp-includes/ and wp-admin/, relative to the scan directory.
  Preview the paths a scan would read: fleetrune scan testdata/sites/standard --core-dir=web/wp --dry-run
```

## Release data

- **No Updates section.** Give `--releases=FILE` to the scan. Use it once
  for the whole fleet. An old inventory needs a fresh scan.
- **Exit 2.** Check that the release file is outside every site and run
  `fleetrune-advisories inspect FILE`. Give release data with `--releases=FILE`.
  Use `--advisories` for vulnerability data. Both programs refuse a release
  file dated before 2003-01-01 UTC or more than 24 hours ahead.
- **Exit 3 with `fleet updates --since` or `ALERT_ON=updates`.** The
  release file was already too old at scan time. Look for "not counted"
  beside the site name. A new update from fresh data still gives 5.
- **Older than the allowed age.** The scan still compares versions.
  Fetch again and scan again. Check the generation time shown in Updates.
- **Identity uncertain.** Check the path and the publisher before updating.
  Single files, extra plugin entries, grouped themes and child themes can
  share a public slug. See [check the source](guides/find-updates.md#check-the-source).
- **Main file unknown.** Check which entry belongs to the public plugin.
  A header in a comment in `uninstall.php` can give an extra line.
- **Core listed even after a branch update.** Check `branch_latest` in
  `fleet updates`. If it matches the installed version, only a newer major
  remains. If the branch is missing, check the release file.
- **Coverage below 100%.** A fresh file can have gaps. Run
  `fleetrune-advisories inspect FILE` for counts and examples of why rows
  were skipped. Older files may lack examples. A missing slug gives
  `not_listed`. Check the publisher for updates. A malformed version or
  a listed entry without a usable release can give `not_comparable`.
- **Fetch exits 5.** More than 10% invalid rows on a page or less than 99%
  of either directory stops the fetch. Keep the old file and try later.
- **Old file after a fetch.** Check the fetch exit code. The directories
  can change during paging. Progress goes to stderr every 25 pages.
  After a timeout, check the connection or try `--timeout=45m`.
  `--source=all` does not refresh releases. Check both clocks for future dates.
- **Release could not be checked.** Ask the publisher of a custom or premium
  component. A slug may have been closed or never listed. Check for renamed
  folders. See [Find updates](guides/find-updates.md).

## WP-CLI lists

- **Exit 2 with `--wp-cli`.** Give one regular file outside all sites.
  Check the [size and row limits](reference/cli/scan.md#wp-cli-lists).
  Keep warnings out of stdout. If a custom column or a repeated key
  causes trouble, export only `--fields=name,status --format=json`.
  Combine lists in one object. Do not concatenate two arrays.
- **All names matched.** Each name on the saved list matched a plugin
  or theme. The list can still be old or incomplete.
- **Names did not match a plugin or theme.** Read up to five names on
  stderr. Check the site, spelling and date of the export.
- **Over the age limit.** Export the activation list again with the snapshot. Check
  the file modification time and the clocks. By default the scan flags
  lists older than seven days. A rematch keeps that result.
- **No saved coverage.** Scan with `--plugin-coverage` and a WordPress
  dataset. An earlier inventory cannot tell which slugs had no record.
- **Truncated JSON.** The line and byte column mark the end of the
  file. Save the full export again and check that the copy finished.
- **No match for `hello.php`.** Use the slug `hello` in the list. For a
  single-file plugin, drop `.php`. The warning leaves the state unknown.
- **No matches with `--inactive`.** Check `active` in the inventory.
  A list of active names leaves the others unknown. Check the folder
  spelling and case. Give separate `plugins` and `themes` arrays for
  shared names. Scan again to refresh old states.

## Core checksum errors

- Exit 2 with `--core-checksums` means the file could not be used. Keep inputs
  outside every site. Check the named file. It must list at least one core
  path the scanner compares. In a directory only `checksums-*.json` is read. Rename a browser
  copy such as `checksums-6.7.1 (1).json` to `checksums-6.7.1.json` after
  checking its version. A link must resolve outside every site.
  Check the [input format](reference/cli/scan.md#core-checksums) and limits.
- For `too many checksum files`, keep only the releases and locales you need
  in the named directory. The limit is 256 files across the whole run.
- If MD5 is disabled, the supplied checksums cannot be compared in that
  environment. The scan stops before it opens the site.
- With `version_mismatch` or `no_checksums_for_version` get the file for the
  installed release. With `locale_mismatch` check the package language. A
  missing `$wp_local_package` means `en_US`. With `unknown_version` check
  `wp-includes/version.php`. Each leaves the comparison undone and the scan
  partial (exit 1).
- `release_mismatch` means `version.php` differs. Check it against a clean
  copy and verify the release and locale. Other files are still checked. The scan is partial.
  The difference gives 5 with `--fail-on=checksums`.
- `too_large` counts files over the per-file size limit. If a smaller file
  would exceed the 128 MiB total, it and the rest count as `not_read`.
  The same count includes files left at the deadline. Check these files by
  hand. Limits make the scan partial.
- Text and Markdown show up to 20 paths of each kind. For all the paths,
  read the `core_checksums` lists in the JSON inventory.
- If most files are missing, check whether you scanned a reduced snapshot.
  If a file differs from the checksum in the supplied file, check the locale and compare
  with a clean copy. [What the counts mean](guides/core-checksums.md#read-the-result).

## Advisory dataset errors

All exit 2: FleetRune never silently falls back to a scan without the
vulnerability check you asked for.

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=/missing/wordfence.json
fleetrune: error: the advisory dataset could not be read (missing, not a regular file, or no permission): wordfence.json
  Check the --advisories path (ls -lL it); it must name a regular file, directly or through a symbolic link, not a directory or FIFO.
  FleetRune does not fall back to a scan without the vulnerability check.
  Fetch a fresh dataset: fleetrune-advisories fetch --source=wordfence --out-dir=DIR (it writes DIR/wordfence.json)
  Inspect a dataset with: fleetrune-advisories inspect FILE; see 'fleetrune help advisories'.
```

The hint fetches one file, `advisories.json`, into the current folder: the name of 0.1. The guides
and scripts use the [data folder](guides/vulnerability-data.md#fetch-the-data) with three files. There
the same fix is:

<!-- docs-check: skip (needs a real Wordfence API key and network) -->
```sh
fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
```

and the scan takes `--advisories="$HOME/fleetrune/data/wordfence.json"`.

| Message | Cause | Fix |
| --- | --- | --- |
| `the advisory dataset could not be read (missing, not a regular file, or no permission)` | wrong path, a directory, a FIFO, a link whose target is missing | check the path; `ls -lL` it |
| `the advisory dataset path leads through more than 8 symbolic links, or they form a loop` | a chain or loop of links | point `--advisories` at the dataset itself, or at a link that leads straight to it |
| `the advisory dataset file is incomplete: it ends in the middle (an interrupted download or copy?)` | a truncated file | copy it again, or re-fetch |
| `the advisory dataset is over the size or record limit` | over 256 MiB or 500,000 records | report it if it is a real feed |
| `the advisory dataset is not a valid FleetRune dataset` | not JSON, or the wrong format (for example the raw Wordfence feed instead of a converted dataset, or a dataset from an earlier 0.1 pre-release build) | `fleetrune-advisories inspect FILE`; re-fetch, or `convert` a raw feed |
| `the advisory dataset is not a valid FleetRune dataset (record 3, field "severity")` | one record breaks the format (hand-made or third-party datasets) | fix that record. The scanner and `fleetrune-advisories inspect` both count records from 1 |
| `the advisory dataset must be outside the scan directory` | dataset inside the site tree (checked by device and inode, so another spelling or letter case is caught too) | move it, e.g. to `~/fleetrune/data`. A site must not be able to supply its own advisory data |

For a non-JSON file, `jq . FILE >/dev/null` shows where the JSON breaks.

## fleetrune accept

| Message | Exit | What to do |
| --- | --- | --- |
| `accept takes flags only` / `use --list with --file only` | 2 | For a list use `fleetrune accept --list --file=accepted.json`. Leave out the edit flags |
| `give --file with the path of the accepted file` / `--file needs a simple name ending in .json` / `use paths without a leading ~` | 2 | Use a path such as `"$HOME/fleetrune/accepted.json"` in an existing directory |
| `give --advisory with the advisory ID` / `no finding in the inventory matches that advisory and component` | 2 | Copy `advisory_id` from the saved finding. A CVE number alone may only give a hint |
| `give --type and --slug together` / `give --type and --slug or use --from-report` / `the advisory affects several components in the inventory` | 2 | Give the exact pair, such as `--type=core --slug=wordpress`. A report can supply it if there is only one match |
| `give --site or --all-sites` / `use one of --site and --all-sites` / `--site differs from the label in the inventory` | 2 | Check the site label. Use `--all-sites` only for a decision that applies everywhere |
| `give a reason on one line` / `--by needs a name on one line` / `--expires is before today in UTC` | 2 | Give a reason of up to 500 characters including the review credit. The last day is today through 12 months ahead in UTC, written `YYYY-MM-DD` |
| `leave out --reason, --expires and --by with --remove` / `no entry matches that advisory, component and site` | 2 | List the entries first. Match the advisory, component and scope. Even an expired entry can overlap a new one. Remove the old entry before renewing |
| `could not check for known exploitation` | note | The edit can still succeed. Use `--from-report` with a current scan made with `--exploited`. For a direct addition give both the advisory dataset and the exploited list. Check the advisory ID, type, slug and CVE |
| `use --exploited and --advisories only when adding without --from-report` | 2 | For a saved report use the data at scan time. Leave the data flags out with `--remove` and `--list` |
| `give --advisories=FILE once per dataset, at most twice` | 2 | Give one WordPress dataset, one Composer dataset or both. Check that the paths are set |
| `this finding is known to be exploited` | 2 | The accepted file is unchanged. Review the finding before using [`--accept-exploited`](guides/accept-findings.md#known-exploited-vulnerabilities). Leave the flag out with `--remove` |
| `--from-report: ...` | 4 | Run `fleetrune validate FILE` on the one inventory you gave |
| `could not save the accepted file: ...` | 4 | Check [directory permissions](reference/cli/scan-all.md#the-output-directory), space and the 1 MiB file limit. Keep the file outside sites. Use a regular file and a path without links |
| `could not lock the output directory for editing` / `the file changed during the edit` | 4 | Wait for the other edit to finish. List the decisions again before retrying |
| `editing an accepted file needs Linux or macOS` | 4 | On Windows use the [jq recipe](guides/accept-findings.md#start-with-jq) |

For a bad entry see [accepted file errors](#accepted-file-errors). An
invalid list gives 2 during an edit and 4 with `--list`.

## Accepted file errors

All exit 2, and nothing is scanned. Entries are numbered from 1. To check the file
alone: `fleetrune validate accepted.json` (exit 4 when it is invalid).

```sh
bad=$(mktemp)
jq '.accepted[1].expires = "2099-12-31"' examples/accepted.json > "$bad"
```

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$bad"
fleetrune: error: the accepted file is invalid: entry 2 (plugin acme-premium): expires: is more than 12 months ahead; today the latest date is 2027-12-16
  FleetRune does not fall back to a scan without it. Its format: fleetrune help accepted
```

| Message | Cause | Fix |
| --- | --- | --- |
| `--accepted needs --advisories=FILE: ...` | `--accepted` alone | add the dataset: without one there are no findings |
| `the accepted file was not found` / `is not a regular file` / `could not be read` | wrong path, a directory or no permission | check the path |
| `the accepted file must be outside the scan directory`; in `scan-all` `SITE: the accepted file is inside this site directory` | the file is in a site, also through a link or another spelling | move it, e.g. to `~/fleetrune/accepted.json`. In CI, [copy it out of the checkout](guides/ci.md#accept-a-finding-you-have-reviewed) |
| `the accepted file is not valid JSON: there is more text after the end of the document (line 9)` | two documents in one file, or a bracket too many | put all entries into one `accepted` list |
| `entry 3: reason: must be 1 to 500 characters on one line, not blank, ...` | no reason written yet, or only characters that cannot be seen | say why |
| `entry 2 (...) is limited to the label acme, which more than one site has (...)` | two lines of `--sites-file` have that label | give each site its own |
| `the accepted file is not valid JSON (line 12)` | often a comma after the last entry, or a comment | fix that line |
| `this is not an accepted file: format must be "fleetrune-accepted"` | another JSON file, or a list for `accepted-gate.jq` | [the format](reference/accepted-file.md) |
| `entry 3: reason: missing required field` | `advisory_id`, `component_type`, `slug`, `reason` and `expires` are all required | add it |
| `entry 3: unknown field "cve"` | a field the format does not have; a hint says what to write instead | |
| `entries 1 and 4 are for the same advisory and component (...) and can apply to the same site` | a duplicate, or one entry with `labels` and one without | keep one, or give both different `labels` |

### Errors about two datasets and the exploited list

All stop the scan with exit code 2.

| Message | Cause | Fix |
| --- | --- | --- |
| `an --advisories dataset covers Composer packages, but the scan does not read them` | the Composer dataset without `--include-composer` | add the flag |
| `two --advisories datasets cover the same components (...)` | the same kind of dataset twice | `fleetrune-advisories inspect FILE` says what each covers |
| `--exploited needs --advisories=FILE: ...` | the list alone | add a dataset: the list only marks findings |
| `--fail-on with exploited needs --exploited=FILE: ...` | no list | add it |
| `the list of known exploited vulnerabilities was not found` | wrong path | check the path |
| `the --exploited file is CISA's own file, which has to be converted first` | the downloaded JSON given directly | `fleetrune-advisories convert --source=cisa-kev` |
| `the --exploited file is an advisory dataset, ...` / `the advisory dataset is not a valid FleetRune dataset (header field "format")` | the two files are swapped | datasets go to `--advisories`, the list to `--exploited` |

### An accepted finding still counts

A finding that you accepted still fails the job? Look for a warning on stderr:

| Warning | Meaning |
| --- | --- |
| `1 finding counts again, as its acceptance has expired: ...` | review the finding and set a new date |
| `an accepted finding is known to be exploited, so it counts: ...` | it is on the list given with `--exploited`. Fix it, or [accept it knowing that](guides/known-exploited.md#accepted-findings) |
| `accepted file: matched nothing: entry 2 (...; use advisory_id ... instead of the CVE number)` | the entry names the CVE; copy the ID from the warning |
| `accepted file: matched nothing: entry 2 (...)` | no such finding: `advisory_id`, `component_type` and `slug` must be exactly those of the finding; or it is fixed |
| `entry 1 (...) covers 2 installed components: ...` | they have the same type and slug, so one entry accepts the finding for all of them; check that the reason is true for each |
| `accepted file: entries were used for site labels made by scan-all and not given by you: shop` | [such a label](reference/cli/scan-all.md#labels-and-file-names) can belong to another site when the list changes; write it into `--sites-file` |
| `entry 2 (...) not used: limited to site labels, and this scan has no --label` | add `--label`, or remove `labels` from the entry |
| `entry 2 (...) not used: for a finding of this site, but limited to other site labels` | the label is spelled differently, also in upper and lower case |

## Partial results and warnings

If `dev-main` makes every scan partial, check the locked commit against
the listed advisories. On `next`, record [one package checked by hand](guides/check-composer-packages.md#check-a-branch-by-hand)
with `--composer-unversioned=vendor/package`. “Checked by hand” still
leaves the branch in `undetermined`. Keep the reason in a `#` comment
above the site line. An incomplete advisory
or another unchecked package still counts.

A partial scan normally exits 1 and still writes a valid inventory. The
report lists partial and failed checks under `PARTIAL SCAN`. With
[`--fail-on=incomplete`](reference/exit-codes.md#incomplete-coverage), a
partial scan is one of the gaps that give 6. Exit 5 still wins.
With `--format=json` or `--format=markdown`, and in `scan-all`, each such check
gets one line on stderr, which says how many entries were not inspected and why:

```sh
demo=$(mktemp -d)
cp -R testdata/sites/bedrock "$demo/shop"
ln -s "$demo/shared" "$demo/shop/web/app/plugins/cache"
```

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan "$demo/shop" --label=shop --format=json > /dev/null
fleetrune: warning: shop: plugins check is partial (symlink_skipped): one or more symbolic links were not followed. 1 plugin folder or file was not inspected (1 symbolic link). It is not listed below and was not checked for vulnerabilities. Rename or resolve it and rescan, or check it by hand.
```

The same counts are in the JSON as `checks[].skipped`
(`[{"reason":"symlink_skipped","count":1}]`). Names of refused entries are
never printed, because they are hostile input.

On Windows, `symlink_skipped` can mean a junction or a file with a data
deduplication tag. An offline file gives `special_file`. Scan a local
NTFS copy without [mapped folders or deduplication](security/isolation.md#windows).

What each reason means, its usual cause and what to do is in one table:
[reason codes](reference/output.md#partial-results-and-reason-codes). The reasons are
`not_enabled`, `no_dataset`, `stale_dataset`, `not_found`, `unreadable`,
`symlink_skipped`, `unsafe_entry`, `special_file`, `limit_reached`, `malformed`,
`unknown_version`, `undetermined`, `deadline_exceeded` and `multiple`.

If a check or an incomplete coverage alert names `wp-content/themes` or another unreadable directory,
run the scan as the site's user. Check read and search permissions on
the directory and search permissions on its parents. With a custom layout
look under your content directory. Individual refused names stay private.

When a standard site has neither `wp-content/plugins` nor `wp-content/themes`, wp-content is
probably somewhere else: `wp-config.php` can move it with `WP_CONTENT_DIR`. FleetRune never
reads `wp-config.php`, so it cannot follow; the report and a warning say so:

```sh
cp -R testdata/sites/standard/wp-includes "$demo/"
```

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan "$demo" --format=json > /dev/null
[...]
fleetrune: warning: wp-content was not found next to wp-includes. If wp-config.php moves it (WP_CONTENT_DIR), scan again with --content-dir=PATH, the directory that holds plugins/ and themes/, relative to the scan directory. FleetRune does not read wp-config.php.
```

Look up the directory in `wp-config.php` yourself and scan with `--content-dir=PATH`
(in a sites file, after the directory and a tab).

An old dataset on a site that also has an undetermined version gives `partial`
with reason `multiple`. The status line, stderr and the JSON still say the data
is stale. Run the suggested fetch on the machine that gets the data.
Check the output directory and scan again. The example below gives
`false` because it uses a long limit for the fixed sample dates.

```console
$ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json | jq -c '.advisories | {fetched_at, stale}'
{"fetched_at":"2026-12-15T00:00:00Z","stale":false}
```

Check a dataset before scanning with `fleetrune-advisories inspect FILE`.

### Exit 6 or a complete scan with gaps

A complete inventory can have no vulnerability check, stale data or a
plugin without a version. Read **Coverage**. A severity alone can pass
in the last two cases. [Add `incomplete`](guides/ci.md#require-complete-coverage)
to stop on gaps. If a finding also counts, expect 5 and read stderr.

- **Data not used**. Give the local dataset for core, plugins and themes.
  Add the Composer dataset when listing packages.
- **Stale**. Check both dates and the clocks, refresh the data and scan
  again. Check the exploited list too if you supplied one.
- **Unknown version**. Check the release with the supplier. A missing
  version can be absent from `undetermined` when no advisory matched the slug.
  A missing Version header on a must-use plugin alone does not give 6.
  A partial vulnerability check still counts.
- **Composer skipped**. Check the scan root for `composer.lock`. If you
  scan a mixed fleet, use `--include-composer=if-present`. A missing
  lockfile is then optional. A refused file still needs attention.
- **Named in composer.lock but not found on disk**. Check the deployment,
  folder name and content directory. The plugin or theme was not compared
  with the WordPress dataset. Scan the deployed copy again.
- **Core comparison incomplete**. Check the installed release and locale
  against the [checksum file](guides/core-checksums.md).

With `FAIL_ON_INCOMPLETE=1`, nightly reports when a gap appears or goes
away. “Not checked tonight” means there is no new inventory for that
site. Check the list and the copy and scan results in `last-run.log`.
Skipped entries have counts only. A change of folder with the same
reason and count in the same check gives no coverage alert.
Check `last-run.log` if the coverage step failed. Stale data, failed
copies and failed scans still give a warning each night.

### A paid plugin has no finding

Check the installed folder name, edition and version against the
publisher's notice. Try `scan --plugin-coverage` with
`--advisories` in text or Markdown. Omitting `--advisories` or asking for JSON gives
a usage error for this option. With only a Composer dataset there is
no plugin count. See [Premium and custom plugins](guides/premium-and-custom-plugins.md)
for a separate local check.

### My own advisory has a star

A custom update source gives low confidence even for a
[local notice](guides/premium-and-custom-plugins.md#why-a-local-finding-says-low-confidence).
Check the installed edition and version. The star leaves severity unchanged.

## fleetrune report

| Message | Exit | What to do |
| --- | --- | --- |
| `report needs the inventory file of one site` / `report shows exactly one inventory, got N arguments` | 2 | Give one JSON file. For several files use `fleetrune fleet summary` |
| `is a directory; report shows one inventory file` | 4 | Pick a file, use `fleet summary DIR` or give `report DIR --audience=client` for [client Markdown](#client-reports) |
| `is an accepted file, not an inventory` | 4 | Use `fleetrune validate FILE` to check it. For a report use the JSON saved by a scan |
| `--format must be text or markdown` / `--width must be a number from 40 to 300` / `use one of --color and --no-color` | 2 | The inventory itself is the JSON. For [text output](reference/cli/report.md), give a width in columns and one colour option at most |

For other file errors see the [inventory checks](#fleetrune-validate-schema-help-version).

## Client reports

Run `fleetrune fleet summary DIR --by=client` to see the client IDs.
Check the spelling and case. A display name changes only the heading.
These checks apply to `report`, `fleet updates` and `fleet diff`.

| Message | Exit | What to do |
| --- | --- | --- |
| `invalid value for --client` / `--client needs a client ID` | 2 | Give one [valid ID](reference/cli/scan.md#details). In `sites.txt` put a tab after the label and after the directory |
| `no inventory matches --client` | 4 | Copy a stored client ID. The hint lists up to ten. Check that you gave the right directory |
| `no inventory has a client ID` / `skipped inventories without a client ID` | 4 if none, warning otherwise | Scan the sites under “No client ID” again with `--client=ID`. For one group of untagged sites, keep its files together and leave out `--client` and `--out-dir` |
| `mixed client IDs: use --client=ID or --out-dir=DIR` | 2 | Select one ID or save separate files. Untagged sites form a separate group |
| `the two inventories have different client IDs` | 4 | For a monthly report from two files check that both belong to the same site and have the same ID. For two directories the command groups by ID before pairing labels |
| `the client report needs a unique label for each site` / `the client report needs matching site labels` / `the client report needs the earlier scan first` | 4 | Give the older scan first. Use the same label for the site both times, once per directory |
| `--sites needs --audience=client with report` / `--sites needs at least one site` | 2 | For `report` add `--audience=client`. Give the [scan list](reference/cli/fleet.md#sites-without-a-scan) for that run with at least one site |
| `--client needs --audience=client` / `--client-name and --agency-name need --audience=client` | 2 | For a client report add `--audience=client`. Use one line of up to 100 printable characters for each display name or credit |
| `--audience must be client` / `--audience=client needs Markdown output` | 2 | Give `--audience=client` and leave out `--format`. Leave out filters for [client Markdown](reference/cli/fleet.md#client-markdown) except `--client` |
| `--client-names needs --out-dir` / `leave out --client and --client-name with --out-dir` | 2 | Use `--client-name` for one display name. For separate files give `--client-names=FILE` |
| `--client-names: ...` / `duplicate client ID` | 2 | Use a regular file up to 1 MiB outside the output directory. Give up to 5,000 lines, each with a unique ID, a tab and a display name of 1 to 100 printable characters |
| `could not load every inventory for the client report` / `could not load every inventory` | 4 | Check the whole directory with `fleetrune validate DIR`. A file that failed to load could belong to any client |
| `--out-dir: ...` / `the client report exceeds the output limit` | 4 | Use a new or empty private directory outside sites, without symbolic links. Check for files already written. For a report over 8 MiB split the sites into smaller groups. On Windows print one report at a time |

See [one directory for all clients](guides/client-report.md#one-directory-for-all-clients).

For the items to check by hand, run `fleetrune report FILE`
without `--audience=client` to see the advisories. A missing comparison
or release list leaves the corresponding counts unknown.

## fleetrune rematch

| Message | Exit | What to do |
| --- | --- | --- |
| `rematch needs one inventory file or directory` / `give --advisories=FILE once and --composer-advisories=FILE at most once` | 2 | Give one input and one WordPress dataset. Add a separate Composer dataset if needed |
| `the inventory path is a symbolic link` / `the inventory directory could not be read` / `no inventory files in the directory` | 4 | Give the real path. Check for regular `.json` files directly in the directory and run `fleetrune validate DIR` |
| `This comparison used a stale collection` | 1 | Check the collection date. Scan a fresh copy. Refreshing advisory data leaves the inventory age unchanged |
| `--max-collection-age must be a positive duration` | 2 | Give a limit such as `7d`. It applies to the time since the site was read |
| `--out-dir is unavailable on this platform` / `could not write FILE into --out-dir` | 4 | Use stdout on Windows. On Linux or macOS check space and write permissions before trying a new directory |
| `--out-dir must be new or empty` | 2 | Keep the old results for comparison. Give a separate directory outside every site |
| `--composer-advisories must cover Composer packages` | 2 | Give the package dataset here and the WordPress dataset with `--advisories` |
| `collection time is more than 24 hours in the future` | 4 | Check both clocks and the named file. The rest of the directory is still compared |
| `output limit` | 4 | The named inventory was too large. Earlier reports remain. Check the count before using them |
| `Composer packages were not checked` | unchanged | To check packages, collect with `--include-composer` and supply `--composer-advisories` |

A missing optional lockfile on both sides gives no warning in `fleet diff`.
With `--out-dir`, use `fleetrune report` on a saved file for the full text.
See [rematch](reference/cli/rematch.md) for directory inputs and limits.

## fleetrune scan-all

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `scan-all needs --out=DIR, the directory the inventories are written to (outside every site)` | 2 | no `--out` | add `--out=DIR` outside every site |
| `scan-all needs at least one site directory (arguments or --sites-file=FILE); it never searches for sites` | 2 | no sites | name the sites |
| `scan-all cannot check the owner and permissions of --out on Windows` | 4 | `scan-all` needs Linux or macOS | use `scan DIR --format=json` for each site on Windows |
| `the folder given as --out could not be read` | 4 | `--missing` needs the results folder | give the dated folder and check permissions |
| `No result in this folder for` | 1 | missing, invalid, old or wrongly labelled inventory | check the reason beside each site. Run `fleetrune validate FILE` on an unreadable result and scan again |
| `--missing scans nothing` | 2 | a scan option such as `--advisories` with `--missing` | give the site list or directories and `--out` alone to check for missing results |
| `too many sites: at most 5,000 per run` | 2 | directories and all site lists together exceed the limit | split the run and use separate output directories |
| `--sites-file line N: the directory starts with ~, which is not replaced in a file` | 2 | only a shell expands `~` | write the whole path on that line |
| `2 sites would get the same label, acme-shop: argument 1, argument 3` | 2 | no labels, and the paths differ only more than three levels up, or the same directory is given twice | [give each site a label](reference/cli/scan-all.md#labels-and-file-names) in `--sites-file` |
| `--out is inside a site directory that would be scanned` | 2 | `--out` below one of the sites (also via a symlink or another letter case) | choose a directory outside every site |
| `--out: the output directory belongs to another user` / `can be written by group or others` | 2 | others could change or replace the inventories | use a directory under your home, or `chmod go-w` it |
| `--out: a directory above the output directory belongs to another user or can be written by group or others, ...` | 2 | another user could rename the output directory and put their own in its place | the same; a sticky directory (`/tmp`) above it is accepted |
| `--out: the output directory's parent does not exist` | 2 | only the last component of `--out` is created | create the parent first |
| `--out: the output directory is not writable` | 4 | no permission | fix the permissions or choose another `--out` |
| `--sites-file could not be read` | 2 | the user running the scan may not read the file or enter its directory | fix the permissions; for `/var/lib/fleetrune` see [Schedule nightly scans](guides/schedule.md#install-the-units) |
| `--out: the output path exists and is not a directory` | 2 | `--out` names a file | give a directory |
| `--sites-file not found` / `is not a regular file` / `is larger than 1 MiB` / `has more than 5,000 lines` | 2 | | |
| `--sites-file number 2 is the same file as number 1: give each list once` | 2 | one list given twice, also under another name or through a link | give each list once; every list given is read |
| `--sites-file line N: invalid characters` / `no directory after the label` / `invalid label (...)` | 2 | that line | fix it; a directory containing spaces needs a label in front of it |
| `--sites-file line N: unknown option after the directory; a site takes only --client=ID, --core-dir=PATH, --content-dir=PATH, --core-checksums=FILE, --wp-cli=FILE, --composer-unversioned=PACKAGE, --plugin-coverage and --copy-failed` / `--core-dir is there twice` / `--core-dir must be a relative path inside the site directory, ...` | 2 | the options after `LABEL<TAB>DIR<TAB>` on that line | only `--composer-unversioned` can repeat |
| `SITE: the advisory dataset is inside this site directory` | 2 | | keep the dataset outside every site |
| `SITE: the accepted file is inside this site directory` | 2 | | keep it outside every site ([accepted file errors](#accepted-file-errors)) |
| `SITE: the scan directory does not exist` (or any other `scan` error), then `SITE: not scanned (see the error above)` on stdout | 4 (run continues) | that site's own scan error | run that one site with `fleetrune scan` to see all hints |
| `SITE: not scanned, because the copy of this site failed` | 4 (run continues) | the copy before the scan failed (`--copy-failed` in `--sites-file`, as `check-sites.sh` writes it) | the error of the copy is above the scan, after `copying SITE` |
| `SITE: could not write SITE.json into the output directory` | 4 (run continues) | disk full, or `--out` changed during the run | free space; the other sites' files are complete |

| Warning | What to do |
| --- | --- |
| `earlier inventories were renamed to NAME.json.old` | The run did not replace those results. Fleet views skip them. Fix the scan or write error and scan again |
| `what is there from an earlier run could not be renamed` | Move the old JSON out of the directory before running a fleet view. It can still look current |

A site that fails does not stop the run; the exit code is the most serious
outcome over all sites (5 > 4 > 6 > 1 > 0). An invalid dataset or accepted file stops
the run before the first site (exit 2), since it would fail every site.

## check-sites.sh, nightly.sh and the copying scripts

The [example scripts](start/install.md#get-the-example-scripts) start their own messages with
their name. `ssh`, `sftp` and `rsync` add lines of their own, which say most about a failed copy.

If a job cannot find a program, set its [path in the job](guides/schedule.md#programs-on-path).
`FLEETRUNE` selects the scanner, `FLEETRUNE_ADVISORIES` the fetcher and
`FLEETRUNE_RSYNC` the copy program. Include `ssh` and `sftp` on `PATH` for remote logins.

`COPY WARNINGS` names up to 20 sites. Check `last-run.log` or the collector's
journal for the details. List each nested WordPress site separately.
With `ALERT_COPY_WARNINGS=1`, [warnings alone](guides/schedule.md#copy-warnings)
give exit 4 even when there are no new findings.

### A copy failed

`check-sites.sh` copies every site in `hosting.txt` first and scans afterwards. When a copy fails, it
prints `LABEL: COPY FAILED` below what the copying script said, and does not scan the older copy:
it marks the site `--copy-failed` in the list it gives `scan-all`, so that the site counts as not
scanned. Later in the output, after all copies:

<!-- docs-check: skip (SSH failure on a remote host) -->
```text
check-sites.sh: copying florist
ssh: Could not resolve hostname server12.example.net: nodename nor servname provided, or not known
Connection closed
snapshot-sftp.sh: cannot connect; /home/you/fleetrune/snapshots/florist was not changed
florist: COPY FAILED
[...]
fleetrune: error: florist: not scanned, because the copy of this site failed
[...]
florist: not scanned (see the error above)
```

The reason is in the lines above `COPY FAILED`. The exit code is 4, and the earlier
copy in `snapshots/LABEL` stays as it was. `nightly.sh` puts the same lines under `NOT CHECKED`, says it
on every run until the copy works, and ends with 4 unless a new alert gives 5.

<!-- docs-check: skip (nightly report of the remote SSH failure) -->
```text
NOT CHECKED:
  florist: COPY FAILED
    ssh: Could not resolve hostname server12.example.net: nodename nor servname provided, or not known
    Connection closed
    snapshot-sftp.sh: cannot connect; /home/you/fleetrune/snapshots/florist was not changed
```

[The nightly mail](guides/schedule.md#when-a-copy-fails) can
also give findings for the last scan. Check the date beside the site
under “Not checked tonight”. If the scan is older than seven days, fix
the copy and scan again. If the comparison failed, check `last-run.log`
and the advisory files. Set `REMATCH_FAILED=0` to skip the comparison.

| The script says | Cause | Fix |
| --- | --- | --- |
| `snapshot-sftp.sh: cannot connect; DEST was not changed` / `snapshot-rsync.sh: cannot list HOST:PATH/` | SSH could not log in; the line of `ssh` above it says why | [SSH without you](#ssh-works-by-hand-but-not-from-cron) |
| `snapshot-rsync.sh: no wp-content in the copy` | the content directory moved or the wrong core was selected | give [`--content-dir=PATH`](guides/scan-a-snapshot.md#a-moved-content-directory) between `rsync` and the source in `hosting.txt` |
| `snapshot-rsync.sh: no wp-includes/version.php in HOST:PATH/; give the directory of the WordPress site, or --core-dir` | the path in `hosting.txt` is not the folder of WordPress, or with `rrsync` it does not start at the folder of the restriction | [the table of paths](guides/scan-a-snapshot.md#a-key-that-can-only-read) |
| `snapshot-sftp.sh: cannot open the folder 'PATH': it is not there, or your account may not open it` | the same, over SFTP | check the path with `sftp HOST` and `ls` |
| `snapshot-rsync.sh: not everything in HOST:PATH/ can be listed; rsync names it above. [...]` / `snapshot-sftp.sh: the server shows nothing at all in these folders [...]` | the account may read a folder but not enter it, or not read it at all | give the account read and enter rights (`chmod u+rx`) on the server, or copy as the owner of the site |
| `snapshot-rsync.sh: DEST holds files that no snapshot has, so it is not replaced: DEST` / `snapshot-sftp.sh: DEST exists and is not a snapshot, so it is not replaced: DEST` | files of your own in the folder of the copy | move them out; the copy is replaced on every run |
| `check-sites.sh: LABEL: write LABEL, then rsync or sftp, then HOST:PATH` | a line of `hosting.txt` | fix that line; nothing was copied (exit code 2) |
| `check-sites.sh: DIR/data/wordfence.json is missing. Fetch it with fleetrune-advisories or set FLEETRUNE_WORDFENCE=/path/to/file.json` | no data | [fetch the data](guides/vulnerability-data.md#fetch-the-data) into `DIR/data` or [give the file path](start/first-night.md#if-the-data-has-another-name) |
| `check-sites.sh: FILE is missing. Check FLEETRUNE_WORDFENCE` | wrong override | give an absolute path or unset the variable to use the default |
| `check-sites.sh: DIR has no sites.txt and no hosting.txt; make a list of your sites` | no list in that folder | [make one](guides/scan-many-sites.md) |

### The collection key

Run [the six checks](guides/collect.md#check-the-restriction) as the user of the job.
Stop the job until they all pass.

| What happened | What to check |
| --- | --- |
| The setup script rejects a site path | Give the real absolute directory without a final slash, quotes inside the name, `.` or `..` parts. Quote the whole argument in the shell if it has spaces |
| The key works by hand but the script cannot read the version | With `--identity` use `reader@example.com:./`. Give `verify` and the copy the same `--port=2222` and [`--ssh-config=FILE`](guides/collect.md#set-up-ssh). Check the restricted directory. For Bedrock verify with `--core-dir=web/wp` |
| A port or SSH file is refused | Give each option once. Use 1 to 65535 without leading zeros. Use only the [allowed settings](guides/collect.md#a-jump-host-or-an-alias), with `IdentityFile` for the jump host only. Remove all `Match` and `Include` lines |
| The script refuses a jump or the jump cannot log in | Give the exact `ProxyJump` alias its own `Host` line. Set `IdentitiesOnly yes` and `BatchMode yes` there and in each section with `IdentityFile`. Leave `ForwardAgent` off. Both logins need readable keys that work without an agent or a prompt |
| SSH reports an unknown option | Check `ssh -V`. Use a patched client from 8.5 for all the settings. For 8.0 to 8.4, update `collector.inc` with the scripts. Keep `IgnoreUnknown`, `KnownHostsCommand` and `SecurityKeyProvider` out of the dedicated config |
| The path to the key has a space | Move the key and dedicated config to a private directory with no spaces in the full path, also when the space is in `$HOME` |
| An IPv6 login is refused | Put the address in `HostName` in the dedicated config. Use the alias in `USER@HOST` |
| The server refuses rsync options from a Mac | Check `rsync --version`. For `openrsync`, [install rsync 3.x and set FLEETRUNE_RSYNC](guides/collect.md#prepare-the-machine) for the trial and the job |
| Host key verification fails on a custom port or jump | Check the verified entry for `[example.com]:2222` in the file for the real destination. Check the gateway's own login and host key file too |
| The server refuses the source address | Use the address the server sees, often the jump host. Separate IPs or networks with commas, without spaces. Use `192.0.2.0/24` for a network and `192.0.2.7` for one host |
| The server cannot find `rrsync` | Check `command -v rrsync` on that server. Install an executable copy and print the line again with `authorize --rrsync=/usr/local/bin/rrsync`, or [use jailed SFTP](guides/collect.md#older-servers-and-sftp-only-hosts) |
| The upload, parent listing or shell command succeeds | Revoke the key. Check for an unrestricted entry, a missing `-ro` or an account that ignores the forced command. The upload check is a dry run |
| SSH does not refuse forwarding or a terminal | Revoke the key if either request works. Install the printed `restrict` line unchanged and remove other grants. Only forwarding to `127.0.0.1:22` is tested. A closed port is no proof. Check the SSH log on the site server and any jump host |
| A refusal cannot be confirmed | A timeout after 30 seconds, a connection error or an unfamiliar message proves nothing. Have the administrator check the server log and the version of `rrsync` |
| The scan job did not start | Look at `journalctl -u fleetrune-collect -u fleetrune-snapshot`. A missing list stops the scan. One failed transfer skips that site only. A nonzero nightly code also marks the service failed |

### SSH works by hand but not from cron

Cron starts the scripts without your terminal, without your `ssh-agent` and with a small `PATH`.
What works in your terminal can then fail with one of these lines from `ssh`:

| Line from `ssh` | Cause | Fix |
| --- | --- | --- |
| `Permission denied (publickey)` or `(publickey,password)` | the key has a passphrase, or is in `ssh-agent` only, and nobody can type it | a key [without a passphrase that can only read](guides/scan-a-snapshot.md#a-key-that-can-only-read), named in `~/.ssh/config` with `IdentityFile` and `IdentitiesOnly yes` |
| `Host key verification failed.` | the server is not in `~/.ssh/known_hosts` of the user that runs the job, or its key changed | connect once by hand as that user and compare the fingerprint with the one your host publishes. A changed key can mean another server: ask the host before you accept it |
| `WARNING: UNPROTECTED PRIVATE KEY FILE!` and `Permissions 0644 for '...' are too open.` | others may read the private key, so `ssh` does not use it | `chmod 600` the key and `chmod 700 ~/.ssh` |
| `Bad owner or permissions on .../.ssh/config` | others may change the file | `chmod 600 ~/.ssh/config` |
| `Could not resolve hostname` | no network, or a name that only your terminal knows | check the name in `~/.ssh/config`; under systemd see below |

To see what cron sees, run the job as cron would, without your agent and terminal. It is a real run,
so it changes `reported/` as one by hand does:

<!-- docs-check: skip (copies from real servers) -->
```sh
env -i HOME="$HOME" PATH=/usr/bin:/bin "$HOME/fleetrune/scripts/nightly.sh" < /dev/null
```

**Under systemd** the scan unit has no network (`PrivateNetwork=yes`), on purpose, and it runs as the
`fleetrune` user. It is for sites on the same server: sites in `hosting.txt` cannot be copied from
there. Use [the separate collection service](guides/collect.md#with-systemd) or [cron](guides/collect.md#with-cron).

### The chat alert is missing

For site names, set [`NOTIFY_SITES=1`](guides/schedule.md#without-mail)
on the nightly job. Only the first five names that fit are sent.
`BY_CLIENT=1` affects the mail only. Check `last-report.txt` for the rest.

Check stderr first. With `--notify`, bad settings give 2 before copying
or scanning. `last-report.txt` can still be from an earlier run.
Run `notify.sh SERVICE --check` as the job user. Set exactly one of
`FLEETRUNE_NOTIFY_URL_FILE` and `FLEETRUNE_NOTIFY_URL`. Use HTTPS except
for tests on `127.0.0.1`. The file must belong to the job user or root.
Use `chmod 600` and replace the URL if others could read it.

**Site not checked (copy failed, last good copy checked again).**
Read the date in `last-report.txt`. A finding on the earlier copy can
still need attention. Fix the transfer and scan a fresh copy.

A quiet run does not post the last report again. Check the
[service name and secret file](guides/schedule.md#without-mail),
the job's read access and whether curl is on its path. Keep tracing off.
The isolated scan service has no network. Run the sender separately.

For `notify.sh: delivery not confirmed`, check the receiver, certificate
and rate limit. A revoked URL needs replacement. A post may already
have arrived. Check the channel before retrying. `nightly.sh` returns
2 on delivery failure and keeps its earlier comparison.

### Other messages of nightly.sh

| `nightly.sh` says | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `nightly.sh: BY_CLIENT must be 0 or 1` | 2 | invalid setting | use `BY_CLIENT=1` for [client sections](guides/schedule.md#client-sections) or leave it out |
| `nightly.sh: REMATCH_KEEP_DAYS must be 0 to 99999` | 2 | invalid setting | give whole days or leave it out for [seven days](guides/schedule.md#when-a-copy-fails) |
| `FleetRune: DATE, no site could be checked.` and `NOT CHECKED:` | 4 or 5 | every copy or scan failed | check [the copy](#a-copy-failed) and look for new findings from an earlier scan |
| `FleetRune: DATE, the check could not run (exit code N).` | 2 | `check-sites.sh` or `scan-all` stopped before the first scan: a list, the data or the accepted file is missing or invalid | the lines below it, and `last-run.log` |
| `FleetRune: another nightly.sh is still running for DIR (process N), so this run checked nothing (exit code 2).` | 2 | a run waited for another one longer than `WAIT_MINUTES` (180) | `ps -ww -p N` shows what it does; a copy that hangs on a server is the usual reason |
| `FleetRune: cannot write to DIR, so nothing was checked (exit code 2).` | 2 | a full disk, or a folder of another user | free space, or fix the owner |
| `FleetRune: cannot read DIR/reported/LEVEL/when, so nothing was compared. Delete DIR/reported to start again.` | 2 | the memory of the last run is damaged | delete `reported/`: the next run is a first run and prints every finding |
| `THE VULNERABILITY DATA IS OLD. Newer vulnerabilities were not checked:` | 3 | the fetch has not worked for 7 days | run the fetch by hand and read its message ([fleetrune-advisories](#fleetrune-advisories)) |

The whole output of the last run is in `last-run.log`, next to `last-report.txt`.

## fleetrune fleet

**Missing site rows in `fleet coverage`.** Text and Markdown count
sites per plugin or theme. Use `--by=site` for the sites where a name
had no advisory record. Use `--client=ID` to narrow that list.
“Not found in the release data” can mean a premium or removed plugin
or theme. Check the publisher and the age of the release file.

**No advisory ID in a client report.** Follow the finding title for
the notice. Use the ordinary report for the ID and activation list.
If the match is uncertain, check the publisher and installed version.

**No attribution below a client section.** Look at the end of the
output. Keep the notices with any section you pass on.

For the full list of paths in a scan plan, add `--verbose` to
`scan-all --dry-run`. The short table has one row per site.

**No client report.** For `no inventory matches --client`, use
`fleetrune fleet summary DIR --by=client --sites=FILE` with the list
from that run. Use `scan-list.txt` for a nightly job. For “not scanned”,
run `fleetrune scan-all --missing --sites-file=FILE --out=DIR`.
Check the copy and scan errors in the log.

For `--client` and `--audience=client` see [client reports](#client-reports).
For a monthly report give `fleet diff` the older directory first. Check
that each site label occurs only once per directory. Leave out
`--min-severity`, `--new-only`, `--since` and `--fail-on`. Keep each display name
and agency credit on one line of at most 100 characters.

**Different numbers of findings.** A plugin can have several entry files. Inventory JSON keeps a record for
each match. The report, `scan-all` and the fleet totals count an advisory
once per component and site. Accepted findings and informational notices
stay out of the open vulnerability count. Use `fleet findings --by=site`
to see which sites share an advisory. Drop `--work-list` to see its details.

A complete scan can still have [gaps](reference/exit-codes.md#incomplete-coverage).
For example, a requested `composer.lock` may be missing. If the file is
optional, use `--include-composer=if-present`. Run `fleetrune report` on
the inventory to see what the scan missed.

For the full upload preview add `--details`. Leave it off when sending.

**Cannot show client names.** Run `fleet brief --names-for` or
`fleet check-answer --names-from` in your terminal. You can redirect
stdout if stderr stays on the terminal. The check helps prevent an
assistant from collecting client names by accident.

When a rescan says "no longer in the advisory data", the affected version
is still installed. Compare the source, dates and record counts of the
datasets for that site. Check both inventories with the same data.
`fleet diff --new-only` hides the rows. A finding threshold still gives
exit 1 for the gap unless a new finding gives 5.

**Two spellings, one version.** A leading `v` makes no difference.
For WordPress, `6.9` and `6.9.0` also count once. In `fleet components` a
plugin with `2.0` and `2.0.0` still shows drift. They may be different tags.
If a version has no direction in `diff`, check for a tie or a version that
could not be compared. `9.4.2-hotfix` and `9.4.2-lts` tie but count as a
change. A plugin build such as `1.0+abc` gives no direction. Check it by
hand even if `find --version` lists it alongside matches. See
[version comparison](reference/matching.md#version-comparison).

**A brief is refused.** FleetRune 0.3.1 reads only 1.0. A brief with
`spellings` or `totals.notices` needs 1.1. Use the build that made the brief. If the
`brief_id` differs, check that you have the original brief. A different
order of installed rows changes the ID. Editing the version or deleting
a field also changes it.

Usage errors (exit 2):

| Message | Fix |
| --- | --- |
| `unknown fleet subcommand "bogus" (use summary, find, components, coverage, updates, findings, diff, brief or check-answer)` | |
| `fleet needs a subcommand before flags: summary, find, components, coverage, updates, findings, diff, brief or check-answer` | `fleetrune fleet summary DIR --format=csv`, not `fleetrune fleet --format=csv summary DIR` |
| `fleet summary needs at least one inventory file or directory` | give files or a directory |
| `fleet diff takes exactly two inventory files or two directories: OLD NEW` | the older one first |
| `fleet diff compares two inventory files, or two directories, not one of each` | |
| `fleet diff was given the same directory twice; give the older one first and then the newer one` | |
| `fleet needs a subcommand: summary, find, components, coverage, updates, findings, diff, brief or check-answer` | `fleetrune fleet` alone; the help is printed on stderr |
| `--min-severity must be informational, low, medium, high, critical or exploited, or a level and exploited, such as high,exploited` | |
| `--format must be text, markdown, csv or json` | |
| `fleet find: invalid type (use plugin, theme, composer, core or any)` | singular: `--type=plugin` |
| `fleet find: invalid slug pattern (letters, digits, . _ - / and * only)` | `*` is the only wildcard; quote it in the shell: `'woo*'` |
| `fleet find: invalid version constraint (examples: 8.2, <8.2.1, >=6.0, !=1.2.3, >=4.0,<5.3.2)` | a comparison, or up to four joined by commas, each with a version starting with a digit; quote it: `--version='<8.2.1'` (unquoted `<` is a shell redirect) |
| `--by must be site or client` / `--by must be client` | Only `findings` takes `--by=site`. For `summary` and `updates` use `--by=client` |
| `use only one of --active and --inactive` / `leave out --active and --inactive for a client report` | Choose one [activation filter](reference/cli/fleet.md#activation). Leave both out for client Markdown |
| `fleet find needs a slug or glob` / `fleet find: the plugin name comes first` | Give the slug or quoted pattern before the inventories |
| `--work-list needs text or markdown` / `--advisory needs an advisory ID or CVE number` | For a [work list](reference/cli/fleet.md#findings) leave out CSV and JSON. Copy the advisory ID or CVE from the finding |
| `--version can be given only once; for a range, join the comparisons with a comma: --version='>=4.0,<5.3.2'` | give one `--version` with the comparisons that must all hold |

Files that cannot be loaded are skipped with a line each, and the view is
built from the rest:

```sh
files=$(mktemp -d)
cp testdata/advisories/sample-advisories.json "$files/wrong.json"
printf 'oops\n' > "$files/notjson.json"
cp testdata/inventories/acme-shop.json "$files/valid.json"
mkdir "$files/empty"
```

<!-- docs-check: exit 1 -->
```console
$ (cd "$files" && fleetrune fleet summary wrong.json notjson.json nope.json valid.json)
fleetrune: warning: skipped wrong.json: not a valid FleetRune inventory (unknown field "format")
fleetrune: warning: skipped notjson.json: not valid JSON
fleetrune: warning: skipped nope.json: file not found
```

| Skip reason | Cause |
| --- | --- |
| `file not found` | wrong path |
| `not valid JSON` | truncated or not JSON (a text report saved as `.json`, for example) |
| `not a valid FleetRune inventory (unknown field "format")` | another JSON file in the directory (an advisory dataset, `package.json`), or an inventory from a newer FleetRune ([mixed versions](#mixed-fleetrune-versions)). Only a field name the schema could know is shown; `fleetrune validate FILE` gives the same answer |
| `not a valid FleetRune inventory (schema_version: 1.3 is newer than this FleetRune reads (up to 1.2); update FleetRune)` | an inventory from a newer FleetRune | update FleetRune on this machine |
| `not a valid FleetRune inventory (...)` with another reason | a rule from [Inventory schema](reference/inventory-schema.md) is broken, often after hand-editing |

### Mixed FleetRune versions

A server scans with a newer FleetRune than the laptop where you read the results. The laptop
then skips the newer files:

<!-- docs-check: skip (output of an older reader) -->
```text
fleetrune: warning: skipped acme.json: not a valid FleetRune inventory (unknown field "missing_software")
```

FleetRune 0.1 reads only 1.0. FleetRune 0.2 and 0.3 read through 1.1.
They name the first field they do not know. For 1.2 that can be
`unknown field "matched_at"` on a rematch, `unknown field "release_data"`
on a release comparison or `unknown field "composer_development_left_out"`
on another scan. FleetRune 0.4 reads through 1.2. For a newer format it
names the version, for example `schema_version: 1.3 is newer than this FleetRune reads`.
A client ID or known activation state needs at least 1.3.
Reading 1.3 needs [FleetRune 0.5.0](start/upgrade.md#from-04-to-05) or later.
Saved coverage, WP-CLI list details, component scans and Composer branches
checked by hand need 1.4.
[Upgrade readers first](start/upgrade.md#from-05-to-the-next-release).

The same options can give 1.1 one night and 1.2 the next
([why](reference/inventory-schema.md)), so a reader that worked yesterday can
fail today. With the Composer dataset, `check-sites.sh` needs at least 1.2 for sites
without `composer.lock`.
Use the same FleetRune version everywhere, or at least a reader that is not older
than the scanner. `jq -r .schema_version FILE` shows what a file is.

| Other skip reasons | Cause |
| --- | --- |
| `not a regular file` | a directory, FIFO, device or symlink given as a file (fleet input files are opened without following a symlink and without blocking) |
| `file could not be read` | permissions or I/O |
| `no inventory files in it` | an empty directory, or one whose files are not read: a symbolic link, a hidden file, a name that does not end in `.json` (`a.JSON`), or the `.json.old` file that `scan-all` made of an [earlier result](reference/cli/scan-all.md#output-and-failures). The line names them. Exit 4 when nothing else loads, else 1 |
| `directory could not be read` | you may not list that directory, usually because the inventories belong to another user: a scheduled scan creates its directory for its own user only. Run `fleet` as that user ([schedule nightly scans](guides/schedule.md)). Exit 4 when nothing else loads, else 1 |
| `file changed while it was being opened` | the file was replaced during loading (a scan writing into the same directory) |
| `inventory is larger than the 8 MiB limit` | not produced by `fleetrune scan` |
| `too many inventory files (limit 5000)` | more than 5,000 files in one call |

A directory argument contributes its own `*.json` regular files (not
hidden, not recursive). The same file given twice is loaded twice. If
nothing loads:

<!-- docs-check: exit 4 -->
```console
$ fleetrune fleet summary "$files/nope.json"
[...]
fleetrune: error: no inventory could be loaded; nothing to show
$ fleetrune fleet summary "$files/empty"
[...]
fleetrune: error: no inventory files found (a directory contributes its *.json files)
  Create inventories with: fleetrune scan DIR --label=NAME --format=json > NAME.json
$ fleetrune fleet diff "$files/valid.json" "$files/nope.json"
[...]
fleetrune: error: fleet diff needs both inventories to load
```

These exit 4.

### fleet updates --since

| Message | Exit | What to do |
| --- | --- | --- |
| `--since needs a directory of earlier inventories` | 2 | Give `--since=DIR`. An empty directory works for the first run |
| `--since needs text or Markdown output` / `leave out --since for a client report` | 2 | Choose text or Markdown without `--audience=client` |
| `--since needs a readable inventory with release data for each site` | 2 | Fix skipped inputs. Scan each current site with `--releases`. A rematch keeps the original release data |
| `--since: could not read the inventory directory` | 4 | Check access to the earlier folder. Keep at most 5,000 regular inventories with lower-case `.json` endings. Move links and special files out |
| `--since: FILE: not valid JSON` (or another file error) | 4 | Check the named earlier inventory with `fleetrune validate FILE`. One bad file stops the comparison |

For exit 3 see [release data](#release-data).

### Briefs and answers

| Message | Exit | Cause |
| --- | --- | --- |
| `fleet brief needs at least one inventory file or directory` / `--format must be json or markdown for fleet brief` | 2 | Give a saved inventory or a folder of them. Use JSON for `check-answer` |
| `--names-for cannot be combined with --format or --min-severity` | 2 | Give the saved JSON brief and the same inputs. The brief already records the filter |
| `fleet check-answer takes exactly two files` / `--format is about the work list` / `--for-client cannot be combined with --work-list or --format` | 2 | Give the brief first and the answer second. Choose `--work-list` for text or Markdown, or `--for-client` alone for a Markdown draft |
| `the brief is large: about N tokens` | 0 or 1 | Split the inventories or use `--min-severity=high` for a shorter brief. The filter leaves findings out |
| `the brief is larger than the 8 MiB limit` | 4 | Make smaller briefs. Keep the original inputs for each |
| `--names-for prints the names of sites, and does that only in a terminal` (also `--names-from`) | 2 | stdout and stderr both go somewhere else: probably an AI assistant or a script runs the command. Run it yourself in a terminal window; `> FILE` is fine |
| `the answer does not match the brief (3 problems):` | 4 | Read the problems below the message. Ask the assistant to correct the answer. Keep the original brief |
| `the file given as the brief cannot be used: ...` (also `the answer`) | 4 | the first file has to be a brief in JSON, the second the answer. The message does not name the file, because the name of an inventory could be that of a client |
| `the brief was changed after FleetRune made it` | 4 | the file was edited or reformatted with other content. Make a new one |
| `these inventories do not make this brief, so their names may belong to other sites` | 4 | Use the original inventories and FleetRune version. After a new scan make a new brief and answer |
| `the answer on standard input` or `the file given as the answer` followed by `cannot be used: ...` | 4 | Give one JSON document up to 1 MiB. Check `fleetrune schema answer` |
| `a report for a client is about one` / `the brief was made with --min-severity` / `nothing on this site was compared` | 4 | For `--for-client` use one site's scan with vulnerability data. Make a brief without a severity filter |
| `the texts are not for a client` | 4 | Remove internal notes and references to brief IDs. See [the draft rules](reference/brief-and-answer.md#the-draft-for-a-client) |
| `probably bad advice in N places` | 0 | Check the top of the work list. A matching answer can still give poor advice |
| `not in the draft, because it is about your own work` | 0 | Read the omitted warnings on stderr. Follow up on missing checks before sharing |
| `not in the tables of the draft` / `not said in the draft` | 0 | The draft counts accepted findings separately. Use `--work-list` to review findings that count again after expiry or suspension |
| `probably bad advice, ...` (a warning) | 0 | the answer matches the brief, but the plan looks wrong: [the three cases](reference/brief-and-answer.md#warnings-about-bad-advice) |
| `the brief does not answer for everything: ...` (a warning) | 0 or 1 | not an error: the brief says in `coverage` what was not checked ([what each means](reference/brief-and-answer.md#what-was-not-checked)) |

## fleetrune validate, schema, help, version

From 1.2 on, "inconsistent with format" means the named build is
too old to have written the inventory. On a rematch check `matched_by`.
"More than 24 hours after collected_at" means the file claims a scan
with later advisory data. Check both clocks and use the original file.
Run `rematch` on that file to use newer data. An invalid inventory gives
exit 4 with `validate` and is held back by the uploader (exit 1).

| Message | Exit | Cause |
| --- | --- | --- |
| `validate needs at least one inventory file or directory` / `more than 5,000 files; validate them in smaller groups` | 2 or 4 | Give one or more files or directories. Missing arguments give 2. More than 5,000 files give 4 |
| `FILE: invalid: not a valid FleetRune inventory (unknown field "format")` | 4 | not an inventory, or from a newer FleetRune |
| `FILE: cannot read: file not found` (and the other fleet skip reasons) | 4 | |
| `FILE: invalid: not a valid FleetRune inventory (<field>: <rule>)` | 4 | a schema rule broken, e.g. `(status: must be "partial" when a check is partial or failed)` after hand-editing, or a consistency rule (`findings[0].installed_version: differs from the component's version`) |
| `schema takes one name: inventory, advisories, accepted, exploited, brief or answer` | 2 | |
| `unknown schema "x" (use inventory, advisories, accepted, exploited, brief or answer)` | 2 | |
| `help takes one command or topic` | 2 | |
| `no help for "bogus"; commands: scan, scan-all, rematch, accept, report, fleet, validate, schema, version; topics: accepted, advisories, brief, ci, exit-codes, exploited, security, snapshots` | 2 | |
| `could not write the output` | 4 | stdout closed or disk full, for any command | see [scan errors](#fleetrune-scan-errors) |
| `version takes no arguments` | 2 | |

## fleetrune-advisories

**The file date is wrong.** Copying a feed can change its modification
time. Run `convert` again with the time of download, for example
`--fetched-at=2026-12-15T00:50:42Z`. Check the clock and time zone
if it says the time is in the future. If you do not know the time,
get a fresh copy.

Errors print `fleetrune-advisories: error: <message>` and indented hints.

| Message | Exit | Cause | Fix |
| --- | --- | --- | --- |
| `a command is required: fetch, convert or inspect` (after the help text, on stderr) | 2 | no command | `fleetrune-advisories --help` |
| `unknown command (use fetch, convert or inspect)` | 2 | typo | |
| `invalid arguments for fetch: unknown flag --key` | 2 | unknown flag; `--key` in particular: the key is accepted only from the environment (`WORDFENCE_API_KEY`) | |
| `invalid arguments for fetch: --source needs a value (--source=VALUE)` | 2 | a flag without its value, or (`takes no value`) a value for `--fail-if-stale` | |
| `fetch takes no positional arguments` | 2 | e.g. a site path. The fetcher never reads sites | |
| `--source is required (supported: wordfence, osv-packagist, cisa-kev)` / `unsupported --source (...)` | 2 | `convert` takes one source, not `all` | name a source |
| `--out is required` / `--in is required` | 2 | | |
| `several sources need --out-dir=DIR, which gets one file for each` | 2 | `--source=all` or a list, with `--out` | `--out-dir=DIR` |
| `--out and --out-dir cannot be used together` | 2 | | use one |
| `--source names ... twice` | 2 | repeated feed | list each source once. Fetch releases separately from `all` |
| `invalid arguments for convert: invalid value for --fetched-at` | 2 | repeated, invalid or future download time | give one RFC 3339 time with zone. See [convert](reference/cli/fleetrune-advisories.md#convert) |
| `--max-age must be a positive duration` | 2 | invalid age for `inspect` | use `7d` or `36h` |
| `--timeout must be between 1s and 1h` | 2 | | |
| `inspect takes exactly one dataset file` | 2 | | |
| `output path exists and is not a regular file (directory, symlink or device); refusing to replace it` | 2 | `--out` is a directory or a symlink | give a file path; remove the symlink |
| `output directory does not exist or is not writable` | 2 | | create the directory |
| `--in is not a readable regular file` | 2 | missing, a symlink, a FIFO or device | pass the real file |
| `WORDFENCE_API_KEY is not set` | 3 | | `read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY` |
| `WORDFENCE_API_KEY is not a valid key (expected printable characters without spaces)` | 3 | stray space, newline or quote when pasting | paste again |
| `the feed rejected the API key` | 3 | wrong, revoked or expired key (HTTP 401/403) | create a new key under Integrations |
| `the feed rate limit was reached` | 4 | HTTP 429; "The server asked to retry after ..." if the server said so | wait; once a day is enough |
| `the download timed out` | 4 | slow connection. Default 30 minutes for releases, 5 for each other source | Check `HTTPS_PROXY` or increase `--timeout` up to 1h |
| `the feed redirected to another location; refused` | 4 | proxy or captive portal | fix the network path |
| `the feed server reported an error` / `the feed answered with an unexpected HTTP status` | 4 | 5xx or another status | try later |
| `network error while downloading the feed` | 4 | no connection, DNS, TLS failure, proxy | check connection, DNS, `HTTPS_PROXY`/`NO_PROXY`, and on Linux `SSL_CERT_FILE`/`SSL_CERT_DIR`: if set, they replace the system's CA certificates |
| `reading --in failed` | 4 | I/O error on the input file | |
| `interrupted; nothing was written` | 4 | Ctrl-C or SIGTERM during `fetch` or `convert` | run it again; the temporary file was removed and an existing dataset is unchanged |
| `could not write the output` | 4 | stdout closed or disk full while printing | |
| `download failed` | 4 | any other download error | retry |
| `feed exceeds size limits` | 5 | over 1 GiB decompressed, or too deep | report it: the feed has grown past FleetRune's limits |
| `feed content is not in the format of this source` | 5 | an error page, a cut-off download, the wrong file or `--source` for `convert`, or the source has changed its format. A catalogue or export with one wrong entry is refused as a whole | download it again; if it persists, please report it |
| `the release file exceeds 32 MiB` | 5 | the converted release data is too large | keep the earlier file and check its date. If this persists report it with the fetcher version |
| `the normalized dataset exceeds the scanner's limits (...)` | 5 | more than 500,000 records or 256 MiB after conversion | report it |
| `the normalized dataset failed validation: ...` "This is a bug; please report it." | 5 | a bug | report with the FleetRune version |
| `writing the output file failed; the previous dataset, if any, is unchanged` | 6 | disk full, an I/O error or permissions changed during the write (the `--out` checks happen before downloading; this is a later failure) | free space; the previous dataset is untouched |
| `FILE: more than 8 symbolic links in a row, or a loop` | 2 | `inspect` cannot resolve the path | give the dataset file itself or a direct link to it |
| `FILE: cannot read the file (missing, not a regular file, or no permission)` | 2 | `inspect` | |
| `FILE: the dataset has no records, and the scanner refuses it` | 5 | empty dataset | check the source, then fetch or convert it again |
| `FILE: the dataset file is incomplete: it ends in the middle ...` | 5 | `inspect` on a truncated file | copy it again or re-fetch |
| `FILE: not a valid FleetRune advisory dataset: advisory dataset invalid (record 3, field "severity")` | 5 | `inspect` on a broken dataset (records counted from 1) | |

A failed `fetch` never replaces an existing dataset at `--out`. With several sources, each is
tried, the good ones are written, the others keep their old file, and the exit code is not 0.

## fleetrune-upload

Build `fleetrune-upload` from `next`. No release includes it yet.
FleetRune Cloud is not publicly available yet.

**SITE-ID in a preview.** The site is still a placeholder. Replace
each one with the site's ID or mark the row `skip` before `--send`.
A preview needs no `--url` and opens no connection.

**"a component scan has no site in FleetRune Cloud".** The uploader exits 1.
Keep the repository report local. Scan the installed site for Cloud.

**A complete scan looks partial in the preview.** Cloud reads through
1.2. It cannot store a mark for a Composer branch checked by hand.
With `--include-composer`, the records go with the package and count
as undetermined. [Check the body](guides/upload-to-cloud.md#report-formats)
in private.

A report marked `rematched: true` is refused (exit 1). Upload the original
scan. Cloud does not yet store rematched reports.

A complete scan can list core files outside the read rules. Files that
were too large or not read before a limit make the comparison partial.
See [core checksums](guides/core-checksums.md).

If the preview marks release data as stale, the file was already old
at scan time. [Fetch a new file](guides/find-updates.md) and scan again
for current comparisons. A missing optional `composer.lock` needs no
upload flag. Both reports can be sent.

Errors print `fleetrune-upload: error: <message>` with hints that say what to do.
After `--send`, the message starts with the name of the report. The common ones are
in the guide: [if something goes wrong](guides/upload-to-cloud.md#if-something-goes-wrong).

## Surprises that are not errors

- **"check the clocks"** next to the dataset date: the dataset's
  `fetched_at` is later than the scan time, by at most 24 hours: one of the
  clocks is wrong. Beyond 24 hours the dataset counts as stale in formats
  1.0 and 1.1. A scan in 1.2 or later refuses that fetch time (exit 2).
- **"in the future by"** next to the collection date on a rematch means
  the collection clock was ahead. The difference is rounded up to whole hours.
- **The sample dataset is stale** from 21 December 2026, 7 days after its
  fixed `feed_updated_at`. Use `--max-advisory-age=3650d` with the samples.
- **`--include-composer` on a site without `composer.lock`** gives composer
  `skipped not_found`; the scan is not partial.
- **A symlinked plugin disappears from a snapshot.** `RSYNC_LINKS=drop` (and `--no-links` in your
  own rsync command) drops symlinks, so the snapshot scan says `ok` where the live site says
  `symlink_skipped`.
- **Text output is 100 columns wide** regardless of the terminal unless
  `COLUMNS` is exported (40 to 300). This applies to help pages too.
- **`fleet find SLUG` searches plugins only** (Composer packages when the
  query contains `/`). Use `--type=theme`, `--type=core` or `--type=any`
  for the others.
- **`fleet diff OLD NEW` with the files swapped** gives a warning on stderr
  (`The "before" inventory is newer than the "after" inventory; check the order of the
  arguments.`); the diff is still printed.
- **`... | head` can print "could not write the output"** and exit 4 when
  the output is larger than the pipe buffer (64 KiB on Linux) and `head`
  exits before FleetRune has written everything. That is the write-failure
  check working; use `sed -n 1,20p`, which reads to the end, or ignore exit
  4 in that pipeline.
- **A plain Go build reports version `0.5.0-dev`**. `make
  build` in a Git clone uses `git describe` instead, for example
  `e3e34d2-dirty`, and `go install ...@VERSION` reports that version. Release
  builds set the version at link time.
- **Inactive plugins have findings.** A file can still be reached directly.
  Check that the plugin is unused before deleting it. Otherwise update it.
