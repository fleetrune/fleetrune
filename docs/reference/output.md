---
title: "Output and partial results"
description: "Formats, stdout and stderr, colour and width, and what each status and reason code means and what to do about it."
weight: 30
---

# Output and partial results

What a scan prints and where, and what it means when a scan is not complete.

## Output formats and streams

| Format | stdout | For |
| --- | --- | --- |
| `text` (default) | A report for people: status, vulnerabilities, plugins, themes, Composer, what is not covered, attribution | terminals, logs |
| `json` | Exactly one JSON document ([schema 1.0 through 1.4](inventory-schema.md), indented), nothing else. With `--advisories` alone, a scan can need 1.2 for records to check by hand. It writes [1.3](inventory-schema.md#what-13-adds) with `--client` and [1.4](inventory-schema.md#what-14-adds) with several WordPress datasets, `--wp-cli`, saved `--plugin-coverage`, `--component` or a Composer branch checked by hand | files, `jq`, CI, fleet views |
| `markdown` | A maintenance report with tables | tickets, client reports |

- `--format=md` is short for `--format=markdown` in `scan`, `report`,
  `rematch` and every `fleet` command that takes Markdown.
- For saved inventories, `report`, `fleet updates` and `fleet diff` can
  write [Markdown for a client](../guides/client-report.md) with
  `--audience=client`. Review the site names and reasons before sharing.
- A finding is one advisory on one component on one site. When two
  entry files of a plugin have identical findings, the row says
  "2 plugin files". Inventory JSON keeps both records. Advisories to check by
  hand have their own list and stay out of the totals.
- With [`--releases`](../guides/find-updates.md), Updates shows installed
  and latest versions for up to 20 entries and counts the rest. It also
  names a lower version when that clears the known findings. The
  requirements beside them apply to the latest release. The coverage line
  counts unchecked components and gives the percentage of each directory
  saved. The section gives the generation time and age at the scan,
  the newest release on the installed core branch when listed and any
  uncertain identities. Old data gives a warning in the report and on
  stderr in every scan format. The comparison stays in the report.
- `fleetrune scan` writes nothing but stdout and stderr. It creates no
  files; a shell redirect does. Write output **outside** the site directory.
  `scan-all` writes into `--out`. [Rematch](cli/rematch.md) can write into `--out-dir`.
  [Accept](cli/accept.md) edits the file named with `--file`.
- On error (exit 2, 3, 4) nothing is written to stdout. If writing to stdout
  fails (full disk, a closed pipe such as `| head`), the command says
  `could not write the output` and exits 4; a truncated report is never a
  success.
- stderr carries warnings and errors, in the form `fleetrune: error:
  MESSAGE` or `fleetrune: warning: SITE: MESSAGE`, followed by indented
  hints. SITE is the `--label`. Without a label, `scan` names no site and the
  warning is `fleetrune: warning: MESSAGE`; `scan-all` uses the directory's base
  name (never a full path).
- A scan warns on stderr for each stale dataset in every format. The status
  line also names stale data, even on a complete scan. A saved report
  shows the decision made at scan time.
- For `json` and `markdown`, and always in `scan-all`, stderr also lists
  partial and failed checks. A partial check's warning says how many
  entries were refused and why. Text gives those details in the report.
- With `--accepted`, an entry of the file that matched nothing is a warning on
  stderr in every format, also `text`
  ([why](../guides/accept-findings.md#when-an-entry-expires-or-is-no-longer-needed)).
  With `--fail-on`, a line on stderr says how many findings were accepted and not
  counted, also when the scan passes.
- When stderr is a terminal, a "scanning DIR (read-only, offline)..." line is
  printed first, and for `json`/`markdown` a one-line summary at the end.
- By default, only `text` on a terminal uses colour. `--no-color`,
  a non-empty `NO_COLOR` or `TERM=dumb` turns it off. `report --color`
  forces colour even in a pipe. Leave out `--no-color` with it.
- `report --width=N` sets the text width to 40 to 300 columns.
  Otherwise the width is `COLUMNS` when it is a number from 40 to 300, else 100. It
  applies to reports, fleet views and every help page (`help`, `--explain`,
  `--list-checks`). FleetRune does not ask the terminal for its size, and
  most shells do not export `COLUMNS`, so `export COLUMNS` if you want the
  output to fit a narrow or wide window. Prose is re-wrapped at word
  boundaries; a value such as `8 KiB` is never split; command examples are
  never broken (they may run past the width). Table cells are never cut:
  a cell wider than its column continues on the next line, and names and
  versions give up width last. In the fleet summary a site name wider than
  its column stands on a line of its own above its row. The summary leaves
  out optional columns (PLUGINS, THEMES, SCANNED) and says so when the width is too
  small. Where a table does not fit at all, at 40 columns for example, each row becomes a
  short list of "COLUMN value". Headers are never broken in the middle of a word.
- Text and Markdown strip control and bidirectional-override characters from
  every string that came from the site, a dataset, the list or the accepted file. JSON escapes them.
- The scan JSON must stay below 8 MiB; a larger inventory is not printed
  (exit 4).

Exit codes: [all commands](exit-codes.md).

Text and Markdown show [coverage](../start/read-a-report.md#coverage)
when there is a gap or a must-use plugin lacks a version header.
[`scan --plugin-coverage`](../guides/premium-and-custom-plugins.md)
also lists plugin and theme slugs without WordPress advisory records.
`scan-all` prints the lists after each site. With `--releases` both
commands flag slugs missing from the public directories too.
Read the saved results with `report` or [`fleet coverage`](cli/fleet.md#coverage).
Text and Markdown count sites per plugin or theme. Add `--by=site` to
list sites missing an advisory record, as in CSV and JSON.
With `--wp-cli`, agency reports show the list date, age and whether
all names matched. Client reports omit those details.
They show a [work list](../start/read-a-report.md#the-work-list)
when there are open vulnerabilities. The JSON inventory keeps the individual
checks and findings. The flag `--fail-on=incomplete` changes the exit code
and warnings only.

## Partial results and reason codes

Every inventory starts its checks with `core`, `plugins`, `themes`, `composer`,
`advisories`. [Format 1.2](inventory-schema.md#what-12-adds) adds `core_checksums`
last. Each has a status and a reason.

| Status | Meaning | Makes the inventory `partial`? |
| --- | --- | --- |
| `ok` | Finished. Reason is `null`. | no |
| `partial` | Finished, but something eligible was skipped, limited or could not be compared. The list may be incomplete. | yes |
| `failed` | No usable result for this check. | yes |
| `skipped` | Not requested, or no `composer.lock` for `composer`. Applies to `composer`, `advisories` and, since 1.2, `core_checksums`. | no |
| `stale` | `advisories` only: the dataset was fetched, or the feed last updated, longer ago than `--max-advisory-age`. It was still used. | no |

The inventory `status` is `partial` exactly when some check is `partial` or
`failed`. That gives 1 by default, 6 with
[`--fail-on=incomplete`](exit-codes.md#incomplete-coverage), or 5 when a
finding or a core file counts. A
partial inventory is a valid, usable document: the observations in it are
real, the lists may just be missing items.

When the advisories check is both stale and partial, the status is
`partial` and the reason `multiple`. The report and stderr still warn.
Check `stale` in `advisories`, each entry in `additional_advisories` and
`composer_advisories`. With [several WordPress files](matching.md#several-wordpress-datasets),
the status line gives each source and download date.

Each check also has a `skipped` array: how many entries it refused, by
reason (`special_file`, `symlink_skipped`, `unreadable`, `unsafe_entry`), for example
`[{"reason": "unsafe_entry", "count": 2}]`; `[]` when nothing was refused.
The names of refused entries are never output.

| Reason | Typical cause | What to do |
| --- | --- | --- |
| `release_mismatch` | `version.php` differs from the supplied file | Check the release, locale and `version.php` before trusting the comparison |
| `version_mismatch` | Checksum file for another core release | Get the file for the installed version and locale |
| `locale_mismatch` | Cannot select a package locale | Check the locale or give one file |
| `no_checksums_for_version` | No response for this release in the directory | Add a file for the installed version |
| `not_enabled` | Optional check not requested, such as `composer` or `core_checksums` | Nothing, or add the flag |
| `no_dataset` | `advisories` without `--advisories` | [Fetch a dataset](../guides/vulnerability-data.md) and pass it |
| `stale_collection` | The inventory was older than `--max-collection-age` when compared | Scan a fresh copy. The comparison is partial (exit 1). With several reasons look for `collection_stale` in the JSON |
| `stale_dataset` | No fetch for over 7 days, a feed that stopped updating, or a wrong clock (a dataset dated more than 24 hours after the scan) | `fleetrune-advisories fetch`; `fleetrune-advisories inspect` says which rule applies. The status is `stale`, not `partial`, and the exit code changes only with `--fail-on=incomplete` |
| `optional_not_found` | No `composer.lock` with `--include-composer=if-present` (format 1.2) | No gap. Use `--include-composer` if you expect a lockfile |
| `not_found` | Wrong `--content-dir`, or `wp-config.php` moves wp-content (`WP_CONTENT_DIR`): when a standard layout has neither plugins nor themes, the report and a warning suggest `--content-dir=PATH`; `plugins/` or `themes/` missing; `version.php` missing in a given core dir; no `composer.lock` with `--include-composer` (then the composer check is `skipped`, not `failed`) | Check the layout with `--dry-run`. Normal for some setups |
| `unreadable` | Scanning as a user who cannot read some plugin folders, or an I/O error | Run as the site's user, or scan a snapshot ([Permissions](../security/permissions.md)). The report names the top directory. For individual entries [find them](#find-what-could-not-be-read) |
| `symlink_skipped` | A plugin, theme or `mu-plugins` file that is a symlink (shared plugins, deploy tools) or another Windows reparse point, including a data deduplication tag. It is not followed | Find it with `find DIR/wp-content/plugins DIR/wp-content/mu-plugins DIR/wp-content/themes -maxdepth 2 -type l` (adjust for Bedrock). Scan the link target as its own site, or replace the link in a snapshot; see [sites deployed with a current symlink](../guides/bedrock-and-symlinks.md#sites-deployed-with-a-current-symlink) |
| `unsafe_entry` | A name outside `[A-Za-z0-9._-]` (spaces, non-ASCII, shell characters), or a folder where a file should be, or the reverse | `ls -b` the directory; rename or remove the entry, or accept that it is not listed |
| `special_file` | A FIFO, socket or device among the plugins or themes, or a Windows file marked offline | Find it with `find DIR/wp-content -type p -o -type s`; remove it, or scan a snapshot |
| `limit_reached` | Over 10,000 directory entries, 5,000 components, 20,000 findings, `composer.lock` over 16 MiB, `version.php` over 64 KiB | Usually a directory full of something else (backups, cache) in `plugins/`. Scan a snapshot; limits cannot be raised |
| `malformed` | Metadata is there but cannot be parsed: `version.php` without `$wp_version`, a broken `composer.lock` or `style.css` | Look at that file; often an unfinished upload |
| `slug_guess` | A component scan used the folder name for lack of a usable `Text Domain` | Check the installed slug and give `--slug=NAME`. The plugin or theme check is partial |
| `unknown_version` | No `Version:` header; `Version: latest`, spaces or escape codes in it; a computed `$wp_version` (a modified or obfuscated `version.php`) | Check the component's real version by hand, then [see what to do](../guides/accept-findings.md#checked-by-hand-and-the-scan-stays-partial) |
| `undetermined` | `advisories` only: the version of a component that has advisories is unknown or a branch such as `dev-main`, only the Composer dataset was given, the core version is unknown, or the plugins or themes list is missing | Check each "could not be checked" component by hand; the JSON lists them in `advisories.undetermined` and `composer_advisories.undetermined`. Such a component has no finding to accept: [what then](../guides/accept-findings.md#checked-by-hand-and-the-scan-stays-partial) |
| `deadline_exceeded` | Very slow or network storage: the scan took over 30 seconds | Scan a local snapshot |
| `multiple` | More than one of the above in one check | Read the report and `checks[].skipped` in the JSON; check each component it names |

For [core checksums](../guides/core-checksums.md), **Core files** lists
differences, missing files, oversized files and paths left unread at a limit.
Expected exclusions count together. A completed comparison is `ok`.
A refusal, limit, unknown version or unmatched release or locale gives
`partial`. If `version.php` differs, `core_checksums.reason` is `release_mismatch`.
The scan is partial. The other results stay in the report.

The hostile fixture shows several at once:

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan testdata/sites/hostile --format=json > /dev/null
fleetrune: warning: core check is partial (unknown_version): one or more versions are missing or not in a recognised format: WordPress core has no usable version.
fleetrune: warning: plugins check is partial (multiple): more than one kind of problem occurred, such as skipped symlinks, special files or unsafe names, unreadable files, limits or unknown versions: ansi-version (plugin) has no usable version, bad-utf8 (plugin) has no usable version, huge (plugin) has no usable version, long-values (plugin) has no usable version. 2 plugin folders or files were not inspected (2 with names outside the safe character set, or folders in place of files). They are not listed below and were not checked for vulnerabilities. Rename or resolve them and rescan, or check them by hand.
fleetrune: warning: themes check is partial (malformed): metadata was present but could not be parsed.
```

(With `--label`, each warning names the site: `fleetrune: warning: Acme
Ltd: ...`. `scan-all` always names it, by label or directory name.)

### Find what could not be read

For a top directory such as `wp-content/themes` the warning, text
and Markdown give the directory and suggest checking permissions.
The inventory keeps [the directory](inventory-schema.md#what-12-adds).

For entries inside it, `unreadable` and `unsafe_entry` give only a number ("1 plugin folder or file was not
inspected (1 unreadable)"), never the names: they come from the site. To find the entries that you
cannot read, run this as the user that scans, with the directory of the site in place of
`testdata/sites/standard` (`web/app` in place of `wp-content` for Bedrock). It prints nothing when
everything can be read:

```sh
find testdata/sites/standard/wp-content -maxdepth 3 ! -type l \( -type d ! -exec test -r {} -a -x {} \; -o ! -type d ! -exec test -r {} \; \) -print -prune
```

It works with the `find` of Linux and of macOS. GNU `find` also has `! -readable`, which macOS does
not. A folder needs both rights, to read (`r`) and to enter (`x`). For a user of its own, such as
`fleetrune` under systemd, put `sudo -u fleetrune` in front. Do not make the files readable for
everybody to fix it: scan as the owner of the site, or a [snapshot](../guides/scan-a-snapshot.md).

Themes: a folder with a `style.css` is a theme even without a `Theme Name`
header (WordPress lists it as broken; FleetRune lists it). A folder with no
`style.css` at either level is not a theme and produces no record.

## The same from the program

`fleetrune scan --list-checks` prints the checks, their limits and the official
wording of every reason code:

<!-- BEGIN GENERATED: scan --list-checks -->

```text {class=flow}
Checks, in output order (CORE and CONTENT are the detected or given directories). With --component,
core and the other component type are skipped. Read DIR/style.css and DIR/*.php except
wp-config.php.

  core        CORE/wp-includes/version.php, first 64 KiB.
              status: ok, partial, failed

  plugins     CONTENT/plugins/*.php, CONTENT/plugins/*/*.php, CONTENT/mu-plugins/*.php and
              CONTENT/mu-plugins/*/*.php, first 8 KiB each. At most 10,000 directory entries and
              5,000 components per scan.
              status: ok, partial, failed

  themes      CONTENT/themes/*/style.css (and */*/style.css where the first level has none), first
              8 KiB each. Shares the limits above.
              status: ok, partial, failed

  composer    DIR/composer.lock with --include-composer or --component. Refused above 16 MiB. Shares
              the component limit.
              status: ok, partial, failed; skipped when not requested

  advisories  The --advisories datasets, outside DIR; each refused above 256 MiB or 500,000 records.
              At most 20,000 findings.
              status: ok, partial, failed, stale; skipped without --advisories

  core_checksums Since format 1.2. Listed core files under CORE, only with --core-checksums. Up to
              128 MiB in total.
              status: ok, partial, skipped when not requested

Status: ok = finished. partial = finished, but something was skipped, limited or could not be
compared; the inventory becomes partial (exit code 1); refused entries are counted in
checks[].skipped. failed = no usable result for this check. An unavailable list is null, never
empty. skipped = not requested or no composer.lock. stale = the advisory dataset is older than its
age limit; it is still used. A scan that runs past 30s stops reading; unfinished checks become
partial.

Reason codes (checks[].reason):
  not_enabled        This optional check was not requested.
  no_dataset         No advisory dataset was given, so no vulnerability check was run.
  stale_dataset      The advisory dataset is older than the allowed age; advisories published since
                     it was fetched are missing.
  stale_collection   The collection is older than the allowed age. Scan the site again.
  optional_not_found The site has no composer.lock. The Composer check was optional.
  not_found          An expected file or directory was not found.
  unreadable         A file or directory could not be read (permissions or an I/O error).
  symlink_skipped    One or more symbolic links were not followed.
  unsafe_entry       One or more entries were skipped because their name has characters outside the
                     safe set, or because a folder stands where a file should be (or the reverse).
  special_file       One or more special files (FIFOs, sockets or devices) were found where plugins,
                     themes or their files belong; they are never opened.
  limit_reached      A size, count or time limit was reached, so the list may be incomplete.
  malformed          Metadata was present but could not be parsed.
  slug_guess         The component slug is a guess from the folder name. Check the installed slug by
                     hand.
  unknown_version    One or more versions are missing or not in a recognised format.
  undetermined       Some installed versions could not be compared with the advisory data.
  deadline_exceeded  The scan ran out of time before this check finished.
  version_mismatch   The checksum file is for another release. Fetch the file for the installed
                     version and locale.
  locale_mismatch    No checksum file matches the package locale. Fetch the file for the installed
                     version and package locale.
  release_mismatch   wp-includes/version.php differs from the supplied file. Either the file is for
                     another release or locale, or version.php was changed. Verify the release and
                     locale before trusting the comparison.
  no_checksums_for_version The directory has no checksum file for the installed version. Fetch it
                     and scan again.
  multiple           More than one kind of problem occurred, such as skipped symlinks, special files
                     or unsafe names, unreadable files, limits or unknown versions.
```

<!-- END GENERATED -->
