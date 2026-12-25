---
title: "Exit codes"
description: "What every command returns, and how to handle it in scripts and pipelines."
weight: 40
---

# Exit codes

For a scan, 0 and 1 mean you have a result. With 1 it may be partial.
5 means a finding or core file met your threshold. 6 means you asked for
[complete coverage](#incomplete-coverage) and the scan has gaps.
Keep the report in both cases. Read the exit code with `echo $?`.

## Same number, different tool

| Exit | Command | What it means |
| --- | --- | --- |
| 3 | `fleetrune scan` | No single WordPress layout selected. With `--component`, core found or no single plugin or theme identified |
| 3 | `fleetrune-advisories fetch` | API key missing, malformed or rejected |
| 3 | `fleetrune fleet updates --since` | Stale release data |
| 3 | `nightly.sh` | Old or wrongly dated data |

## Which code wins

When several results apply, read each row from left to right.
The first code that applies wins.

| Command | Precedence |
| --- | --- |
| `scan` | `5 > 6 > 1` |
| `scan-all` | `5 > 4 > 6 > 1` |
| `fleet findings` | `5 > 6 > 1` |
| `fleet updates --since` | `5 > 3` |
| `nightly.sh` | `5 > 4 > 6 > 3 > 2` |

With [`--notify`](../guides/schedule.md#without-mail), invalid settings
give 2 before any copy or scan. A failed post overrides the nightly code
with 2. In both cases the comparison stays at the last reported run.

Remember the nightly order as **new alert (5), less checked (4), gaps changed (6), old data (3), job error (2)**.

## All programs at a glance

One row for each program and each [example script](../start/install.md#get-the-example-scripts).
An empty cell is a code that it does not use. The sections below have the exact conditions.

| Program | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `fleetrune scan` | complete | partial | usage, or a release file, dataset, WP-CLI list, exploited list or accepted file that cannot be used | no WordPress layout or no single component | cannot scan | finding or checksum threshold hit | `--fail-on=incomplete` hit |
| `fleetrune scan-all` | every site complete | a scan partial; with `--missing`, a site has no result | as `scan`; nothing is scanned | | a site not scanned (also no WordPress) or not written | finding or checksum threshold hit on a site | `--fail-on=incomplete` hit on a site |
| [`fleetrune rematch`](cli/rematch.md) | all complete | partial, including a stale collection | usage, data files or output directory | | no valid input, an invalid inventory, a collection more than 24 hours ahead or output failure | | |
| `fleetrune fleet` commands, `fleet brief` | everything read | a file or folder skipped, a site missing with `--sites`, or with `--fail-on`, not everything checked | usage | stale release data with `updates --since` | no usable input, unknown client ID or unreadable `--since` | finding or checksum threshold hit, or new update from fresh data with `updates --since` | `findings --fail-on=incomplete` hit |
| `fleetrune fleet check-answer` | the answer matches the brief | | usage | | it does not, or a file cannot be used | | |
| [`fleetrune accept`](cli/accept.md) | listed or saved | | usage or invalid decision or list during an edit | | cannot load the inventory, list, lock or write | | |
| `fleetrune report`, `fleetrune validate` | printed, or valid | `report --sites` found a site without a scan | usage | | missing or invalid file, also an invalid accepted file for `validate` | | |
| `fleetrune schema`, `help`, `version` | printed | | usage | | writing the output failed | | |
| `fleetrune-advisories` | success, also when `inspect` says `STALE` | `inspect --fail-if-stale`: the file is valid, but `STALE` | usage, or a path that cannot be used | API key missing or rejected | network or feed server | invalid feed or dataset | writing the dataset failed |
| [`fleetrune-upload`](#fleetrune-upload) | ready, sent or skipped as requested | a report needs attention | usage, path or sites file | token problem | service, interruption or output failure | | |
| `fetch-data.sh` | refreshed | | missing program or wrong arguments | as `fleetrune-advisories` | as `fleetrune-advisories` | as `fleetrune-advisories` | as `fleetrune-advisories` |
| `check-sites.sh` | as `scan-all` | as `scan-all` | stopped before the scan: a program, a list, the data or a label | | as `scan-all`, also a site whose copy failed | | |
| `nightly.sh` | nothing to report | | could not run, compare or notify | stale or wrongly dated data, including stale releases with `ALERT_ON=updates` | less checked, a site not checked (also one taken off the list), or copy warnings alone with `ALERT_COPY_WARNINGS=1` | new finding, higher risk, ended acceptance, core difference or new update from fresh data with `ALERT_ON=updates` | a gap appeared or went away with `FAIL_ON_INCOMPLETE=1` |
| [`notify.sh`](../guides/schedule.md#without-mail) | delivered (2xx), quiet or `--check` passed | delivery unconfirmed | invalid settings or missing curl | | | | |
| `upload-nightly.sh` | ready or sent, nothing new | no site checked or upload failed | check, options or list unusable | as `nightly.sh` | as `nightly.sh` | as `nightly.sh` | as `nightly.sh` |
| `setup-collector.sh` | made the key, printed the lines or verified the login | key generation, output or verification failed | usage, unsafe path, port or address list, invalid public key | | | | |
| `snapshot-rsync.sh`, `snapshot-sftp.sh` | copied | the copy failed; an earlier copy stays as it was | usage | | | | |

Every `fleetrune` command also ends with 4 when writing its output fails. `check-sites.sh` runs
`scan-all` without `--fail-on`, so it never ends with 5 or 6. The copying scripts stop at the first
command that fails, and then can also end with that command's code: anything but 0 means that
the copy was not made.

<!-- BEGIN GENERATED: help exit-codes -->

```text {class=flow}
Exit codes

fleetrune scan
  0  Scan complete for every selected check. Findings do not change this
     unless --fail-on is given. Available releases and stale release data
     do not change scan exit codes.
  1  Partial: an inventory was written, but a check could not finish (an
     unreadable or missing directory, a skipped symlink, a limit, an
     uncomparable version). Treat the lists as possibly incomplete; the
     report says which check and why. Also when a requested core comparison
     has no matching file or version.php differs. A guessed component slug
     or a branch left unchecked after its review expires also gives 1.
  2  Invalid usage: unknown flag, bad value, missing or non-directory DIR,
     unsafe --core-dir/--content-dir, dataset, --releases file, --exploited list, accepted file,
     --wp-cli list or --core-checksums file inside DIR, or one that is unreadable, invalid or
     oversized. Also a bad --advisory-age or a branch review more than 12 months ahead.
     Nothing is written to stdout.
  3  No supported WordPress layout found, or two installations found and none
     chosen. Nothing is written to stdout; the message says what was looked
     for and which --core-dir/--content-dir to try. With --component,
     no single plugin or theme could be identified, or core was found.
  4  Cannot scan: DIR is /, your home directory or above it; DIR cannot be
     opened, the platform cannot confine reads or there is no usable result.
     Nothing is written to stdout.
  5  With --fail-on=checksums, a listed core file differs or is missing.
     This includes version.php. A hit wins over a partial scan.
     For vulnerability thresholds, at least one open finding is at or above that
     severity or, with exploited, known to be exploited. Findings accepted with
     --accepted do not count until the acceptance expires, or the vulnerability
     is known to be exploited and the entry does not allow for that. The full report is still
     written. When the scan is also partial, 5 wins over 1: the threshold is the signal a pipeline
     acts on.
  6  With --fail-on=incomplete, a partial scan, no vulnerability check,
     stale data (including the exploited list), an unknown version, a
     requested check skipped, a guessed component slug, Composer packages
     listed but not checked or a plugin or theme found only in composer.lock.
     A missing must-use version header alone does not count.
     A missing composer.lock counts with --include-composer, but not
     with --include-composer=if-present.
     The report is written. Exit 5 wins over 6, and 6 over 1.

fleetrune scan-all
  0  Every site scanned completely and written.
  1  At least one scan was partial. With --missing: a site has no result.
  2  Invalid usage, --out inside a site, or an invalid advisory dataset,
     --exploited list, --releases file, accepted file, --wp-cli list or --core-checksums file.
  4  At least one site could not be scanned or its inventory not written.
     On Windows scan-all always stops here, including --dry-run and --missing.
  5  Finding or checksum threshold hit on at least one site.
  6  With --fail-on=incomplete, gaps on at least one site.
     Precedence: 5, then 4, then 6, then 1.

fleetrune rematch
  0  All comparisons complete.
  1  A partial result, including a collection older than --max-collection-age.
  2  Invalid flags, data files or output directory, or a missing WordPress source.
  4  Invalid or unreadable inventory, no inputs or output failure.
     A collection more than 24 hours ahead is skipped. The rest of the
     directory is still compared. The run ends with 4.

fleetrune fleet ...
  0  All inputs loaded.
  1  Some files or directories skipped, or sites missing with --sites.
     With fleet findings
     --fail-on also: a site has no advisory result, its scan was partial, its
     Composer packages were listed but not checked, or, for exploited, it was
     scanned without --exploited. With fleet diff --fail-on also: any of these
     that the old scan did not have, a site that was not scanned now or could
     not be compared, a finding that could not be checked again, or another
     plugin or theme that composer.lock names and the scan did not find.
     Also 1 when a rescan with different advisory data loses findings for
     unchanged versions. This applies to --fail-on for findings only.
  2  Invalid usage, no subcommand or an invalid --sites or --client-names file.
  3  fleet updates --since found stale release data. Exit 5 wins over 3.
  4  No usable input, unknown client ID or --since failed.
     Also 4 if --out-dir found no client ID or a report could not be saved.
     For a client report, an input failed or the comparison was ambiguous.
  5  --fail-on hit (wins over 1): with fleet findings by an open finding, with
     fleet diff by one that is new, counts again or became known to be exploited.
     With checksums, different or missing core files count too, only new ones
     in diff. checksums alone needs no vulnerability data.
     Also 5 with fleet updates --since=DIR for new updates from fresh data.
  6  With fleet findings --fail-on=incomplete, gaps at scan time as for scan.
     Exit 5 wins over 6, and 6 over 1. diff does not take incomplete.
  fleet brief uses 0, 1, 2 and 4 in the same way, but 1 also for links and other
  files that those commands only name. What its sites were not checked for is in
  the brief, and does not change the exit code. --names-for: also 2 without a
  terminal, and 4 when the inventories do not make that brief.

fleetrune fleet check-answer
  0  The answer matches the brief, also with a warning about bad advice.
  2  Invalid usage, or --names-from without a terminal.
  4  It does not, or one of the files cannot be used; with --names-from also: the
     inventories do not make that brief. Nothing is written to stdout.

Every command exits 4 when writing its output fails (a full disk, a closed
pipe), so a truncated file is never taken for a success.

fleetrune accept
  0  Listed or saved the decisions.
  2  Invalid flags, decision, dataset, exploited list or accepted file during
     an edit. Includes adding a finding known to be exploited from a report
     or local data without --accept-exploited.
  4  Could not read, lock or write the file, load the inventory or print the list.

fleetrune report FILE or DIR
  0  The reports were printed or saved.
  1  With --sites, a site had no current scan.
  2  Invalid usage, including mixed client IDs without --client or --out-dir,
     or an invalid --sites or --client-names file.
  4  Missing or invalid inventory, no matching client ID or output failure.

fleetrune validate FILE
  0  Valid.
  2  Invalid usage.
  4  Not a valid inventory or accepted file.
```

<!-- END GENERATED -->

The sections below add the exact conditions.

## fleetrune scan

With [`--component`](cli/scan.md#component-repositories), core and
the other component type are outside the scan. A bad slug or a site
option gives 2. Core present, no usable name or several headers give 3.
A guess from the folder name gives 1 even with `--fail-on=high,exploited`
and no matching finding. With `--fail-on=incomplete` it gives 6. A
finding that counts gives 5 in either case.

A [branch checked by hand](../guides/check-composer-packages.md#check-a-branch-by-hand)
alone no longer gives 1 or 6. After the last UTC day the scan warns
and the unchecked branch gives 1 again, or 6 with `--fail-on=incomplete`.
An undated review gives a warning only. A bad date gives 2. Findings still count.

[`accept`](cli/accept.md) gives 2 before writing if the inventory or the
local data shows exploitation and you omit `--accept-exploited`. Bad
data also gives 2. A note that exploitation could not be checked does
not change the exit code.

An invalid or repeated source limit (`--advisory-age`) gives 2.
So does a branch review more than 12 months ahead. In `scan-all`
this stops the run before the first site. A stale dataset still
gives a warning, or 6 with `--fail-on=incomplete` unless 5 applies.

An unreadable, invalid or oversized [WP-CLI list](cli/scan.md#wp-cli-lists)
gives 2 before scanning. This also stops `scan-all` before the first site.
Truncated JSON and an invalid `--max-wp-cli-age` give 2. An old list
or a name with no match gives a warning only. Missing advisory records
in [`fleet coverage`](cli/fleet.md#coverage) leave the exit code unchanged.
This holds for totals and `--by=site`. A site on `--sites` without a scan
still gives 1. An unknown `--by` value gives 2.
An unknown state does not make the scan partial. Activation never changes
severity, coverage or `--fail-on`.

Stale data on the status line is a warning. A scan can still exit 0.
Stale advisory data or an old exploited list counts for `--fail-on=incomplete`.
An unconfirmed advisory in the work list never trips a severity threshold.
An undetermined version can still make the check partial.

| Code | Meaning | stdout |
| --- | --- | --- |
| 0 | Complete for every selected check (findings do not change this without `--fail-on`). Also: `--dry-run`, `--explain`, `--list-*`. | report |
| 1 | Partial: some check is `partial` or `failed`. | report |
| 2 | Invalid usage; `DIR` missing or not a directory; bad `--core-dir`/`--content-dir`/`--label`/`--client`; a release file, dataset, exploited list, WP-CLI list, checksums or accepted file inside `DIR`, or unreadable, invalid or over limits; more than eight WordPress datasets, a repeated WordPress source or two Composer datasets; a Composer dataset without `--include-composer` or `--component`; `--accepted` or `--exploited` without `--advisories`; `--fail-on` with `exploited` but without `--exploited`. | empty |
| 3 | No supported layout, or two found and none chosen, or `--core-dir` without `wp-includes/version.php`. With `--component`, core was found or the scanner could not identify one plugin or theme. | empty |
| 4 | Cannot scan: `/`, home or above; `DIR` cannot be opened or its path is longer than the OS accepts; unsupported OS; output over 8 MiB; writing to stdout failed; internal error. | empty (or truncated, for a write failure) |
| 5 | `--fail-on` hit by a core difference, a missing core file or a finding that is not accepted, or whose acceptance has expired or is [suspended](../guides/known-exploited.md#accepted-findings). Wins over 6 and 1. | report |
| 6 | `--fail-on=incomplete` found a gap. Wins over 1. | report |

[Release comparisons](../guides/find-updates.md) never trigger `--fail-on`.
Old release data gives a warning on stderr in every format. An uncertain
identity skips that comparison without changing the exit code.
A "main file unknown" note keeps the comparison. Neither that note nor
the core branch counts change the exit code.
A file dated before 2003-01-01 UTC or more than 24 hours ahead gives 2.
Directory coverage of 99% or more
appears in the report without a warning. Lower coverage in either
directory or any other unusable release file gives 2.
The nightly script uses `fleet updates --since` for `ALERT_ON=updates`
(exit 5 for a new update from fresh data, 3 for stale data alone).

[Core checksums](../guides/core-checksums.md) give 5 with `--fail-on=checksums`
when any listed core file differs or is missing, including `release_mismatch`.
Combine with one severity or `exploited`, as in `high,exploited,checksums`.
The checksum gate needs `--core-checksums` on at least one site (otherwise 2).
The 20 paths shown per kind in text and Markdown do not limit what counts.
Without a hit, an ordinary difference or missing file alone gives 0.
A requested comparison without a matching file, a changed `version.php`,
a read error or a limit gives 1. An unusable input, including a list without
an eligible path, gives 2. A hit wins over 1.

On [Windows](limits-and-platforms.md#windows) a refused root gives 4.
This includes a site on FAT32, a junction, a profile reached by another
drive letter or a site whose long path the scanner cannot check.
A refused file option or invalid directory override gives 2. A skipped
plugin with a deduplication tag makes the scan partial (1).

### Incomplete coverage

A plugin or theme slug missing from the WordPress advisory data does not by
itself trigger this gate. [`scan --plugin-coverage`](../guides/premium-and-custom-plugins.md)
only changes the text or Markdown report and the site lines in `scan-all`.

The complete count in `fleet summary` follows STATUS. A complete scan can
still have gaps. Filtering or asking for `--work-list` leaves the exit code
unchanged. Using `--work-list` with JSON or CSV gives 2. So does using
`fleetrune-upload --details` outside a preview.

`scan`, `scan-all` and `fleet findings` take `--fail-on=incomplete`. Use it
alone or add it once to the other values, as in
`--fail-on=high,exploited,checksums,incomplete`. It gives **6** when any of
these holds for a result:

- A check was partial or failed, including a requested core comparison
  without a matching checksum file.
- Core, plugins and themes were not checked for vulnerabilities. This
  includes a scan without a dataset and one with only Composer advisories.
- A requested Composer check was skipped because `composer.lock` was
  missing, or packages were listed without a dataset for them.
  With `--include-composer=if-present` an absent lockfile is optional.
  A file that could not be read still counts.
- A plugin or theme named in `composer.lock` was missing on disk. A
  positive `missing_software` counts even in a copy without package names.
- A component scan guessed the slug from the folder name. Set `--slug`
  or check the `Text Domain` header.
- A version was unknown, even for a plugin or theme without an advisory.
  A missing Version header on a must-use plugin alone is information.
  WordPress does not require it and advisories rarely cover those plugins.
  A partial vulnerability check still counts.
- Any supplied dataset or exploited list was stale **at scan time**.
  Reading a saved inventory does not age its data again.

[Release comparisons](../guides/find-updates.md) are not a vulnerability
check and never count. A scan without `--releases`, stale release data or
a state such as `not_listed`, `not_checked_source` or `not_comparable`
gives no 6.

Optional checks left off do not count. A severity still needs
`--advisories` on a scan. The requirements for `exploited` and `checksums`
also stay in force. Bad arguments still give 2.

A gap can leave the scan status `complete`, so 1 would no longer tell you
that a scan was partial. Code 3 already means a layout problem. The separate
code 6 keeps both meanings. A finding or core file that counts still gives
5. The warning on stderr describes gaps even then. Accepting a finding
cannot close a gap.

## fleetrune scan-all

Windows gives 4 before opening the sites list or `--out`, also with
`--dry-run` and `--missing`.

The codes of `scan` for the whole run, the most serious one winning: 5, then 4,
then 6, then 1, then 0. Code 4 also covers a site that could not be written and a failed
stdout. Code 2 stops the run before the first site.

`--missing` scans nothing: 1 when a site on the list has no usable result in `--out`, 0 when every one has, 4 when the folder
cannot be read.

An accepted file never makes a scan pass that is partial: code 1 stays 1. Without
`--fail-on` it changes no exit code, except to 2 when the file cannot be used.

## fleetrune fleet

Giving both `--active` and `--inactive` gives 2. Either filter alone
changes what you see. `fleet findings --fail-on` still counts all states
on the selected sites.

With [`--sites=FILE`](cli/fleet.md#sites-without-a-scan), a site without
a current inventory gives 1, even when the current directory is empty.
Thresholds and stale release data with `--since` take precedence.
An invalid list gives 2.

An invalid client ID, grouping or `--client-names` file gives 2. `--client` selects the sites
for `--fail-on` and `--since`. A client ID absent from both inputs and the list gives 4. A client
report with mixed groups needs `--client` or `--out-dir` (exit 2).
With `--out-dir`, untagged sites give a warning. If no site has a client ID
or a file could not be saved, the command exits 4. Earlier files can remain.

With `--audience=client`, a file that fails to load stops the report with
exit 4. So does a pair of different labels, a duplicate label that prevents
comparison or a later scan given first.

`fleetrune fleet` without a subcommand prints its help on stderr and exits 2;
`fleetrune fleet --help` prints it on stdout and exits 0.

A skipped file or directory normally gives 1.

`fleet updates --since=DIR` gives 5 for a new `update_available` from
data fresh at scan time. An empty earlier directory makes every fresh
update new. Stale sites appear separately. If no fresh update is new,
the command gives 3 for any stale site in the current run, otherwise 0.
Missing release data in a current inventory, skipped current inputs or an
unsupported format give 2. An unreadable earlier directory or inventory
gives 4. Without `--since` an update alone gives 0.

`fleet check-answer` gives 4 for a direct instruction below the
[update target](brief-and-answer.md#what-check-answer-checks).

Version drift and a change of spelling alone do not change the exit code.
If `find` cannot compare a version, it stays in the results to check by hand.

For `--fail-on=checksums`, `fleet findings` counts any different or missing
core file. `fleet diff` counts only new differences or missing files. Both
give 5 on a hit. With `checksums` alone a missing advisory dataset has no effect.
A partial comparison gives 1 for `findings` and a new gap gives 1 for `diff`.
This includes a site with no matching file after a successful comparison.
The [nightly script](../guides/schedule.md) reports that loss with 4.

`fleet findings --by=site` changes the order. `--advisory` and
`--min-severity` filter the display. None changes the exit code.
A bad filter or grouping gives 2.

For vulnerability thresholds, `fleet findings --fail-on` passes (code 0) only when every loaded site was checked.
Code 1 means that some site was scanned without `--advisories`, its advisory check
failed, or its scan was partial, for any reason: `scan --fail-on` exits 1 for the
same site. It also means that Composer packages of a site were listed but not checked,
because there was no dataset for them. `scan --fail-on` exits 0 for such a site, and its
report says that they were not checked. With `exploited` it also means that a site was
scanned without `--exploited`. Lines on stderr name the sites. Stale data alone has no effect unless the threshold includes `incomplete`.
Without `--fail-on` none of this changes the code.

`fleet findings --fail-on=incomplete` checks [coverage](#incomplete-coverage)
on every loaded site, even when `--min-severity` hides every finding.
5 wins over 6, then 1. No usable input still gives 4. For a comparison use
`fleet diff` and run this check separately on the newer directory.

`fleet diff --fail-on` asks what got worse. Code 5 needs something new: an open finding
at the level that the old scan did not have, that was accepted then, or that had a lower severity, or, with
`exploited`, a finding that became known to be exploited. Code 1 means that less was checked than in the old
scan: a site was not scanned now or could not be compared, has a gap from the list above that the old scan did
not have, has a finding that could not be checked again, or has another plugin or theme that only
`composer.lock` names. A rescan with different advisory data also gives 1
when a finding disappears for an unchanged version. This applies with
`--fail-on` for findings, even with `--new-only`. A comparison of the same
collection alone does not trigger it. A gap that both scans have is named on stderr
and does not change the code. Details: [two directories](cli/fleet.md#two-directories).

`fleet brief` ends with 0 also when sites were not or only partly checked: the brief itself says so. 1 means that
a file or folder was not read, so that sites are missing; that includes symbolic links and names such as `a.JSON`. With `--names-for`, 4 also means that the inventories do not
make that brief, and 2 that there is no terminal. `fleet check-answer` ends with 0 only when the answer matches the brief,
and with 4 when it does not or when a file cannot be used; nothing is on stdout then. 2 is invalid usage,
or `--names-from` without a terminal. The codes are the same for briefs
of [format 1.0 and 1.1](brief-and-answer.md). An unsupported version or a 1.0 brief
with `spellings` or `totals.notices` gives 4. So does an answer that fails
the [check for advice below the update target](brief-and-answer.md#what-check-answer-checks).

## fleetrune report

0 when the report was printed or saved. With `--sites`, a missing scan gives 1. 2 for invalid
usage. 4 for an invalid inventory, a directory without `--audience=client`
or an output failure. [Client groups](#fleetrune-fleet) have the same
exit codes as for `fleet`.

## fleetrune validate, schema, help, version

`validate` as above, with code 4 when at least one of several files is invalid.
`schema`, `help` and `version`: 0, or 2 for usage errors, or 4 when writing to
stdout fails.

## fleetrune-advisories

| Code | Meaning |
| --- | --- |
| 0 | Success. Also when `inspect` prints `STALE`: the dataset is old but valid |
| 1 | Only `inspect --fail-if-stale`: the dataset or list is valid, but `STALE` |
| 2 | Invalid usage (also no command), or an input or output path that cannot be used (missing or read-only directory, a FIFO for `--in`), or an invalid or future `--fetched-at` |
| 3 | API key missing, malformed or rejected |
| 4 | Network or feed server error, including rate limiting (HTTP 429) and timeouts; interrupted by Ctrl-C or SIGTERM; writing to stdout failed |
| 5 | Invalid or oversized feed or dataset |
| 6 | Writing the dataset to disk failed (full disk, I/O error); the previous dataset, if any, is unchanged |

A [release fetch](cli/fleetrune-advisories.md#release-data) with a gap
of at most 1% in each directory succeeds (0). A larger gap in either
directory or more than 10% invalid rows on one page gives 5. The previous
file stays in place. A timeout gives 4. The default is 30 minutes for
releases and 5 minutes for each other source. `inspect --fail-if-stale`
gives 1 for an old release file. A generation time outside the allowed
dates above gives 5 with or without that flag.

## fleetrune-upload

`fleetrune-upload` is in the release since 0.7.0. FleetRune Cloud is in a
private pilot, by invitation ([get access](../cloud/get-access.md)).

| Code | Meaning |
| --- | --- |
| 0 | Every report was stored, was already there or is marked `skip`. A preview can still lack `--url` or have `SITE-ID` placeholders |
| 1 | At least one report was not sent and needs your attention: not in the sites file, another label, no decision on Composer packages, a component scan, rematched locally, invalid, or refused by the service. The other reports were handled |
| 2 | Invalid usage, or the argument or the sites file cannot be used. Includes `--send` without `--url` or with a `SITE-ID` placeholder. Nothing was sent |
| 3 | The token is missing, malformed or not accepted, or others can read the token file |
| 4 | The service could not be reached, reported an error, redirected or asked to wait too long; something else answered at the address; interrupted; writing to stdout failed. Read the message, then run it again |

Stale release data and a missing optional `composer.lock` do not change
the upload exit code.

The highest code wins, so after 3 or 4 read the output for reports that also need
attention.

## The example scripts

`fetch-data.sh` tries both downloads and returns the first failure.
`upload-nightly.sh` passes on 0, 3, 4, 5 or 6 from `nightly.sh` after a
successful preview or upload. If the check could not finish it gives 2.
If no site could be checked or the uploader fails, it gives 1.

[`setup-collector.sh verify`](../guides/collect.md#check-the-restriction) returns 1 both
when the key has too much access and when it could not check. Only 0 means the read
worked and the server refused the upload, parent listing, shell command,
forwarding to `127.0.0.1:22` and terminal. Use the printed `restrict` line unchanged.
A timeout, an unknown reply, a missing SSH file, a refused setting or an extra
identity gives 1. Both `verify` and `snapshot-rsync.sh` return 1 before connecting
if a jump host or a section with `IdentityFile` lacks `IdentitiesOnly yes` or
`BatchMode yes`. An invalid port or path gives 2.

For [the two systemd services](../guides/collect.md#with-systemd), `check-sites.sh --copy-only DIR`
ends with 0 when it has written the list, including any `--copy-failed` lines. A problem
making the list gives 2 and stops the scan. The second service runs `nightly.sh`.
A nonzero code makes the service fail, also for new findings.

`check-sites.sh` ends with the code of `scan-all`, or with 2 when it stops before the scan: a missing
program, a list that cannot be read or has a wrong line, no [WordPress dataset](../start/first-night.md#if-the-data-has-another-name), a label used twice. A site whose
copy failed is not scanned and gives 4, never a scan of an older copy. `nightly.sh` has its
[own codes](../guides/schedule.md). When several apply the order is 5, 4, 6, 3, 2.
[A failed copy](../guides/schedule.md#when-a-copy-fails) still gives
4 when the script rematches the last scan. A new finding at your level
in that comparison gives 5. A rematch never counts as fresh release data
for `ALERT_ON=updates`.

A failed coverage step gives 2 unless another code wins. Its warning
and the rest of the report are printed together. The copying scripts end
with 0 when the copy is complete, 2 for usage errors, and 1 or another code when it is not; then the
copy in `DEST` is the one from before. With no `--content-dir`, a missing
[default content path](../guides/scan-a-snapshot.md#a-moved-content-directory)
gives 1 from `snapshot-rsync.sh`. [Troubleshooting](../troubleshooting.md#check-sitessh-nightlysh-and-the-copying-scripts)
has their messages.

## In a pipeline

A step that should fail only on findings and accept partial scans:

<!-- docs-check: skip (fragment: "..." stands for your scan arguments) -->
```sh
code=0; fleetrune scan ... || code=$?; [ "$code" -eq 1 ] && code=0; exit "$code"
```

Complete templates: [run it in CI](../guides/ci.md).
