---
title: "Exit codes"
description: "What every command returns, and how to handle it in scripts and pipelines."
weight: 40
---

# Exit codes

Three rules cover most scripts. 0 and 1 mean you have a result; 1 says it may
be incomplete. 5 means `--fail-on` was hit. Anything else means there is no
result to trust. Messages never print the exit code; `echo $?` shows it.

<!-- BEGIN GENERATED: help exit-codes -->

```text {class=flow}
Exit codes

fleetrune scan
  0  Scan complete for every selected check. Findings do not change this
     unless --fail-on is given.
  1  Partial: an inventory was written, but a check could not finish (an
     unreadable or missing directory, a skipped symlink, a limit, an
     uncomparable version). Treat the lists as possibly incomplete; the
     report says which check and why.
  2  Invalid usage: unknown flag, bad value, missing or non-directory DIR,
     unsafe --core-dir/--content-dir, dataset, --exploited list or accepted
     file inside DIR, or one that is unreadable, invalid or oversized.
     Nothing is written to stdout.
  3  No supported WordPress layout found, or two installations found and none
     chosen. Nothing is written to stdout; the message says what was looked
     for and which --core-dir/--content-dir to try.
  4  Cannot scan: DIR is /, your home directory or above it; DIR cannot be
     opened; the platform cannot confine reads (Windows); or no usable result.
     Nothing is written to stdout.
  5  --fail-on was given and at least one open finding is at or above that
     severity or, with exploited, known to be exploited. Findings accepted with
     --accepted do not count until the acceptance expires, or the vulnerability
     is known to be exploited and the entry does not allow for that. The full report is still
     written. When the scan is also partial, 5 wins over 1: the threshold is the signal a pipeline
     acts on.

fleetrune scan-all
  0  Every site scanned completely and written.
  1  At least one scan was partial. With --missing: a site has no result.
  2  Invalid usage, --out inside a site, or an invalid advisory dataset,
     --exploited list or accepted file.
  4  At least one site could not be scanned or its inventory not written.
  5  --fail-on hit on at least one site. Precedence: 5, then 4, then 1.

fleetrune fleet ...
  0  All inputs loaded.
  1  Some files or directories skipped (listed on stderr). With fleet findings
     --fail-on also: a site has no advisory result, its scan was partial, its
     Composer packages were listed but not checked, or, for exploited, it was
     scanned without --exploited. With fleet diff --fail-on also: any of these
     that the old scan did not have, a site that was not scanned now or could
     not be compared, a finding that could not be checked again, or another
     plugin or theme that composer.lock names and the scan did not find. Nothing
     that counts was found, but not everything was checked.
  2  Invalid usage, or no subcommand.
  4  No inventory could be loaded.
  5  --fail-on hit (wins over 1): with fleet findings by an open finding, with
     fleet diff by one that is new, counts again or became known to be exploited.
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

fleetrune report FILE
  0  The report was printed, whatever it says.
  2  Invalid usage.
  4  The file is missing or not a valid inventory.

fleetrune validate FILE
  0  Valid.
  2  Invalid usage.
  4  Not a valid inventory or accepted file.
```

<!-- END GENERATED -->

The sections below add the exact conditions.

## fleetrune scan

| Code | Meaning | stdout |
| --- | --- | --- |
| 0 | Complete for every selected check (findings do not change this without `--fail-on`). Also: `--dry-run`, `--explain`, `--list-*`. | report |
| 1 | Partial: some check is `partial` or `failed`. | report |
| 2 | Invalid usage; `DIR` missing or not a directory; bad `--core-dir`/`--content-dir`/`--label`; a dataset, exploited list or accepted file inside `DIR`, or unreadable, invalid or over limits; two datasets for the same components; a Composer dataset without `--include-composer`; `--accepted` or `--exploited` without `--advisories`; `--fail-on` with `exploited` but without `--exploited`. | empty |
| 3 | No supported layout, or two found and none chosen, or `--core-dir` without `wp-includes/version.php`. | empty |
| 4 | Cannot scan: `/`, home or above; `DIR` cannot be opened or its path is longer than the OS accepts; unsupported OS; output over 8 MiB; writing to stdout failed; internal error. | empty (or truncated, for a write failure) |
| 5 | `--fail-on` hit by a finding that is not accepted, or whose acceptance has expired or is [suspended](../guides/known-exploited.md#accepted-findings). Wins over 1. | report |

## fleetrune scan-all

The codes of `scan` for the whole run, the most serious one winning: 5, then 4,
then 1, then 0. Code 4 also covers a site that could not be written and a failed
stdout. Code 2 stops the run before the first site.

`--missing` scans nothing: 1 when a site on the list has no usable result in `--out`, 0 when every one has, 4 when the folder
cannot be read.

An accepted file never makes a scan pass that is partial: code 1 stays 1. Without
`--fail-on` it changes no exit code, except to 2 when the file cannot be used.

## fleetrune fleet

`fleetrune fleet` without a subcommand prints its help on stderr and exits 2;
`fleetrune fleet --help` prints it on stdout and exits 0.

Every command exits 1 when a file, or a directory without any inventory in it, was skipped.

`fleet findings --fail-on` passes (code 0) only when every loaded site was checked.
Code 1 means that some site was scanned without `--advisories`, its advisory check
failed, or its scan was partial, for any reason: `scan --fail-on` exits 1 for the
same site. It also means that Composer packages of a site were listed but not checked,
because there was no dataset for them. `scan --fail-on` exits 0 for such a site, and its
report says that they were not checked. With `exploited` it also means that a site was
scanned without `--exploited`. Lines on stderr name the sites. Data that was stale at scan time does not
change the code, as in `scan`. Without `--fail-on` none of this changes the code.

`fleet diff --fail-on` asks what got worse. Code 5 needs something new: an open finding
at the level that the old scan did not have, that was accepted then, or that had a lower severity, or, with
`exploited`, a finding that became known to be exploited. Code 1 means that less was checked than in the old
scan: a site was not scanned now or could not be compared, has a gap from the list above that the old scan did
not have, has a finding that could not be checked again, or has another plugin or theme that only
`composer.lock` names. A gap that both scans have is named on stderr
and does not change the code. Details: [two directories](cli/fleet.md#two-directories).

`fleet brief` ends with 0 also when sites were not or only partly checked: the brief itself says so. 1 means that
a file or folder was not read, so that sites are missing; that includes symbolic links and names such as `a.JSON`. With `--names-for`, 4 also means that the inventories do not
make that brief, and 2 that there is no terminal. `fleet check-answer` ends with 0 only when the answer matches the brief,
and with 4 when it does not or when a file cannot be used; nothing is on stdout then. 2 is invalid usage,
or `--names-from` without a terminal.

## fleetrune report

0 when the report was printed, whatever it says. 2 for invalid usage, 4 for a directory or a file that is
missing or not a valid inventory, or when writing to stdout fails.

## fleetrune validate, schema, help, version

`validate` as above, with code 4 when at least one of several files is invalid.
`schema`, `help` and `version`: 0, or 2 for usage errors, or 4 when writing to
stdout fails.

## fleetrune-advisories

| Code | Meaning |
| --- | --- |
| 0 | Success. Also when `inspect` prints `STALE`: the dataset is old but valid |
| 2 | Invalid usage (also no command), or an input or output path that cannot be used (missing or read-only directory, a FIFO for `--in`) |
| 3 | API key missing, malformed or rejected |
| 4 | Network or feed server error, including rate limiting (HTTP 429) and timeouts; interrupted by Ctrl-C or SIGTERM; writing to stdout failed |
| 5 | Invalid or oversized feed or dataset |
| 6 | Writing the dataset to disk failed (full disk, I/O error); the previous dataset, if any, is unchanged |

## fleetrune-upload

| Code | Meaning |
| --- | --- |
| 0 | Every report was stored, was already there or is marked `skip`. In a preview: every report is ready to be sent |
| 1 | At least one report was not sent and needs your attention: not in the sites file, another label, no decision on Composer packages, invalid, or refused by the service. The other reports were handled |
| 2 | Invalid usage, or the argument or the sites file cannot be used. Nothing was sent |
| 3 | The token is missing, malformed or not accepted, or others can read the token file |
| 4 | The service could not be reached, reported an error, redirected or asked to wait too long; something else answered at the address; interrupted; writing to stdout failed. Read the message, then run it again |

The highest code wins, so after 3 or 4 read the output for reports that also need
attention.

## In a pipeline

A step that should fail only on findings and accept partial scans:

<!-- docs-check: skip (fragment: "..." stands for your scan arguments) -->
```sh
code=0; fleetrune scan ... || code=$?; [ "$code" -eq 1 ] && code=0; exit "$code"
```

Complete templates: [run it in CI](../guides/ci.md).
