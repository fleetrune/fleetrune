---
title: "fleetrune fleet"
description: "Questions across saved inventories: summary, find, components, findings and diff, in text, Markdown, CSV and JSON."
weight: 30
---

# fleetrune fleet

Answers questions about all your sites from saved inventories, without touching
a site.

<!-- BEGIN GENERATED: help fleet -->

```text {class=flow}
Usage: fleetrune fleet COMMAND FILES-OR-DIRS... [flags]

Works on saved inventories (fleetrune scan --format=json), never on sites.
A directory argument stands for the *.json files directly in it: sorted,
regular files only (symlinks are not followed), hidden files skipped, no
subdirectories. Files that fail to load are listed on stderr and skipped
(exit code 1); if none load, the exit code is 4.

Commands:
  summary    FILES...                 one row per site: WordPress, counts, findings, status
  find       SLUG-OR-GLOB FILES...    which sites have a component, at which version
               --type=plugin|theme|composer|core|any   (default: plugin, or
                                      composer when the query has a '/')
               --version='<8.2.1'     only versions matching (<, <=, >, >=, =, !=);
                                      a bare version such as 8.2 means =8.2.
                                      Give it once; for a range, run one command
                                      per comparison
  components FILES...                 every component and the versions in use
               --drift                only components with more than one version
  findings   FILES...                 every possible known vulnerability: those
                                      known to be exploited first, then the worst
               --min-severity=low|medium|high|critical  (or informational:
                                      also list informational notices). What is
                                      known to be exploited is always listed
               --fail-on=low|medium|high|critical|exploited
                                      exit code 5 when hit; high,exploited means
                                      either. Counts every open finding, also
                                      those that --min-severity leaves out of the
                                      list (informational notices count only for
                                      exploited). Exit code 1 when a site was
                                      not, or only partly, checked: no advisory
                                      result, a partial scan, Composer packages
                                      listed but not checked, or, for exploited,
                                      a scan without --exploited. stderr names
                                      the sites
  diff       BEFORE.json AFTER.json   what changed between two scans of one site

Common flags: --format=text|markdown|csv|json  --no-color

Findings accepted at scan time (scan --accepted) are counted and listed apart
from the open ones and never count for --fail-on. An acceptance that has
expired since the scan no longer counts here. diff reports findings that were
accepted, acceptances that expired or were withdrawn, and findings that are
now known to be exploited, between the scans.

The views print the attribution the advisory data requires; keep it in every
copy you pass on. JSON: the "attribution" field. CSV: the last column of
findings and diff (once per text, on the first row it covers), and on stderr.
fleet diff warns on stderr when BEFORE is newer than AFTER or the labels differ.

Workflow: scan every site into one dated directory, then ask questions
across all of them.

  out="$HOME/fleetrune/$(date +%F)"
  fleetrune scan-all --out="$out" --advisories="$HOME/fleetrune/advisories.json" \
    /srv/www/acme /srv/www/bakery
  fleetrune fleet summary "$out"
  fleetrune fleet findings "$out" --min-severity=high

Zero-day morning ("is anyone below the fixed version?"):
  fleetrune fleet find contact-form-7 "$out" --version='<6.0.2'

After a maintenance window:
  fleetrune fleet diff "$HOME/fleetrune/2026-12-08/acme.json" "$out/acme.json"

Version filters in fleet views use simple numeric ordering for display; the
vulnerability matching in scan uses PHP's version_compare rules.
```

<!-- END GENERATED -->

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
fleetrune: warning: --fail-on=critical: not checked for vulnerabilities: dental. Scan with --advisories=FILE
fleetrune: warning: --fail-on=critical: Composer packages listed but not checked: events. Scan with the Composer dataset as well: --advisories can be given twice
fleetrune: warning: --fail-on=critical: only partly checked: clinic
```

Sites whose Composer packages were listed but not checked are named too, as are those where
only the packages were checked, and with `exploited` those scanned without the list.

The two warnings alone would give exit code 1: a site that was not checked is not a
pass ([exit codes](../exit-codes.md#fleetrune-fleet)).

## Inputs

- Every file is strictly validated as an inventory (unknown fields,
  duplicate keys, broken grammars and files over 8 MiB are refused). Files are
  opened without following symlinks and without blocking (a FIFO is refused at
  once). At most 5,000 files per command.
- A site's name is its `label`, else the file name without `.json`, with
  control and invisible characters removed and runs of spaces collapsed (at
  most 100 characters). Duplicate names get ` (2)`, ` (3)`. Keep one inventory
  per site in a directory (date the directories), or `summary` will count the
  same site twice.
- Flags may come before or after the file arguments, but the subcommand must
  come first.

## summary

One row per site: WordPress version, component counts, findings by severity,
status, scan date and age, dataset age. Below that, the top vulnerable
components and the WordPress versions in use.

With `--exploited` at scan time, an EXPLOITED column counts the findings that are
[known to be exploited](../../guides/known-exploited.md), and those sites come first. `-` (`null` in
JSON) means that the site was scanned without the list, so nothing is known. A line says on how
many sites Composer packages were checked, and names the sites where they were only listed.

The status is the inventory's own, `complete` or `partial`, with a line
explaining `partial`. The `file` field (JSON and CSV) is the path as you gave
it, or only the file name when you gave an absolute path, so a shared CSV does
not reveal your home directory.

## find

- The pattern may contain `*`, which matches any run of characters
  including `/` (for Composer names like `wpackagist-plugin/*`). Matching is
  ASCII case-insensitive. Allowed characters: letters, digits, `. _ - / *`.
- `--type=core` matches WordPress core (slug `wordpress`).
- `--version` takes `<`, `<=`, `>`, `>=`, `=`, `==` or `!=` followed by a
  version; no operator means `=` (`--version=8.2` is exactly 8.2). The
  version must start with a digit (or `v` and a digit) and have no empty
  parts; anything else (`~8.2`, `8..2`, `-1`) is a usage error, exit 2.
  Quote it in the shell (`--version='<6.0.2'`). A second `--version` is a usage
  error too: for a range, run one command per comparison and keep the sites that
  are in both results.
- The version filter uses display ordering (numeric parts as numbers,
  `dev < alpha < beta < RC < release < pl`), not the advisory matcher.
  Components whose version is unknown are always shown, with a note, because
  they cannot be excluded.
- A site whose list for the asked type is not available is reported, for
  example "2 sites could not answer because their plugin list is missing:
  bakery, clinic."

## findings

Findings are grouped by advisory: known to be exploited and malicious packages first, then by
severity. `--min-severity` never hides what is known to be exploited.

Informational notices (advisories with no severity rating) are never
counted as vulnerabilities: the summary and findings totals leave them out
and say how many there are, `TOP VULNERABLE COMPONENTS` skips them, and
`--fail-on` ignores them. The CSV summary has an `informational` column.

Accepted findings ([`--accepted`](../../guides/accept-findings.md)) have a list of
their own after the open ones, with reason and expiry date. `summary` counts them in
an ACCEPTED column, `find` next to the open count. The three views compare the
expiry date with today, so an acceptance that has run out since the scan no longer
counts. Without accepted findings, text and Markdown look as before.

## diff

Shows updated, added and removed components, and resolved and new findings.

With accepted findings it also shows which findings were accepted between the two
scans, whose acceptance expired, and which are still found but no longer accepted.
It compares the scans as they were, whatever today's date is.

Findings in both scans that are known to be exploited only in the second are listed as
`now exploited`, or as `suspended` when an acceptance no longer counts for that reason. Only
what both scans checked is compared: when one of them had no Composer dataset, findings about
packages are left out and a note says so.

`diff` notes when the two inventories used different advisory data (then
some finding changes come from the data, not the site). It warns on stderr
when the labels differ (probably two different sites) and when BEFORE was
scanned after AFTER (arguments swapped); the diff is still printed.

## Order, CSV and attribution

Text and Markdown views, and the text and Markdown report of `scan`, list
names in natural order: `plugin-2` before `plugin-10`, `shop-9` before
`shop-10`. JSON and CSV keep byte order ([sorting](../inventory-schema.md#sorting)), so
scripts and diffs are not affected.

CSV output has a header row and one record per line. A cell that starts
with `=`, `+`, `-`, `@`, a tab or a carriage return (after optional spaces)
gets a leading `'` so spreadsheet programs do not run it as a formula
(`TestCSVInjection` in `internal/fleet`).

Every view that shows or counts findings carries the attribution that the data
licence requires; keep it in copies you pass on. Where it is in each format:
[licence and attribution](../../guides/vulnerability-data.md#licence-and-attribution).

With CSV it is also printed on stderr, as `fleetrune: note: attribution
required by the advisory data source ...`.
