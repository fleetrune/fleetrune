---
title: "fleetrune rematch"
description: "Check saved inventories against local advisory data. Keep the date of the collection and record the time of the comparison."
weight: 24
---

# fleetrune rematch

Use the same matcher as [scan](scan.md) on a saved
component list. The site can be offline. For a fleet, see
[find affected sites](../../guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit).

<!-- BEGIN GENERATED: help rematch -->

```text {class=flow}
Usage: fleetrune rematch INVENTORY.json|DIR --advisories=FILE [flags]

Compare the components in a saved inventory with local advisory data. No site
files are read. DIR contributes its visible .json files, one level only.
Every inventory is validated first. Keep the originals for fleet diff.
A rematch keeps the component scope, client ID, activation states and WP-CLI
list details. It recalculates saved plugin coverage and writes at least 1.2.
Check Composer branches again against the new data.

  --advisories=FILE           local dataset for core, plugins and themes. Repeat
                              for up to eight distinct WordPress sources.
                              Each site keeps its sources in the saved order.
                              Give a file for each. Extra files are checked but
                              add no findings. A first WordPress comparison
                              uses the first file.
  --replace-advisories        use all given WordPress files in argument order
                              for every site, even when the sources change
  --composer-advisories=FILE  local dataset for the saved Composer packages
  --exploited=FILE            mark findings on this list
  --accepted=FILE             apply these rules as of the comparison date
  --max-advisory-age=AGE      mark old data stale as for scan (default 7d)
  --advisory-age=SOURCE:AGE   set one source's limit as for scan, e.g. local:30d
  --max-collection-age=AGE    older collections count as partial (default 7d,
                              also 36h or 90m).
  --out-dir=DIR               save one inventory per site as LABEL.json.
                              Use a new or empty directory outside every site.
                              Same permissions as scan-all. Unavailable on Windows.
                              Text prints one status line per site. JSON and
                              Markdown still print full reports.
  --format=text|json|markdown report on stdout (default text). JSON is one
                              inventory for a file, an array for a directory.
                              --format=md is short for --format=markdown.

Give the files for every check you want. Earlier findings, marks and advisory
data are replaced. Without stored packages Composer is not checked. File
checks and entry details are from collected_at. So are release_data and
every release object: a rematch does not compare releases again. Scan with
--releases for newer release data. matched_at dates the new comparison. scanner_version names the
build that collected the components. matched_by names the build that compared them. A rematch always
writes rematched: true. For Cloud, upload the original scan.

After a failed copy, examples/nightly.sh checks the last scan up to 7 days
old and reports new findings at your alert level. The site still counts as
not scanned. Set REMATCH_FAILED=0 to skip this comparison.

Full text and Markdown reports name both builds. They show coverage and the work list
as for scan, with data ages at matched_at. A collection up to 24 hours ahead
gets a clock warning. A collection further ahead is refused. In a directory
the other inventories are still compared. If a report exceeds the output
limit, the run stops and names the input and how many reports were written.

Exit codes: 0 complete, 1 partial, 2 bad options or data, 4 invalid inventory,
a collection more than 24 hours ahead or output failure. Findings alone do
not change the code.
rematch has no --fail-on. Use --fail-on with fleet findings on the saved results.

  fleetrune rematch before --advisories=data.json --out-dir=after
  fleetrune fleet diff before after
  fleetrune fleet findings after --fail-on=high,incomplete
```

<!-- END GENERATED -->

## One site

```sh
fleetrune rematch testdata/inventories/florist.json \
  --advisories=testdata/advisories/sample-update-advice.json --max-advisory-age=3650d \
  --max-collection-age=3650d --format=markdown
```

The report gives the collection date, its age in whole days and the fetch
date of the WordPress dataset. If the collection is ahead of the clock,
the report gives the difference in hours, rounded up. Both builds appear
in the header, even when they are the same. Each source has its own dates
and attribution.
The example uses a long limit for the dated fixture. Both age limits take
a positive duration up to 3,650 days. Exactly seven days
is within the default limit. A stale collection makes the advisory check
partial even with fresh data. Old advisory data on its own still gives a
warning without changing the exit code. `--max-advisory-age` applies to
WordPress and Composer data and the fetch date of the exploited list.
Override it for one source with `--advisory-age=local:30d` as for [scan](scan.md).

In `fleet diff`, unchanged package names, versions and groups belong to
the same collection even when the reports include release data. A
missing optional lockfile in both reports is no loss of coverage.

The result keeps `scanner_version` and `collected_at`. Each comparison
replaces `matched_by` and `matched_at`. For [Cloud](../../guides/upload-to-cloud.md)
upload the original scan. The uploader refuses rematched reports (exit 1).

The comparison replaces the findings, update advice, dataset details and
marks. An acceptance is judged on the UTC day of the comparison. A check
that needed site files keeps its original result, including skipped entries,
core differences and failures. With no saved packages, or no dataset for
them, `composer_advisories` is null. A supplied file must still be valid.

Plugin and theme activation, the WP-CLI list date, the unmatched count
and warnings stay as collected. Use `scan --wp-cli=FILE` on a fresh copy
to change them. If the inventory has `plugin_coverage`, a rematch
recalculates it with the new dataset.

A rematch compares advisories only. It keeps `release_data` and every
`release` object exactly as collected: they describe the
[release file](../../guides/find-updates.md) at scan time, and
`release_data.age` still counts to `collected_at`. To compare with newer
releases, scan again with `--releases`.

## Inputs and output

- Repeat `--advisories=FILE` for [several WordPress datasets](../matching.md#several-wordpress-datasets).
  Supply a fresh file for every saved WordPress `source` across the fleet.
  Each site keeps its own sources in the saved order. File names can change.
  Missing a source stops the run before output (exit 2). The scanner
  validates unused files too. They contribute no findings, coverage,
  stale flags or attribution. With no saved WordPress source, only the
  first WordPress file applies.
- To add, drop or reorder sources, give `--replace-advisories`. Every
  input then uses all the WordPress files in command order. For a change
  to just one site, run it on that inventory alone.
  Use `--composer-advisories` separately for packages. Each file has
  its own dates and stale flag. Age is measured at the comparison time.

- Give one inventory of format 1.0 through 1.4, or a directory with up
  to 5,000 of them. The limit is 8 MiB per inventory on input and output.
  Newer formats are refused. Each file passes [validation](validate-and-schema.md).
  The program cannot prove who made an inventory. Protect the originals.
- Directory entries are read in name order. Hidden files, subdirectories
  and `.json.old` files are left out. A link or special file named
  `*.json`, a wrong-case suffix such as `.JSON`, or an invalid inventory
  stops the run before output.
- Clocks can differ by up to 24 hours. A collection further ahead is
  refused (exit 4). The error names the file. The rest of a directory
  is still compared. The JSON array includes only successful outputs.
- With `--out-dir`, text gives one line per saved file with status and
  counts. Without it, text shows each full report. Markdown and JSON
  keep their full output either way. The directory holds individual
  inventories in [1.2](../inventory-schema.md#what-12-adds),
  [1.3](../inventory-schema.md#what-13-adds) or [1.4](../inventory-schema.md#what-14-adds).
  A rematch keeps the component scope, client ID and activation states.
  A branch review applies only to the original data. Check it again.
  An array on stdout is for a JSON reader.
  Give the individual files to `report`, `validate` and `fleet`.
- The parent must exist. Use the [permissions of scan-all](scan-all.md)
  and keep the directory outside all sites. A rematch has no site paths
  to check that location against. The final directory cannot be a link.
  File names follow the [scan-all rules](scan-all.md#labels-and-file-names).
  Without a label the input file name supplies the stem. Give each site a
  distinct label when collecting so `fleet diff` can pair the results.
- Keep the inputs and datasets unchanged during the run. Each site has
  the usual [limits](../limits-and-platforms.md#limits). If an inventory
  exceeds the output limit, the run stops before writing it. The error
  names the input and counts earlier reports. Their files stay in place
  and the JSON array is closed. A write failure can leave stdout cut
  short. Check the [exit code](../exit-codes.md) before using the results.
