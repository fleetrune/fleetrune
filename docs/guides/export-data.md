---
title: "Export data"
description: "Get findings and component lists into jq, scripts and spreadsheets."
weight: 100
---

# Export data

Use JSON for scripts and CSV for spreadsheets. Both work on saved inventories,
so you can export without a new scan.

## JSON and jq

The JSON output is one document per scan, stable in shape
([inventory schema](../reference/inventory-schema.md)). A dozen tested one-liners are in
[examples/jq-cheatsheet.md](../../examples/jq-cheatsheet.md). The long age limit below is only for the fixed dates in the sample files.

```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json 2>/dev/null | jq -r '.findings[]? | "\(.severity)\t\(.slug)\t\(.installed_version) -> \(.fixed_version // "no fix")"'
medium	wordpress	6.7.1 -> 6.7.2
medium	wordpress	6.7.1 -> 6.7.2
critical	acme-premium	3.1.0 -> 3.2.0
high	agency-tools	2.0.0 -> 2.0.1
high	agency-tools	2.0.0 -> 2.0.1
low	agency-base	4.2.0 -> 4.2.1
$ fleetrune scan testdata/sites/hostile --format=json 2>/dev/null | jq -r '.checks[] | select(.status != "ok") | "\(.id): \(.status) \(.reason)"'
core: partial unknown_version
plugins: partial multiple
themes: partial malformed
composer: skipped not_enabled
advisories: skipped no_dataset
$ fleetrune scan testdata/sites/bedrock --include-composer --format=json | jq -r '.composer[] | select(.group == "runtime") | "\(.name) \(.version)"' | head -3
acme/private-toolkit dev-main
composer/installers v2.3.0
roots/bedrock-autoloader 1.0.4
```

Findings are sorted by component type (core, plugin, theme), slug, entry and
advisory ID, not by severity; sort in jq if you need severity order, or use
`fleetrune fleet findings`, which is worst-first.

## CSV for spreadsheets

Every fleet view has `--format=csv`: a header row, one record per line,
formula-like cells defused with a leading `'`.

```console
$ fleetrune fleet summary testdata/inventories --format=csv | head -3
site,file,wordpress,plugins,themes,critical,high,medium,low,informational,status,incomplete_checks,collected_at,scan_age_days,dataset_fetched_at,dataset_stale,undetermined,findings_without_fix,accepted_critical,accepted_high,accepted_medium,accepted_low,accepted_informational,expired_acceptances,composer_dataset_fetched_at,known_exploited,suspended_acceptances,exploited_list_fetched_at,exploited_list_stale,composer_listed_not_checked,missing_software,core_differences,sites_with_core_differences,rematched,matched_at,updates,core_behind,core_newer_major
acme-shop,testdata/inventories/acme-shop.json,6.7.1,4,1,1,1,0,1,0,complete,,2026-12-15T09:00:00Z,0,2026-12-14T09:30:00Z,false,0,1,0,0,0,0,0,0,,,0,,false,false,,,,,,,,
gallery (2),testdata/inventories/gallery-before.json,6.6.2,4,1,1,1,0,1,0,complete,,2026-11-15T10:00:00Z,29,2026-11-14T09:00:00Z,false,0,1,0,0,0,0,0,0,,,0,,false,false,,,,,,,,
```

```sh
fleetrune fleet components testdata/inventories --format=csv > "$HOME/fleetrune-components.csv"
fleetrune fleet findings testdata/inventories --format=csv > "$HOME/fleetrune-findings.csv"
fleetrune fleet find 'woo*' testdata/inventories --format=csv > "$HOME/fleetrune-woo.csv"
```

In [`summary`](../reference/cli/fleet.md#summary), use `rematched` to tell
a scan from a later comparison. Both `rematched` and `matched_at` are empty
in CSV for a scan. In JSON they are `false` and `null`. A rematch has `true`
and the comparison time. Keep `collected_at` for the age of the site data.

`components` has one row per component and version, with the site names in
`site_names` separated by `; `. The last column, `also_written`, gives
other spellings. See [all CSV columns and JSON fields](../reference/cli/fleet.md#csv-columns-and-json-fields).

In the 38 columns of `summary`, `updates` is blank for a site scanned
without release data. The last two columns count sites across the fleet.
They are blank when no inventory has release data. The `informational` column counts
advisories with no severity rating; they are not counted as
vulnerabilities. `scan_age_days` and the "(0h)" ages in text output are
relative to when you run the command, not to the scan.

Findings accepted with [`--accepted`](accept-findings.md) are not in the columns
`critical` to `informational` and `findings_without_fix`, but in the `accepted_`
columns. The CSV of `findings` lists them after the open ones, with `accepted` in
the `acceptance` column, the end date and the reason. An open finding whose
acceptance ran out has `expired` there, and one that is accepted but known to be exploited
`suspended`. To get only the open ones from JSON:

```sh
jq '[.findings[]? | select(.accepted == null)]' testdata/inventories/acme-shop.json > "$HOME/fleetrune-open.json"
```

In the CSV of `findings` and `diff`, the columns that start with `exploited_` say when a
vulnerability was added to the list of [known exploited ones](known-exploited.md) and whether
ransomware uses it.

Their last columns before the attribution come from [schema 1.1](../reference/inventory-schema.md#what-11-adds)
and are empty for other scans. `update_to` is the version that clears all findings of the component that have a fix and brings no other known vulnerability.
When it is empty and `fixed_version` is not, a version later than `fixed_version` can be needed: that one clears this
finding, but can have [another vulnerability](../reference/inventory-schema.md#which-version-to-update-to). The JSON of
`fleet findings` says which one in `update_advice` when the scan wrote format 1.2 or later; the CSV does not.
`severity_source` names the dataset that the severity is from when it is not `source`, and
`accept_exploited` is `true` when your acceptance also covers a known exploited vulnerability.
In the CSV of `summary`, `missing_software` is how many plugins and themes `composer.lock` names that the
scan [did not find](check-composer-packages.md#what-the-report-means); empty means that it is not known.

`findings` and `diff` end with an `attribution` column. The data licence
requires the notice in every copy, so it is in the file itself: the full
text on the first row it covers, empty cells below. Before you sort or
filter the sheet, or copy rows out of it, put that text somewhere it stays,
such as a note above the table. It is also printed on stderr.
