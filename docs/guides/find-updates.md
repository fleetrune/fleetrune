---
title: "Find updates"
description: "Compare WordPress core, plugins and themes with a local copy of the public release list."
weight: 25
---

# Find updates

A plugin can have a newer release even when there is no advisory for it.
Use one file for all your sites. A scan reads the file offline. It installs
nothing.

## Fetch the directories

Schedule one fetch for the whole fleet, at most once a day. The command
does not limit how often you run it. Keep the directory outside all sites.
Allow several minutes. The fetcher writes a line such as
`plugins: page 50 of 334` to stderr every 25 pages. The default timeout
is 30 minutes for the whole release file.

<!-- docs-check: skip (downloads the public directories) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
fleetrune-advisories fetch --source=releases --out-dir="$HOME/fleetrune/data"
fleetrune-advisories inspect "$HOME/fleetrune/data/releases.json" --fail-if-stale
```

Only `fleetrune-advisories` makes these requests. WordPress's own plugin
update check sends the installed plugin list to WordPress.org. FleetRune
asks for core releases without site parameters and pages through both
public directories. It sends the same queries regardless of what you run.
The server sees the fetcher's IP address and program version. It gets no key,
site name, installed version or list of components.

`--source=all` still fetches the three vulnerability sources. A full directory
fetch takes longer and can fail independently. Schedule it separately.
Check the exit code and the counts before copying the file to the scanning
machine. Protect it from changes.

## Check coverage

Both `fetch` and `inspect` show how many different slugs were saved, how
many the directory reported, and how many rows were duplicates or invalid.
An update can move an entry to a page already read. After both downloads
the fetcher reads plugin pages again from the start. It stops at the first
page with no update newer than the start of the fetch, after ten pages
or at the end of the directory. Themes carry no `last_updated`, so only
the first theme page is read again.
It keeps the higher version for a repeated slug. It can still miss updates.

For example, `83,409 of 83,524 (99.9%)` means the file has 115 fewer
slugs than the largest total reported. Some updates may be missing.
`inspect` shows up to five different reasons per directory for skipped
rows, such as a missing version or a slug with invalid characters. It
never prints the rejected values. Older files may have only the counts.

Each directory must reach 99% before rounding. Below that,
or if a page fails or has more than 10% invalid rows, the fetch leaves
the previous file in place. See the [limits](../reference/cli/fleetrune-advisories.md#release-data).

## Compare

Try the made-up release file in the repository. The sample files have
fixed dates. Only these examples use a ten-year limit. The age you see
depends on the day you run the scan.

```sh
file=testdata/advisories/sample-releases.json
fleetrune-advisories inspect "$file" --max-age=3650d
```

```console
$ fleetrune scan testdata/sites/standard --releases="$file" --max-release-age=3650d
[...]
UPDATES
  Release data generated 2026-12-15 00:00 UTC ([...] before this scan).
  Components with a newer release: 2.
  WordPress core 6.7.1 → 6.9
  agency-tools (plugin, agency-tools/agency-tools.php) 2.0.0 → 2.1, requires WordPress 6.8
    (installed core is older), requires PHP 8.1
  agency-tools/agency-tools-cli.php (plugin): second plugin file of agency-tools (compared above);
    not compared separately.
  Compared with WordPress.org: 4 · Not in the directory: 5 · Not checked (own update source,
    must-use, uncertain): 4. Release data: 100% of the plugin directory, 100% of the theme
    directory. A missing slug may be private, closed or missed by the fetch.
  Requirements are for the listed release. PHP and compatibility were not checked. See
    vulnerabilities separately for fixes.
[...]
```

This scan checks only releases and exits 0. Now include advisory data
and compare two sites.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
out="$HOME/fleetrune-demo/updates"
```

<!-- docs-check: exit 1 (one advisory check is partial) -->
```sh
fleetrune scan-all --out="$out" --releases="$file" --max-release-age=3650d \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  testdata/sites/standard testdata/sites/bedrock
```

```console
$ fleetrune fleet updates "$out"
UPDATES
  3 updates on 2 sites. To list the rest, run fleetrune fleet updates DIR --all. Release data: 100%
  of the plugin directory, 100% of the theme directory. Partial sites: 1. Some components may be
  missing.
  Other entries: 2 current or ahead, 9 missing from the WordPress.org list, 7 items could not be checked,
  0 versions unknown or not comparable, 0 without release data.
  COMPONENT            LATEST  INSTALLED (SITES)     SITES BEHIND
  WordPress core       6.9     6.7.1 (1), 6.6.2 (1)  bedrock, standard
  plugin agency-tools  2.1     2.0.0 (1)             standard
```

For a spreadsheet use CSV.

```sh
fleetrune fleet updates "$out" --format=csv
```

The sample `scan-all` ends with 1. One plugin has an advisory but no usable
version. Both sites still have inventories. For your sites use your
directories and the files you fetched. Leave out `--advisories` to check
only releases.
A new file takes effect at the next scan. Saved reports keep the comparison
as it was. Updates gives the time the file was made and its age at the scan.
After seven days the scan warns and still uses the file. Newer releases
may be missing. Change the limit with `--max-release-age=36h`.
Both `inspect` and the scan refuse a file made before 2003-01-01 UTC
or dated more than 24 hours ahead. Check the clocks on both machines.

## Check for new updates

Run `fleetrune fleet updates DIR --since=OLD` with the current and
earlier inventory directories. Start with an empty `OLD`. Only
`update_available` from fresh release data counts. The scan records
whether the file exceeded its age limit in `release_data.stale`.
Reading an inventory later does not change that decision.

A new update gives exit 5. The report lists stale sites and their updates
separately, with the file date and age at the scan. If any site has
stale data and no fresh update is new, the command exits 3. Otherwise
no new updates gives 0. Fetch again and scan again after a stale result.

Without `--since`, `fleet updates` and `fleet summary` still count those
updates. Text and Markdown name the sites with stale data. Stale data
alone does not change either exit code.

## Read the result

- **Updates** lists up to 20 installed entries with a newer release.
  The arrow runs from installed to latest. JSON keeps every
  [result](../reference/inventory-schema.md#what-12-adds).
  For core, look for two versions. For example, on WordPress 6.8.3
  the newest release on the 6.8 branch might be 6.8.13 and the newest
  overall 7.2. Either counts as an update. If the file has no entry for
  6.8, you see only the comparison with 7.2. In `fleet updates` a site on
  6.8.3 counts as behind on its own branch. A site on 6.8.13 counts as
  current on its branch with a newer major available.
- **Requirements** beside the arrow are for that release. Check the installed
  WordPress version and the PHP version on the server. FleetRune does not
  read the PHP version. Meeting both requirements does not guarantee
  compatibility. Test on a copy first.
- **Vulnerabilities** gives fixes from advisories. A listed release may
  still have a known vulnerability. A fix can also be older than the latest
  release. Neither is a minimum version set by your agency.

Premium and custom software may have its own update source. Check with
its publisher. Must-use plugins and Composer packages have no directory
comparison. Drop-ins are not inventoried. The coverage line shows the
share of each directory saved. A gap within the limit gives no warning.

## Which sites to update first

**1. Start with the work list.** Run `fleetrune fleet findings DIR` on
the inventories. Check known exploitation first, then severity. Read
"Update to" for each site. In a 1.2 or later inventory, read `update_advice.state`
with `update_advice.version` when present. A fix can be older than
`latest`. In the sample, core has a fix in 6.7.2 and the release file
lists 6.9. With `none_known`, even the version named needs a later fix.
See [which version to update to](../reference/cli/fleet.md#which-version-to-update-to).

```sh
fleetrune fleet findings "$out"
```

**2. List the sites behind.** All four formats show only entries with a
newer release by default. To pick out the names and versions, use `jq`.

```console
$ fleetrune fleet updates "$out" --format=json | jq -c '.components[] | {component_type, slug, latest, sites_behind}'
{"component_type":"core","slug":"wordpress","latest":"6.9","sites_behind":["bedrock","standard"]}
{"component_type":"plugin","slug":"agency-tools","latest":"2.1","sites_behind":["standard"]}
```

The sample gives two rows. WordPress is behind on both sites and
`agency-tools` on `standard`. That makes three updates.

**3. Check what the list left out.** Read the full `fleet updates --all`
report too. With valid inventories all made without `--releases`, it
says "no data" and exits 0. Scan with a release file before drawing
conclusions from an empty list.

<!-- docs-check: exit 0 -->
```console
$ fleetrune fleet updates testdata/inventories/acme-shop.json --all
[...]
  COMPONENT              LATEST   INSTALLED (SITES)  SITES BEHIND
  WordPress core         no data  6.7.1 (1)
[...]
```

| Latest in `fleet updates` | `components[].coverage` | What it means |
| --- | --- | --- |
| A version | `compared` | The inventory's `release.state` is `update_available`, `up_to_date` or `newer_than_listed`. Only the first puts a site in `sites_behind`. |
| could not be checked | `not_checked_source` | Check the source or identity below. |
| missing from the WordPress.org list | `not_listed` | This copy lacks the slug. It may be private, closed or missed by the fetch. |
| A version and "installed unknown" | `version_unknown` | Check the installed version by hand. |
| A version and "not comparable" | `not_comparable` | The versions have no reliable order. |
| no data | `no_data` | The scan had no release file. There is no `release` object. |

## Check the source

"Compared with WordPress.org" counts entries with a listed release.
"Not in the directory" means the local copy lacks the slug.
"Not checked" includes entries with a separate update source,
must-use plugins and entries whose identity is uncertain.

When a lower version clears the known findings, the update line names
it beside the latest release. For example, 6.7.2 can fix both core
findings while the newest release is 6.9. Check compatibility before
choosing a release.

For `not_checked_source`, read the reason in the inventory. When the report
says "identity uncertain", check where the component came from before
choosing an update. FleetRune skips the public comparison for these entries.

- A plugin or theme with a custom update source. Ask its publisher.
- A must-use plugin. Check with whoever supplies it.
- A Composer package. Check the package with Composer.
- A plugin file directly in `plugins/`, except `hello.php`, which matches
  `hello-dolly`.
- Extra plugin entries when exactly one file matches `folder/folder.php`,
  ignoring letter case. Only the matching file counts as main.
  When it was compared, the report identifies the second plugin file
  and explains why it has no separate comparison.
- A theme below a grouping folder, such as `themes/group/base/`.
- A child theme whose folder matches a public slug. The `Template` header
  names the parent. A child absent from the directory still gets `not_listed`
  unless it has its own update source. We skip the comparison deliberately.
  This also skips child themes published in the directory.

A single plugin entry in a folder can have any file name. As in WordPress,
a `Plugin Name:` header in the first 8 KiB counts even in a docblock in
`uninstall.php`. With several entries and no unique match for the folder
name, FleetRune compares each entry that uses the public directory.
Each gets the note "main file unknown: several plugin entries in this folder".
This can give an extra line but keeps a real update visible. Check the
entry paths before updating.

Renamed folders can hide a match. A fork with a public slug and no custom
update source can look like the public component. The release file has no
plugin names. Even a completely different Plugin Name in the main file
cannot tell FleetRune that the folder belongs to a different plugin.
These rules do not change vulnerability matching.

Release comparisons are not a vulnerability check. They do not count as
[coverage](../start/read-a-report.md#coverage), and
[`--fail-on=incomplete`](../reference/exit-codes.md#incomplete-coverage)
ignores them. [`fleetrune rematch`](../reference/cli/rematch.md) compares
advisories only. It keeps `release_data` and every `release` object as
collected. Scan again with a newer file to see newer releases.

See [fleet updates](../reference/cli/fleet.md#updates) and
[nightly scans](schedule.md) for reports across sites.
