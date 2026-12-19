---
title: "Find updates"
description: "Compare WordPress core, plugins and themes with a local copy of the public release list."
weight: 64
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

Try the made-up release file in the repository.

```sh
file=testdata/advisories/sample-releases.json
fleetrune-advisories inspect "$file"
fleetrune scan testdata/sites/standard --releases="$file"
mkdir -p -m 700 "$HOME/fleetrune-demo"
out="$HOME/fleetrune-demo/updates"
fleetrune scan-all --out="$out" --releases="$file" testdata/sites/standard testdata/sites/bedrock
fleetrune fleet updates "$out"
fleetrune fleet updates "$out" --format=csv
```

For your sites replace the file with the one you fetched and the directories
with yours. Use `--advisories` too if you want to check vulnerabilities.
A new file takes effect at the next scan. Saved reports keep the comparison
as it was. Updates gives the time the file was made and its age at the scan.
After seven days the scan warns and still uses the file. Newer releases
may be missing. Change the limit with `--max-release-age=36h`.
Both `inspect` and the scan refuse a file made before 2003-01-01 UTC
or dated more than 24 hours ahead. Check the clocks on both machines.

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

`not_listed` means the slug is missing from this copy of the WordPress.org
directory. The component may be premium, custom, closed or missed by the
fetch. `not_comparable` means a version could not be compared.

## Check the source

For `not_checked_source`, read the reason in the inventory. When the report
says "identity uncertain", check where the component came from before
choosing an update. FleetRune skips the public comparison for these entries.

- A plugin file directly in `plugins/`, except `hello.php`, which matches
  `hello-dolly`.
- Extra plugin entries when exactly one file matches `folder/folder.php`,
  ignoring letter case. Only the matching file counts as main.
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
