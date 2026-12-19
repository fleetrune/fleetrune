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
Entries can move between pages during a fetch. For a repeated slug the
higher version wins.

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
as it was. After seven days the scan warns and still uses the file.
Change this with `--max-release-age=36h`.

## Read the result

- **Updates** lists up to 20 installed entries with a newer release.
  The arrow runs from installed to latest. JSON keeps every
  [result](../reference/inventory-schema.md#what-12-adds).
  Core is compared with the newest release across branches.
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
Renamed folders can hide a match. A fork that uses
a public slug without declaring its own source can look like the public
component. Neither the files nor the directory prove identity.

See [fleet updates](../reference/cli/fleet.md#updates) and
[nightly scans](schedule.md) for reports across sites.
