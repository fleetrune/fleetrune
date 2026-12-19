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

Run this on the machine that fetches your data. Once a day is enough.
Keep the directory outside all sites. Allow time for hundreds of requests.

<!-- docs-check: skip (downloads the public directories) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
fleetrune-advisories fetch --source=releases --out-dir="$HOME/fleetrune/data" --timeout=30m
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
A failed page or inconsistent count leaves the old file in place. Check the
exit code. Copy the file to the scanning machine and protect it from changes.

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
comparison. Drop-ins are not inventoried. A missing slug may have been
closed or never listed. Renamed folders can hide a match. A fork that uses
a public slug without declaring its own source can look like the public
component. Neither the files nor the directory prove identity.

See [fleet updates](../reference/cli/fleet.md#updates) and
[nightly scans](schedule.md) for reports across sites.
