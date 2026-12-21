---
title: "Check Composer packages"
description: "Check the packages in composer.lock of a Bedrock site for known vulnerabilities, with a second dataset that needs no key."
weight: 60
---

# Check Composer packages

A Bedrock site, or any site with a `composer.lock`, also runs PHP packages:
`guzzlehttp/guzzle`, `twig/twig`, `phpmailer/phpmailer`. The Wordfence data does not
cover them. A second dataset does, and needs no key.

Needs FleetRune 0.2 or newer.

## Fetch the data

[`--source=all`](vulnerability-data.md#fetch-the-data) includes it: the file is
`~/fleetrune/data/osv-packagist.json`. Without a Wordfence key you can fetch only the
Composer data:

<!-- docs-check: skip (needs network) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
fleetrune-advisories fetch --source=osv-packagist --out-dir="$HOME/fleetrune/data"
```

## Scan

`--include-composer` reads `composer.lock`, and `--advisories` is given once per
dataset, in any order. The sample dates are fixed. Leave out the long
age limit when scanning your own site.

<!-- docs-check: exit 1 (a package is locked to a branch) -->
```console
$ fleetrune scan testdata/sites/bedrock --include-composer --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --advisories=testdata/advisories/sample-composer-advisories.json
[...]
VULNERABILITIES
  3 possible known vulnerabilities in 3 components: 1 high, 2 medium.
  To check by hand: 1 unconfirmed advisory, highest critical.

  Work list
  - Check by hand composer acme/private-toolkit dev-main (unconfirmed, critical):
    GHSA-0000-0000-0003
  - Update [...] (composer) v5.6.1 → 5.6.2: 1 advisory, highest high
  - Update WordPress core 6.6.2 → 6.7.2: 1 advisory, highest medium
  - Update [...] (composer, development) 3.11.2 → 3.11.3: 1 advisory, highest medium

  COMPONENT                                       INSTALLED  CRIT  HIGH  MED  LOW  NO FIX  UPDATE TO
  vlucas/phpdotenv (composer)                     v5.6.1        0     1    0    0       0  5.6.2
  WordPress core                                  6.6.2         0     0    1    0       0  6.7.2
  squizlabs/php_codesniffer (composer,            3.11.2        0     0    1    0       0  3.11.3
  development)
[...]
  Could not be checked: composer acme/private-toolkit dev-main. It is locked to a branch such as
  dev-main, or its advisory could not be read completely, so it was not found safe; check it by hand.
[...]
```

Each dataset says what it covers, so FleetRune knows which is which. Two Composer datasets, or a Composer dataset without `--include-composer`
or [`--component`](../reference/cli/scan.md#component-repositories), stop
the scan with exit code 2. Add [the exploited list](known-exploited.md#fetch-the-list-and-scan-with-it)
to mark the findings attackers are known to use.

The findings work like all others: `--fail-on`, the
[accepted file](accept-findings.md) (with `"component_type": "composer"` and the package
name as `slug`), every output format, and the [fleet views](../reference/cli/fleet.md).

For many sites, also on other servers, [check-sites.sh](scan-many-sites.md) does this for
every site when the Composer dataset is there. It copies `composer.lock` when
present and uses `--include-composer=if-present`. A missing lockfile then
leaves no gap and gives [inventory 1.2](../reference/inventory-schema.md#what-12-adds).
`fleet summary` and `fleet findings` leave those sites out of warnings
about missing package lists.
Reading it needs FleetRune 0.4.0 or later.
For a site that should have one, use `--include-composer`.
Either way an unreadable or malformed lockfile makes the scan partial.

Update a package with Composer (`composer update vlucas/phpdotenv`), deploy, and scan
again.

## What the report means

**Development packages.** Packages from `require-dev` are checked too and marked
`development`. They count for `--fail-on` like the others: they are on the server
unless the deploy runs `composer install --no-dev`, and FleetRune cannot see how you
deploy. If your deploy does, add `--no-composer-dev` (to `scan` or `scan-all`): the
development packages are then left out of the list and the check, the report says
"development packages left out (--no-composer-dev)", and the inventory has
`"composer_development_left_out": true`, which needs [format 1.2](../reference/inventory-schema.md#what-12-adds).
For a single package that never reaches the server, [accept](accept-findings.md) the
finding with that reason instead.

```console
$ fleetrune scan testdata/sites/bedrock --include-composer --no-composer-dev --format=json | jq -c '[.schema_version, .composer_development_left_out, ([.composer[].group] | unique)]'
["1.2",true,["runtime"]]
```

**"Could not be checked".** A package locked to a branch, such as `dev-main`, has no
version number to compare. When it has advisories, it is listed here, never as safe, and
the scan is partial (exit code 1). Compare the commit in `composer.lock` with the
advisory by hand, or lock a release. With FleetRune 0.6.0 or later you can
[record the check](#check-a-branch-by-hand).

**"Malicious package: remove it".** The package itself is malware. There is no version to
update to. Remove it, and treat what it could reach (files, database, keys) as exposed.

**One vulnerability, one finding.** A plugin installed through Composer, such as
`woocommerce/woocommerce` or `wpackagist-plugin/NAME`, can be in both datasets. When both
report the same CVE number, you see one finding under the plugin. It names the package
and says to update it with Composer. Reports without a CVE number in common stay two
findings, because nothing proves that they are the same; the one about the package names the
plugin. [The exact rule](../reference/matching.md#composer-packages).

**"composer.lock names 1 plugin or theme that is not among the plugins and themes found".** A
`wpackagist-plugin/NAME` or `wpackagist-theme/NAME` package has no folder of that name on the
site, so nothing was compared. The folder may be missing, have another name or be a symbolic link. Find
it, or check the package by hand. This is a coverage gap even if the package
itself was checked. The default exit code stays the same.

`fleet summary` names such sites with the number, and `fleet findings` with the packages.
`fleet diff` and the [nightly check](schedule.md#when-less-is-checked) say it once, when a package is new
among them. Then `fleet diff --fail-on` ends with 1. With
[`--fail-on=incomplete`](../reference/exit-codes.md#incomplete-coverage),
`scan`, `scan-all` and `fleet findings` give 6 unless a higher priority code applies.

## Check a branch by hand

A private package can share a name with a public one. Check the source
and the locked commit against each unconfirmed advisory. If you have
done that for `acme/private-toolkit`, repeat the scan with its name.
Use the long age limit only for these sample files.

```sh
fleetrune scan testdata/sites/bedrock --include-composer \
  --advisories=testdata/advisories/sample-advisories.json \
  --advisories=testdata/advisories/sample-composer-advisories.json \
  --max-advisory-age=3650d --composer-unversioned=acme/private-toolkit@"$(date -u +%Y-%m-%d)"
```

The sample uses today in UTC and exits 0. The package table and
`fleet find` say "checked by hand until" followed by the date.
The work list keeps the advisory ID and severity. Client reports count
reviewed items separately. Look for `checked_by_hand` in
JSON and in the `fleet find` CSV. The scanner still cannot order the branch.
[Inventory 1.4](../reference/inventory-schema.md#what-14-adds) keeps the
ranges and fixes in `composer_advisories.undetermined`.

Give `--composer-unversioned=vendor/package@YYYY-MM-DD` once per package.
Use a fixed last day for a scheduled scan. As for [accept](accept-findings.md),
the limit is 12 months from today in UTC. A later date stops the scan
or the whole `scan-all` run with exit 2. The review counts through
that day in UTC. The next scan after it warns with the name and date.
The branch needs checking again and makes the scan partial. The
inventory saves `until` only with a current review. Omit the date and
the scanner warns that the review never expires.

Names ignore ASCII letter case. No wildcards. In `scan-all` put the
option after the directory and a tab on that site's line in
[the list](../reference/cli/scan-all.md). Give it on the command line
only if you checked that package on every site. For the same package
the last entry wins. Site entries come last, even expired ones.
It needs a Composer dataset. It applies to `dev-` branches and numeric
branches such as `2.x-dev`. An incomplete advisory still needs checking.
An advisory for every version still gives a finding. Other packages,
failures and thresholds keep their usual rules.

Keep the reason on a separate line starting with `#` just above the
site in `sites.txt`. A trailing comment becomes part of the site line.
The reason stays out of reports.

The option records your review for this scan. It cannot verify the
commit. Review again when the lockfile or data changes. A saved option
on a site line repeats the decision until it expires. A [rematch](../reference/cli/rematch.md)
drops it. The accepted file is for findings only.

The [uploader](upload-to-cloud.md#report-formats) leaves the mark and date out.
If you include the packages, the branch makes the advisory check
partial again in the copy for Cloud.

## What is not checked

- **WordPress core as a package.** `roots/wordpress` and similar packages have no
  advisories under their own name. Core is checked by its installed version, with the
  Wordfence data. With the Composer dataset alone it is not checked, and the report says
  so.
- **Plugins that the data does not know as packages.** `wpackagist-plugin/*` has no
  entries in the data. Those plugins are checked as plugins, with the Wordfence data.
- **What a package replaces or contains.** Only the names that `composer.lock` lists as installed are
  compared. A fork under another name, or a package that bundles others, is not found by their
  advisories ([more](../reference/matching.md#composer-packages)).
- **Code inside plugins.** Many plugins carry their own `vendor/` folder. FleetRune does
  not read it.
- **Packages installed differently from the lock file.** `composer.lock` says what
  should be installed. `vendor/` is not read.

A scan with `--include-composer` but without the Composer dataset lists the packages and
says that they were not checked. The fleet views name such sites, and
`fleet findings --fail-on` exits 1 for them instead of passing.

## Where the data comes from

The [GitHub Advisory Database](https://github.com/advisories) (licence CC BY 4.0) and the
OpenSSF list of
[malicious packages](https://github.com/ossf/malicious-packages) (Apache 2.0), both as
exported by [OSV](https://osv.dev). The licence asks for credit. FleetRune puts it into
every report, like the Wordfence notice: keep it in copies you pass on.

The download is about 12 MB, the dataset about 4 MB. Records from other databases in the
export, such as Drupal's, are left out, as are withdrawn ones.
[How the data is converted](../reference/advisory-dataset.md#how-the-osv-export-is-converted).

## Without a network

Download <https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip> on
another machine, carry it over, and convert it. Do not unpack it. Here with a small
archive made from the test data:

```console
$ python3 -m zipfile -c "$HOME/fleetrune-all.zip" testdata/advisories/osv-sample/*.json
$ fleetrune-advisories convert --source=osv-packagist --in="$HOME/fleetrune-all.zip" --out="$HOME/fleetrune-osv-packagist.json"
Wrote fleetrune-osv-packagist.json: 8 records from 9 advisories; 1 withdrawn left out
[...]
```

Give the download time with `--fetched-at=RFC3339`. Otherwise the fetch
time is the modification time of the file, so keep it when you copy
(`cp -p`, `rsync -t`).

## Next

- [Know which findings are exploited](known-exploited.md).
- [Accept findings you cannot fix](accept-findings.md).
- [Bedrock and symlinked deploys](bedrock-and-symlinks.md): what to scan.
