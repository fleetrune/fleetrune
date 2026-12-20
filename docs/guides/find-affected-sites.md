---
title: "Find affected sites"
description: "A plugin vulnerability was announced today. Find out which of your sites run an affected version, from inventories you already have."
weight: 30
---

# Find affected sites

A critical plugin vulnerability was announced this morning. Which clients are
affected? If you have saved [inventories](../reference/glossary.md#inventory) ([scan many sites](scan-many-sites.md)), one command
answers it, without a new scan and without fresh vulnerability data.
If you have the new data, [compare it with the saved lists](#a-new-advisory-arrived-which-sites-does-it-hit).

The answer comes from the inventories you already have, not from the
advisory dataset. Findings in a saved inventory reflect the dataset used at
scan time, so an advisory published this morning is in none of them.
Component versions, however, are, and `fleet find` filters on them.

Say Contact Form 7 versions before 5.3.2 are affected:

```console
$ fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2'
FIND: plugin contact-form-7 <5.3.2
  3 matches on 3 sites.

  SITE         COMPONENT              VERSION  FINDINGS
  acme-shop    plugin contact-form-7  5.3.1    1 (critical)
  clinic       plugin contact-form-7  5.3.1    1 (critical)
  gallery (2)  plugin contact-form-7  5.3.1    1 (critical)

  The plugin list of 1 site is incomplete (symlink_skipped), so something may be missing from this
  answer: clinic.

  This filter compares version numbers only. It does not say whether a version is vulnerable.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence
  Intelligence (synthetic test attribution).
```

Use fresh advisory data to check those versions for known vulnerabilities.

`fleet find` looks for a plugin by default (a Composer package when the
query contains `/`); `--type=theme`, `core`, `composer` or `any` widen or
change that. A bare version, `--version=5.3.1`, finds ties in release order.
It also finds `v5.3.1`. For WordPress, `6.9` and `6.9.0` are one release.
Plugin tags `2.0` and `2.0.0` tie in [release order](../reference/matching.md#version-comparison).
A search for `<2.0.0` includes `2.0` because the advisory can cover it.
The attribution line appears because the matching sites have findings from
that data source.

Check before acting:

- **How old are the inventories?** `fleetrune fleet summary DIR` shows each
  scan's date. In a narrow window it leaves that column out and says so: make the window wider, or
  add `--format=csv`. A site updated since its last scan shows its old version.
  Rescan the matches (or everything) to confirm.
- **Unknown versions** are always listed, marked "version unknown: check by
  hand", because they cannot be ruled out. Check "not comparable" too.
  For example, a plugin build name in `1.0+abc` gives no release order.
  `find --version` lists it as unknown. The scan still compares it as PHP
  does when [checking advisories](../reference/matching.md#version-comparison).
- **Premium forks and renamed folders.** The slug is the plugin's folder
  name ([why that matters](../reference/glossary.md#slug)). A plugin installed under another folder name is not found by slug;
  `fleetrune fleet find 'contact*' DIR` widens the net.
- **Ranges.** Join comparisons with commas; all of them must hold. For "4.0 up to
  5.3.1" (FleetRune 0.3 and older take one comparison: run one command for each and keep
  the sites that are in both results):

  ```sh
  fleetrune fleet find contact-form-7 testdata/inventories --version='>=4.0,<5.3.2'
  ```

For a spreadsheet to hand to account managers:

```sh
fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2' --format=csv > "$HOME/fleetrune-cf7.csv"
```

This file has only counts and severities. The attribution is printed on
stderr (`fleetrune: note: attribution required by the advisory data
source: ...`); if you add advisory titles, CVE numbers or links to the
spreadsheet by hand, add that text too. `fleet findings --format=csv` has
all of these, with the attribution in its last column.

## A new advisory arrived: which sites does it hit?

With the [new dataset](vulnerability-data.md#fetch-the-data) on disk,
run [`rematch`](../reference/cli/rematch.md) on the last inventories.
Keep one inventory per site in the input directory. Give the results a
new directory so you can compare them. You need no access to the sites.

[A failed copy](schedule.md#when-a-copy-fails) makes `nightly.sh`
rematch the site's last scan if it is at most seven days old. The mail
gives the collection date and the path to the separate report.
A manual rematch can check older inventories too. It marks them partial.

For the [nightly scan](schedule.md), pick the last dated directory.
Check that it has the inventories you expect. Use a new or empty output
directory outside every site. Leave off `--exploited` or `--accepted`
if you do not use that file. For [local notices](premium-and-custom-plugins.md#keep-a-local-advisory-file),
repeat `--advisories` with each WordPress file. Each site uses its own
saved sources in order. Supply all of them or the run stops with exit 2.
Use `--replace-advisories` to apply the full list to every input.
To check saved Composer packages too,
add `--composer-advisories="$data/osv-packagist.json"`. A rematch
replaces the earlier findings. With `--out-dir` you get one status line
per file. A site with no saved packages needs no Composer comparison
and gets no warning for that. The dataset itself must still be valid.

<!-- docs-check: skip (needs your nightly inventories and fresh data) -->
```sh
last=$(ls -d "$HOME/fleetrune/inventories"/*/ | tail -n 1)
out=$(mktemp -d "$HOME/fleetrune/rematch.XXXXXXXX")
data="$HOME/fleetrune/data"
fleetrune rematch "$last" --advisories="$data/wordfence.json" \
  --exploited="$data/cisa-kev.json" --accepted="$HOME/fleetrune/accepted.json" \
  --out-dir="$out"
```

Check the exit code before reading the results. Exit 1 means partial.
After a failure, the directory may have only some of the sites.
Set `id` to the advisory ID or CVE number you want. This checks open
and accepted findings, including other CVE numbers for the same issue.

<!-- docs-check: skip (uses the rematch directory above) -->
```sh
id=CVE-2026-90009
fleetrune fleet findings "$out" --by=site --advisory="$id"
```

For the full work list, leave out `--advisory`. Sites with an open
finding known to be exploited come first, then the worst severity,
then the site name. Each site lists the affected components and what
to update them to. Check the full list before updating. Another
advisory may need a later fix. Accepted findings appear separately.

`rematch` has no `--fail-on`. To stop a job on serious findings or gaps,
use `fleetrune fleet findings "$out" --fail-on=high,incomplete`.
[Exit codes](../reference/exit-codes.md#incomplete-coverage) 5 and 6
distinguish the two.

Try it with two saved inventories and the small dataset about one plugin.
Run this from the repository with FleetRune 0.4.0 or later.

```sh
work=$(mktemp -d)
mkdir -m 700 "$work/before"
cp testdata/inventories/florist.json testdata/inventories/acme-shop.json "$work/before/"
fleetrune rematch "$work/before" --advisories=testdata/advisories/sample-update-advice.json --max-advisory-age=3650d \
  --max-collection-age=3650d --out-dir="$work/after"
fleetrune fleet diff "$work/before" "$work/after" --new-only
```

### Find one advisory

Use `--advisory` with the ID from the new findings. Keep `--by=site`
to see the update for each site.

```console
$ fleetrune fleet findings "$work/after" --by=site --advisory=00000000-0000-4000-8000-000000000021
FINDINGS
  Advisory: 00000000-0000-4000-8000-000000000021
  2 possible known vulnerabilities on 2 sites: 2 high.
  No open finding is left out because of --advisory=00000000-0000-4000-8000-000000000021.

  acme-shop
  - Update woocommerce (plugin) 8.2.0 → 9.4.4, not 9.4.3: 1 advisory, highest high

  florist
  - Update woocommerce (plugin) 8.2.1 → 9.4.4, not 9.4.3: 1 advisory, highest high
[...]
```

```sh
fleetrune fleet find woocommerce "$work/after" --version='<=9.4.2'
```

Look for the advisory ID in the new findings. `fleet find` shows which
versions the sites had. A new finding means the earlier report lacked it.
If the old inventory had no advisory data, every match is new. Leave off
`--new-only` to see which findings are "no longer in the advisory data".
The second dataset may cover less. The same collection cannot show a fix.
Even after a fresh scan, check the dataset note for each site. A finding
can disappear because the data changed while the installed version stayed
the same. Compare both collections with the same data to check.

The example raises both age limits because the samples have
fixed dates. For your own sites, set `--max-collection-age` to how long
you trust the list. Use `--max-advisory-age` for the data.

Read the collection date at the top of each report. A list older than
seven days gives a warning and exit 1 by default. A site may have changed even this
morning. Scan a fresh copy to confirm what is installed now.

A failed copy still needs attention. Keep this
comparison separate from the results of [the nightly scan](schedule.md).
For [Cloud](upload-to-cloud.md), upload the original scan. The uploader
refuses rematched reports (exit 1).

## Next

- [Client maintenance report](client-report.md): show the client what was updated.
- [Export data](export-data.md): more on CSV and JSON.
- [`fleetrune fleet`](../reference/cli/fleet.md): every view and filter.
