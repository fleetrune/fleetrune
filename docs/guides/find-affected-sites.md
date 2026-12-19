---
title: "Find affected sites"
description: "A plugin vulnerability was announced today. Find out which of your sites run an affected version, from inventories you already have."
weight: 30
---

# Find affected sites

A critical plugin vulnerability was announced this morning. Which clients are
affected? If you have saved [inventories](../reference/glossary.md#inventory) ([scan many sites](scan-many-sites.md)), one command
answers it, without a new scan and without fresh vulnerability data.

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

Whether a version is vulnerable is the job of a scan with fresh data.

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

Once the advisory is in the feed, fetch a fresh dataset and rescan; the
findings then carry the advisory ID, CVE and fixed version.

## Next

- [Client maintenance report](client-report.md): show the client what was updated.
- [Export data](export-data.md): more on CSV and JSON.
- [`fleetrune fleet`](../reference/cli/fleet.md): every view and filter.
