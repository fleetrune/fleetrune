---
title: "How matching works"
description: "How installed versions are compared with advisories, what severity and confidence mean, and where the answer can be wrong."
weight: 90
---

# How matching works

A finding means: the installed version of something with this name lies inside
an affected range of an advisory. It is a *possible* known vulnerability, by
version. This page has the exact rules, and the cases where they give a wrong
answer.

[`rematch`](cli/rematch.md) uses these same rules and limits on saved
versions. Dataset age and acceptance expiry are measured at `matched_at`.
The original collection date stays in `collected_at`. The two age limits
are independent. `--max-advisory-age` marks old data stale.
`--max-collection-age` makes an old collection partial.

## Several WordPress datasets

On `next`, repeat `--advisories=FILE` for up to eight WordPress files.
Give each a distinct `source`. The scanner checks each file separately.
A record in any file counts for plugin and theme coverage. A comparison
that needs a manual check stays with its source even if another file
gave a finding. Each file uses the limit for its `source` given by
`--advisory-age=SOURCE:AGE`, or `--max-advisory-age` by default.
A [rematch](cli/rematch.md) keeps each site's WordPress sources in
their original order unless you give `--replace-advisories`.

For the same type, installed slug, entry ID and version, a shared CVE
joins reports from different files. The first matching finding keeps
its source, ID, title and link. Later reports go in `also_reported`.
The highest severity counts. A later report can supply a missing fix.
The update check uses ranges and fixes from all files. A decision in
the [accepted file](accepted-file.md) can name any of the advisory IDs.

Without a shared CVE, the reports stay separate. A malware report also
stays separate because it calls for removal. Use distinct advisory
IDs for different issues. Reports and decisions use the ID even across
sources. The usual rules for duplicate records within a file still apply.
At most 20 reports fit in `also_reported`. Further reports stay separate.
The [Composer rules](#composer-packages) apply after the WordPress files.

## Matching rules

For each record, every installed component with the same **type** and
**[slug](glossary.md#slug)** is checked:

| Component | Slug used |
| --- | --- |
| WordPress core | `wordpress` |
| [Component repository](cli/scan.md#component-repositories) | `--slug`, then the header's `Text Domain`, then the folder name with a warning |
| Plugin in a folder | the folder name (`woocommerce` for `plugins/woocommerce/woocommerce.php`) |
| Single-file plugin | file name without `.php` (`hello` for `plugins/hello.php`). One alias is built in: `plugins/hello.php` is also matched against `hello-dolly`, the name WordPress.org and the feed use for it |
| Must-use plugin | file name without `.php`; matched like any plugin |
| Must-use plugin in a subfolder (`mu-plugins/folder/file.php`, with a `Plugin Name` header) | the folder name |
| Theme | the folder name |
| Grouped theme (`themes/group/theme/style.css`) | the theme's own folder name (`theme`), as WordPress registers it; findings keep the slug `group/theme` |

A plugin folder with several entry files (several files with a
`Plugin Name` header) is matched once per entry file. A plugin in one file
(`plugins/foo.php`) and a must-use plugin of the same name (`mu-plugins/foo.php`)
have the same slug and entry ID. Each is compared with its own version, and
`installed_version` says which of them a finding is about. When both have the
same version, one finding stands for both. In text and Markdown, the
headline counts a folder advisory once. Entries with identical findings
share a row. Different versions or fixes stay on separate rows.

Slugs are compared without regard to ASCII letter case: a folder named
`Akismet` matches advisories for `akismet`, and the finding keeps the
installed name.

The installed version is compared with each range. The order of versions is that of PHP's
`version_compare()`, the function WordPress itself uses: a port of it is verified against a
table generated with PHP 8.4 (`TestCompareVersionsPHPTable`). [Two spellings of one
release](#two-spellings-of-one-release) are the exception. A version is affected if it is in **any** range:

- `from` empty means no lower bound; `to` empty means no upper bound.
- `from_inclusive`/`to_inclusive` decide `>=`/`>` and `<=`/`<`.

Rules that can surprise:

| Comparison | Result |
| --- | --- |
| `5.2` vs `5.10` | `5.2` is older (numeric, not string) |
| `6.7` vs `6.7.1` | `6.7` is older |
| `6.9` vs `6.9.0` | WordPress core: the same release. Plugins and themes: [both readings count](#two-spellings-of-one-release) |
| `1.0-beta` vs `1.0` | `1.0-beta` is older (dev < alpha < beta < RC < release < pl) |
| `1.0.0-rc.1` vs `1.0.0` | `1.0.0-rc.1` is older |
| `6.9-RC1` vs `6.9.0` | `6.9-RC1` is older |

### Version comparison

The scanner keeps the version as written. For WordPress, plugins and themes,
comparison ignores ASCII space, tab, CR and LF at the ends. It ignores one
`v` or `V`, with an optional dot, before an ASCII digit.
`V.3.4.1` and `3.4.1` name one release. Both are newer than `1.0.2`.

The [fleet views](cli/fleet.md#components) count releases. For WordPress
`6.9` and `6.9.0` count once. For a plugin or theme `2.0` and `2.0.0` count
twice because they can be different tags. They tie in release order.
Neither is an upgrade from the other. The same goes for `9.4.2-hotfix`
and `9.4.2-lts`. PHP gives both words the same rank. The views keep the
words apart, even for `p` and `patch`. They ignore case for the whole words
`dev`, `alpha`, `beta`, `rc`, `pl` and `patch`. A zero after a suffix counts, even for WordPress.
`6.9-RC1` comes before `6.9-RC1.0`.

For WordPress, plugins and themes, the views mark `1.0+abc` and `1.0+def`
as "not comparable". A build name gives no reliable order. If only digits
and dots follow the first `+`, it still separates numbers, as in `1.0+2`.
The scan keeps PHP's reading of `+` as a separator for advisory checks and
core checksums. [Composer](#composer-packages) ignores build metadata and
does not trim whitespace.

`1.0-beta2` comes before `1.0`. Dates such as `2026-02-01` compare as numbers
in parts. A word the comparison does not recognise in `1.0-foo` comes before
`dev`. A version needs a digit. `trunk`, an empty value and anything outside
the [version grammar](inventory-schema.md#rules-that-hold-for-every-inventory)
have no order. Check them by hand.

### Two spellings of one release

WordPress calls the first release of a series `6.9`, and the advisories write `6.9.0`. For
`version_compare()` that is a later version. FleetRune compares by release where that matters: a number
that is not there is zero, and `-src` at the end, which WordPress has in its source repository, does not count.

- **WordPress core** is always compared by release: `6.9`, `6.9.0` and `6.9.0.0` are one.
- **Plugins and themes** are compared in both ways. Their authors write `2.0` and `2.0.0` for one release,
  and sometimes for two, and nobody can tell which. The version is affected when it is in the
  range in **either** reading, and a version to update to counts as clean only when it is clean in
  **both**.
- **The prefix and capitals** in `dev`, `alpha`, `beta`, `RC`, `pl` and `patch` do not count in either reading.
  `v3.4.1` is `3.4.1`, and `3.4-Beta1` is `3.4-beta1`. `version_compare()` takes both for older than
  they are, and nobody means that. Any other word, such as `Pro` in `2.1-Pro`, stays as it is.
- **Composer packages** have [their own order](#composer-packages), where `1.0` is `1.0.0`.

| Installed plugin | Affected range | Result |
| --- | --- | --- |
| `2.0` | from `2.0.0` up to and including `2.0.4` | affected |
| `2.0.0` | up to and including `2.0` | affected |
| `2.0` | before `2.0.0`, fixed in `2.0.0` | affected, "fixed in 2.0.0". It may be a false positive: see [below](#false-positives-and-false-negatives) |
| `2.0.0` | before `2.0` or before `2.0.0` | not affected |
| `v3.4.1` | before `1.0.2` | not affected |

Reports and JSON show each version as the site or the advisory writes it.

FleetRune 0.2.0 and earlier used `version_compare()` alone and missed findings of such versions. They also
reported some that a version with a `v` does not have. A
saved result does not say so by itself, therefore `report` and the `fleet` views name a site when a file of
such a version is about a WordPress version with two numbers, such as `6.9`. Plugins and themes
can miss findings there too, and only a new scan tells.

A build from source counts by the version it gives: `0.2.0-3-gabc1234`, from a commit after 0.2.0, is old. One that
gives no version, such as `dev` or only a commit, counts as old, because it can be. A program
trusts the files that the same build wrote.

## Composer packages

The rules differ from those above in these points.

**Names** are those in `composer.lock`, compared without regard to letter case. Packages that
contain WordPress core, such as `roots/wordpress`, are never compared: the version of core is.

**Versions** follow Composer's order, not PHP's: `1.0` equals `1.0.0` and `1.0.0.0`, a leading
`v` is ignored, and `1.0-beta1` < `1.0-RC1` < `1.0` < `1.0-patch1`. The order was compared with
Composer's own library (`composer/semver`) on 200,000 pairs of versions. All but 13 agreed;
those involve three malformed strings that FleetRune calls not comparable.

**Ranges are never merged.** CVE-2024-37297 affects `woocommerce/woocommerce` from 8.8.0 before
8.8.5 and from 8.9.0 before 8.9.3, so 8.8.4 and 8.9.2 are affected, 8.8.5 and 8.9.3 are not
(`TestMatchSeparateRanges`).

**A pre-release of the first affected version is affected too.** When an advisory starts at
5.0.0, `5.0.0-RC1` gets a finding, because Composer reads `>=5.0.0` in the same way.

**A version that is both affected and fixed.** Some advisories also list the affected versions one by one. When that
list has the version that a range names as the fix, the fix counts. A range always counts: a fixed version inside
one is affected.

**A branch** such as `dev-main` or `2.x-dev` cannot be compared. When the package has advisories
it is listed in `composer_advisories.undetermined`, with its version and group, never as safe. An advisory that covers every
version still gives a finding. A package is also undetermined when one of its advisories could
not be converted completely and does not clearly affect the installed version.
A [branch checked by hand](../guides/check-composer-packages.md#check-a-branch-by-hand)
stays in this list. Its mark affects completeness only. It cannot remove a finding.

**One vulnerability in two datasets.** WordPress plugins and themes can be installed as
Composer packages. A package provides the plugin with the name after the slash when that
plugin is installed. Then:

- When the report about the plugin and the one about the package have a CVE number in common,
  they become one finding, under the plugin. `also_reported` has the package, its advisory and
  its severity. The higher of the two severities counts.
- Without a CVE number in common they stay two findings, because nothing proves that they are
  the same. The finding about the package names the plugin in `installed_as`.
- A malicious package always has a finding of its own.

**What a package contains is not looked at.** A package can say in its own `composer.json`
that it takes the place of another one (`replace`) or offers the same as another one
(`provide`). A fork under another name and a package that bundles several others do this.
FleetRune compares only the names that `composer.lock` lists as installed, so an advisory for
a replaced or provided package is not found.

**A plugin that only the lock file has.** Packages called `wpackagist-plugin/NAME` and
`wpackagist-theme/NAME` have no advisories of their own. What they install is checked by its
folder. When no such plugin or theme was found, the text and Markdown reports name the
package and say that it was not checked. Development packages are left out, because many
deployments do not install them. The exit code does not change. For packages with other names,
FleetRune cannot tell that they are a plugin.

`fleet find` shows a merged finding for the plugin and for the package. `fleet diff` treats it as
the same finding as before when only one of the datasets was used in the other scan.

## Which fix is shown

`fixed_versions` is never used to decide whether something is affected.
A finding's `fixed_version` ("fixed in" in reports) is the **lowest** entry
of `fixed_versions` that is above the installed version: WordPress 5.8 with
fixes listed for 4.7.22, 5.8.3 and 5.9 shows "fixed in 5.8.3", the update on
its own branch. For a plugin with version `2.0`, a fix in the distinct tag `2.0.0` can count even though the releases tie.
The scanner checks the tag against the affected ranges in both readings. When no listed fix is above the installed version (the
ranges and the fix list disagree), it is `null`.

Some records give one wide affected range and a fix for each branch: affected
up to 6.4.1, fixed in 6.3.3 and 6.4.2. Then 6.3.3 lies inside the affected
range itself, and the record does not say which version starts a new branch.
FleetRune still shows the lowest fix above the installed version, but marks
it: `fixed in 6.3.3 (branch fix; newer branches have their own, see the
advisory)` in text and Markdown, `fixed_version_branch_dependent: true` in
JSON. The mark means: 6.3.3 fixes the 6.3 branch only; if you move to 6.4,
read the advisory for that branch's fix.

## Severity, confidence and undetermined

**Severity** comes from the record
([conversion rules](advisory-dataset.md#how-the-wordfence-feed-is-converted)). Findings with
severity `unknown` are **informational notices**: shown last, labelled as
such, left out of the vulnerability counts and headline, and never counted
for `--fail-on` (except for `exploited`); `fleet findings --min-severity` shows them only at
`informational`.

**Confidence** per finding:

| Value | When | Meaning |
| --- | --- | --- |
| `slug_and_version` | default | slug and type equal, version in range |
| `low` | plugin whose `Update URI` header points away from WordPress.org (`origin_hint: custom_update_source`) | probably a premium or custom plugin that may only share the slug with the one in the advisory |

The scanner sets confidence from the installed plugin before reading
advisory records. This also applies to a file you wrote. The
[advisory format](advisory-dataset.md) has no plugin URI, author or
`match: exact` field. A source name cannot prove identity. No setting
makes a match exact. Check the installed files against a trusted copy
of the publisher's release, then check the version against the notice.
Use the installed slug in your local record. For a source named `local`,
the [report note](../guides/premium-and-custom-plugins.md#why-a-local-finding-says-low-confidence)
asks you to check that record. Severity and thresholds stay the same.

**Undetermined.** A component that has advisories but whose version is
unknown (`null`) cannot be ruled in or out. It is listed in
`advisories.undetermined` or `additional_advisories[].undetermined` for
the file that has the record. The advisories check is `partial undetermined` (exit 1). Core is always listed when its version is unknown,
advisories or not. When the plugin or theme list is `null` (directory
unreadable), the check is also `partial undetermined`, with nothing to list.

The work list counts these checks separately from findings. This example
uses a long age limit for the fixed sample dates.

```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json 2>/dev/null | jq -c '.advisories.undetermined[0].details[0]'
{"advisory_id":"00000000-0000-4000-8000-000000000013","severity":"medium","affected":[{"from":"","from_inclusive":false,"to":"2.4.0","to_inclusive":true}],"affected_versions":[],"incomplete":false,"fixed_versions":["2.4.1"]}
```

Compare the installed version with each range and individual version
in `details`. A listed fix may belong to a different branch. When
`incomplete` is true, the source could cover other versions too.
These records stay out of finding counts and severity thresholds.
Unknown is never treated as "not affected".

## What to update: the action table

Text and Markdown reports start the vulnerability section with one row per
component, the worst first: installed version, findings by severity, how many
of them have no fix, and "Update to".

That version starts as the highest `fixed_version` among the component's findings (PHP ordering),
so it clears every finding that has a fix. FleetRune then compares it with **every** advisory for
the component in the data, also with those that do not match the installed version. An old site is
where this matters: WordPress 6.4.2 can have findings that are all fixed in 6.7.1, while another
advisory covers 6.5 to 6.7.1. It is no finding, because 6.4.2 is older, but 6.7.1 is no version to
update to. When an advisory covers the highest fix, FleetRune tries the later versions that the data
names as a fix, from the lowest up:

| Update to | Meaning |
| --- | --- |
| `6.7.2` | Clears every finding that has a fix. No advisory in the data covers it, apart from findings that nobody has a fix for: NO FIX counts them, and they remain. |
| `6.7.2, not 6.7.1` | The same. 6.7.1 is the highest fix of the findings, but an advisory covers it. |
| `at least 6.7.2` | Clears every finding that has a fix, but a finding without one covers it too, and is not certain to have no fix: its advisory names one for an older branch, or the two datasets disagree. The data names no later version without this. Also `at least 6.7.2, not 6.7.1`. |
| `at least 6.7.1`, and the note says "may" | FleetRune does not know more. See below. |
| `later than 6.7.1` | An advisory covers 6.7.1 and every later version that the data names as a fix. Look for a newer release. |

What counts:

- **Advisories that name no fix at all** do not count when they are a finding of the site already: an
  update neither causes nor clears it. [CVE-2017-14990](#findings-without-a-fix), which covers every
  WordPress version, is one. When such an advisory is no finding yet, it would be new on the site, so a
  version that it covers is not named. An advisory with a fix for another branch is not without a fix.
- **Malware** counts always. A version that is malicious is never named, also not with "at least". When the installed
  package is malware the table says "remove it", whatever other findings it has.
- **Incomplete advisories**, which name versions that could not be converted, can cover any version.
  The table then says "at least".
- **Each fix of a branch** is compared with all branches. With fixes in 1.5 and 2.3, version 2.1 is
  covered by the second range, and 2.3 is named.
- **Informational notices** do not count, and their fixes are not named.
- **A plugin or theme that is also a Composer package** is compared with the advisories for both.
  They are the same software when one vulnerability is reported for both, or when the names match
  and the version is the same. A later fix in the data about packages counts for the plugin.

The version is compared with the data you scanned with. An advisory published later can cover it, so fetch
new data before you plan updates, and scan again after them. A version later than the named one was not
compared.

FleetRune does not know more when the data about the installed components has more than 100,000 ranges, or
the search would take more than 5 million comparisons. Real data is far below both. The findings are complete also then.

The JSON has `fixed_version` for every finding. In [format 1.1](inventory-schema.md#which-version-to-update-to)
each finding also has `update_to`: the version from the table when it is the highest `fixed_version`, and `null`
for every other cell. When the answer is anything else, the scan needs at least format 1.2, in which `update_advice`
holds every cell of the table: the version, the one after "not", and which row it is.

Other than the table, both look at accepted findings too. When an accepted finding has the highest fix, the
table, which is about the open findings, says "at least" and their highest fix instead
([in the JSON](inventory-schema.md#which-version-to-update-to)).

The [fleet views](cli/fleet.md#which-version-to-update-to) and `fleetrune report` use `update_advice` and
`update_to` with the same rule. From a file of format 1.2 or later they say what the scan said; from one of format 1.1
they say "at least 6.7.1" where the scan itself said "6.7.2, not 6.7.1".

## Findings without a fix

About a quarter of the records in the feed list no fixed version. The
headline counts them: "283 possible known vulnerabilities in 11 components:
[...] (2 without a fix)". `fleet summary` does the same for the fleet
(`findings_without_fix` in JSON and CSV).

One of them concerns every site. **CVE-2017-14990** (medium, "Cleartext
Storage of wp_signups.activation_key") covers all known WordPress versions
and has no fix, so with Wordfence data:

- no site is ever without findings, also a fully updated one;
- `--fail-on=medium` and `--fail-on=low` always exit 5, unless you accept it.
  Use `--fail-on=high` as a gate, or an accepted file.

FleetRune does not hide such findings. With `--accepted=FILE` you can record that
you have reviewed one: it stays in the report with your reason, and does not count
for `--fail-on` until the end date you set. See
[accept findings you cannot fix](../guides/accept-findings.md).

## False positives and false negatives

FleetRune reports **possible** known vulnerabilities: name and version
match an advisory. That is useful and also wrong in predictable ways.

False positives (reported, not actually vulnerable):

- **Premium or custom plugin sharing a slug.** A paid plugin installed as
  `plugins/forms/` matches advisories for the WordPress.org plugin `forms`.
  If its header has an `Update URI` pointing elsewhere, confidence is `low`;
  if not, nothing distinguishes them.
- **Backported fixes.** A host or vendor patches 5.3.1 in place without
  changing the version header. FleetRune reads the header.
- **Edited version headers** in forks.
- **Inactive plugins.** A [saved WP-CLI list](../guides/scan-a-snapshot.md#plugin-and-theme-activation) can mark these.
  An inactive vulnerable plugin is still reported (and is still a risk if
  its files are reachable over the web).
- **A plugin or theme that writes `2.0` for `2.0.0`.** When an advisory is fixed in `2.0.0`, the version
  `2.0` can be that release or an older one. FleetRune reports it, with "fixed in 2.0.0". If you
  already have that release, [accept the finding](../guides/accept-findings.md); it goes away with the next
  release.
- **Branch fixes** are handled: with fixes in 1.2.4 and 2.0.1, an
  installed 2.0.0 shows "fixed in 2.0.1" and 1.2.0 shows 1.2.4.

False negatives (vulnerable, not reported):

- **Renamed plugin folder.** `plugins/woocommerce-old/` is not
  `woocommerce`. Every report says so under "Not covered by this report".
- **Plugins deeper than the scan patterns**, symlinked plugins, unreadable
  or oddly named entries: not in the inventory; the check is `partial` so
  you can tell something is missing.
- **Drop-ins.** Files directly in `wp-content/` that WordPress loads by name,
  such as `object-cache.php`, `advanced-cache.php` and `db.php`, are not read or
  listed. No check becomes `partial` and the report does not mention them.
- **Not in the feed.** Wordfence can have records for commercial plugins.
  A publisher may disclose a problem only to customers, or use a
  different slug for a paid edition. `scan` and `scan-all` with
  [`--plugin-coverage`](cli/scan.md) count plugin and theme slugs without a record in the supplied
  WordPress dataset. The check uses the same case and alias rules as matching,
  before comparing versions. It cannot detect a missing advisory for a
  slug that has other records. A missing slug alone gives no finding or
  `undetermined` entry. See [Premium and custom plugins](../guides/premium-and-custom-plugins.md)
  for a separate check with a local dataset.
- **Published after the fetch**, or the dataset is old.
- **Pre-releases of an affected release.** `6.9-RC1` is older than `6.9`, so a vulnerability
  listed from `6.9.0` on is not reported for it, although it can have the flaw. Composer packages are
  [read more strictly](#composer-packages).
- **A word of your own in the version**, such as `6.9-custom` or `2.1-free`: as in PHP it is older
  than `6.9` and `2.1`. That matters only where a range begins at that release: `6.9.1-custom` lies between
  6.9 and 6.9.1, and is found.
- **Skipped feed entries** (version bounds outside the grammar); the fetch
  message counts them.
- **Lying metadata.** A header that claims a fixed version.
- **Composer packages** without [a dataset for them](../guides/check-composer-packages.md),
  those that another package [replaces or provides](#composer-packages), and code inside a
  plugin's own `vendor/` folder.
- **No mark for exploitation** on a finding whose CVE number is missing or not in
  [the list](exploited-list.md).
- **Informational notices** (unknown severity) do not trigger `--fail-on`.
- **Accepted findings** do not trigger `--fail-on` either, until the acceptance
  expires or the vulnerability is known to be exploited. An entry covers an advisory for a component in every version, so it also
  covers a newer version that the advisory still applies to.
