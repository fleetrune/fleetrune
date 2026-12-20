---
title: "How to read a report"
description: "What a FleetRune report says, what it does not say, and what to ask, for people who did not run the scan."
weight: 30
---

# How to read a report

For someone who received a FleetRune report and did not run the scan: an
account manager, a project lead, a client. No technical setup needed.

FleetRune lists what is installed in a WordPress site and compares the
versions with a list of known vulnerabilities. It reads files; it does not
log in to the site, test it from the outside or change it. A report is a
to-do list of updates plus the gaps it could not check. It is not a verdict
that a site is safe or hacked.

If the report starts with "Collected", someone [checked the saved versions
again](../reference/cli/rematch.md). The first date is when the site was read.
The header names the builds that collected and compared the versions.
If that date is in the future, check the clocks before relying on the age.
A new advisory can match an old list even after you have installed the fix.
Ask for a fresh scan to confirm.

This is the report of a made-up site in this repository, checked against a
small made-up vulnerability list. The plugin names and the CVE numbers are
invented; the layout is what you get for a real site. Parts are cut
(`[...]`). Reports also come as Markdown for tickets and email, with the
same parts as tables. The sample dates are fixed. Use the long age limit
only with the sample. Words you do not know are in the [glossary](../reference/glossary.md).

<!-- docs-check: exit 1 (the scan is partial, which is part of the example) -->
```console
$ fleetrune scan testdata/sites/standard --label="Example client" --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
FleetRune report: Example client
WordPress 6.7.1 · standard layout · scanned 2026-12-15 10:05 UTC · FleetRune 0.5.0

! PARTIAL SCAN: 1 check is partial. Results below may be missing items; do not treat them as
  complete.
  - Vulnerability check (partial): Some installed versions could not be compared with the advisory
    data.

COVERAGE
  Inventory: complete
  Versions: 12 of 13 known, unknown: cache-control (must-use plugin). 1 must-use plugin has no version header.
  Vulnerability data: used (partial check) — core/plugins/themes: used [...]

VULNERABILITIES
  5 possible known vulnerabilities in 4 components: 1 critical, 1 high, 2 medium, 1 low.
  To check by hand: 1 unconfirmed advisory, highest medium.

  Work list
  - Update acme-premium (plugin) 3.1.0 → 3.2.0: 1 advisory, highest critical — check the plugin's
    origin first (its Update URI points elsewhere, so the name may match another plugin)
  - Update agency-tools (plugin) 2.0.0 → 2.0.1: 1 advisory, highest high, 2 entry files
  - Check by hand cache-control (must-use plugin) (unconfirmed, medium):
    00000000-0000-4000-8000-000000000013
  - Update WordPress core 6.7.1 → 6.7.2: 2 advisories, highest medium
  - Update agency-base (theme) 4.2.0 → 4.2.1: 1 advisory, highest low

  COMPONENT                              INSTALLED  CRIT  HIGH  MED  LOW  NO FIX  UPDATE TO
  acme-premium (plugin)                  3.1.0         1     0    0    0       0  3.2.0
  agency-tools (plugin) (2 entry files)  2.0.0         0     1    0    0       0  2.0.1
  WordPress core                         6.7.1         0     0    2    0       0  6.7.2
  agency-base (theme)                    4.2.0         0     0    0    1       0  4.2.1

  Next step: update each component to the version under "Update to", or later, and scan again. That
  clears every finding here that has a fix.

  critical*     acme-premium (plugin) 3.1.0 · fixed in 3.2.0
                Unauthenticated Remote Code Execution
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000011?source=api-prod

  high          agency-tools (plugin) (2 entry files) 2.0.0 · fixed in 2.0.1
                Missing Authorization to Unauthenticated Settings Update
                CVE-2026-90010
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000010?source=api-prod

  [...]

  * Low confidence: the plugin declares its own update source (Update URI), so it may be a premium
    or forked plugin that only shares its slug with the one the advisory covers.

  Could not be checked: cache-control (must-use plugin). Its installed version is unknown or could
  not be compared, so it was not found safe; check it by hand.
  - cache-control (must-use plugin): 00000000-0000-4000-8000-000000000013 (medium), affected: ≤
    2.4.0, fixed in 2.4.1

  Advisory data: wordfence, 15 records, fetched 2026-12-15 00:00 UTC ([...] before this scan),
  feed updated 2026-12-14 06:00 UTC.
  For data converted without --fetched-at, the fetch time is the modification time (file date).

PLUGINS (9)
  PLUGIN                             VERSION  REQUIRES              NOTES
  acme-premium                       3.1.0                          1 advisory (critical); custom
                                                                    update source
  [...]
  cache-control                      unknown                        must-use
[...]
```

## The top lines

- **Name.** "Example client" is whatever the person who ran the scan typed.
  Check that it is the site you think it is.
- **Scan time** (UTC). Updates done after it are not in the report.
- **WordPress 6.7.1** is the installed WordPress version. "Standard layout"
  or "bedrock layout" says how the site's folders are arranged; you can
  ignore it.

## Complete or partial

The second block says either `Status: complete` or `PARTIAL SCAN`.
Look for a stale data warning on the same line. A complete scan can
still miss recent advisories or updates.

- **Complete**: no check was partial or failed. A check can still have been skipped. The lists are whole, as far as the
  files can tell.
- **Partial**: something could not be read or compared. What is listed is
  correct, but something may be missing from the list, so "not listed" does
  not mean "not there". The lines below it say which check and why. Ask the
  person who ran the scan whether it matters; the causes are often harmless
  (a plugin folder that is a shortcut to another folder, a small custom
  plugin without a version number).

In the example the vulnerability check is partial because one plugin,
`cache-control`, does not say which version it is.

## Coverage

Look here even when the status is complete. This block appears when
something was missed, a check could not finish or the data was stale.
It also notes missing version headers on must-use plugins. In a fleet,
“scans complete” counts the sites with STATUS complete. “With gaps”
counts the sites that would trip `--fail-on=incomplete`. A site can be in both.

- **Inventory** says whether the scanner could list the software. In the
  example the lists are complete. The vulnerability check is partial.
  If a plugin or theme appears only in `composer.lock`, check the deployment
  and the folder name. The scan had no installed copy to compare.
- **Versions** counts core, each plugin entry file, each theme and each
  listed Composer package. Up to three unknown versions are named. A
  plugin can lack a version even when the data has no advisory for it.
  A branch name in a lockfile is known but may be impossible to compare.
- **Plugin slugs with no advisory record** appears with `scan --plugin-coverage`.
  Ask the publisher about these plugins. A record for another
  version keeps a slug off this list. Saved reports cannot show it.
  See [Premium and custom plugins](../guides/premium-and-custom-plugins.md).
- **Vulnerability data** says which datasets were used, how old they were
  at scan time and whether they were stale. The exploited list appears
  when supplied. Without it nothing is known about exploitation.
  A scan without advisory data cannot tell you about vulnerabilities.
  After a [rematch](../reference/cli/rematch.md) the ages are at the
  comparison. The inventory and versions are from the collection.

WordPress does not require a Version header on a must-use plugin.
Advisory data rarely covers these plugins. A missing header alone is
information. If an advisory matched the plugin and the scanner could
not compare versions, the vulnerability check is partial, as in the example.

The [strict option](../guides/ci.md#require-complete-coverage) lets a job
stop on these gaps.

## Core files

This section appears only when the person running the scan supplied a
[checksum file](../guides/core-checksums.md). A listed file differs from the
checksum in the supplied file or is missing for many possible reasons, including local edits
and an incomplete copy. Ask for a comparison with a clean copy of the same version
and locale before reinstalling core. These counts are separate from vulnerabilities.
Text and Markdown show up to 20 paths of each kind. Ask for the JSON
inventory if you need the full lists.
A completed comparison is `ok` even when files differ. When `version.php`
differs, check the release and locale and whether that file was changed.
The report still lists other differences. Treat the scan as partial until
you verify the release. A requested check with no matching file also makes
the scan partial.

## The work list

Each line is one job for one site. Deal with exploited findings first.
The list then goes by highest severity, action and name.

With a [saved WP-CLI list](../guides/scan-a-snapshot.md#plugin-and-theme-activation),
look for “inactive”. Check before you delete a plugin. If the site still
needs it, apply the update. Direct access to a file can still put the site
at risk. Activation does not change severity or the order of work.

“Check by hand” means the match is unconfirmed. Compare the installed
version with the ranges under “Could not be checked”. The severity comes
from the advisory. These jobs count separately from findings. An older
inventory may have only the component name.

Remove malicious packages. Review a component when its worst finding
has no fix. An update named for the others leaves that finding open.
For an update, read the version after the arrow. Several main files
can report different installed versions but need the same update.
If they need different updates, check each entry in the table.
In `fleet findings`, a filter chooses which jobs appear. The checked
update still covers the open findings hidden by the filter. Use
`--by=site --work-list` for the jobs without the advisory details.

In the example, `agency-tools` has two main files. Both match the same
advisory. The headline counts it once. The row says "2 entry files".
Different versions or fixes still get separate rows. The JSON keeps
both records. The `scan-all` status line and `fleet summary` count
five findings here, just like the report.

The two advisories for WordPress core also make one job. One lists fixes
on several branches. For 6.7.1 the first fix above the installed version
is 6.7.2. A fix for an older branch would leave this site vulnerable.

**Check the plugin's origin first** means the Update URI points to
another source. A private plugin can share a folder name with the
affected plugin. Check who supplied it before acting on the match.
The severity and the threshold still apply.

Accepted findings and informational notices stay in the details.
They add no job to the list.

## The action table

One row per plugin, theme or WordPress itself that has findings, the worst
first. This is the part to act on.

| Column | Meaning |
| --- | --- |
| COMPONENT | the plugin, the theme, or WordPress core |
| INSTALLED | the version on the site |
| CRIT, HIGH, MED, LOW | number of findings by severity |
| NO FIX | how many of them have no version that fixes them |
| UPDATE TO | the version to update to, or later. It clears every finding in the row that has a fix, and brings no other known vulnerability. Those under NO FIX remain |

Severity is the rating the vulnerability source gave it. Deal with critical
and high first.

"Possible" is meant literally. FleetRune compares version numbers; it has
not tested that the site can be attacked. Two things make a finding less
certain:

- An asterisk (`critical*`, "Low confidence"): the plugin updates from
  somewhere other than WordPress.org, so it may be a paid or custom plugin
  that only shares its name with the vulnerable one. Ask whoever maintains
  the plugin.
- Several files in one plugin folder can have plugin headers. Check
  which entry files belong to the affected plugin.

## "At least", "no fix" and informational notices

The example does not show these, so here is the same part of a report from
a [saved inventory](../../internal/report/testdata/golden/complete-findings.json).
This older format does not say whether an update clears every finding.

```console
$ fleetrune report internal/report/testdata/golden/complete-findings.json
[...]
  4 possible known vulnerabilities in 3 components: 1 critical, 1 high, 1 medium, 1 low (1 without a
  fix), plus 1 informational notice (no severity rating).
[...]
  COMPONENT                INSTALLED  CRIT  HIGH  MED  LOW  NO FIX  UPDATE TO
  contact-form-7 (plugin)  5.3.1         1     0    0    0       0  at least 5.3.2
  woocommerce (plugin)     8.2.0         0     1    0    1       1  at least 8.2.1
  gravityforms (plugin)    2.7.3         0     0    1    0       0  at least 2.7.4
[...]
  low           woocommerce (plugin) 8.2.0 · no fix listed
                Information Exposure
[...]
  informational storefront (theme) 4.1.0 · fixed in 4.1.1
                Reflected Cross-Site Scripting
```

- **At least 2.7.4**: 2.7.4 is the lowest version to consider, but it has a known
  vulnerability itself, or may have one. Update to the newest version offered, not
  just to that one, and scan again. The text below the table says which
  case it is.
- **6.7.2, not 6.7.1**: 6.7.1 would clear the findings, but has a known vulnerability of its
  own, which the installed version is too old to have. Skip it and update to 6.7.2 or
  later. Expect this on sites that were not updated for a long time.
- **Later than 6.7.1**: the same, but the data knows no later version without a
  known vulnerability. Look for a newer release.
- **No fix listed**: the source knows no version that fixes it. Updating
  will not clear it. The choices are to [accept it](../guides/accept-findings.md)
  (often right for a low or medium finding), to replace the plugin or theme, or to remove it. With the
  Wordfence data **every** WordPress site has at least one: CVE-2017-14990,
  medium, in WordPress itself, with no fix. A report with that one finding is
  as good as it gets.
- **Informational notice**: the source lists it but gives it no severity.
  It is not counted as a vulnerability. Worth reading, not urgent.

## Known to be exploited

A finding can be marked "Known to be exploited", with a date. Attackers are known to use
this vulnerability. Deal with it before all others, also when another finding has a higher
severity. "Used by ransomware" means that it is also used for extortion.

The mark comes from a public list that covers all kinds of software. The date is the day the
vulnerability was added to it. A finding **without** the mark is not on the list; that does not
mean that nobody exploits it. If the report says nothing about a list, nobody compared the
findings with one.

## Composer packages

Some sites are built with Composer, a tool that installs PHP packages. The report can list
those packages, and with the right data also their vulnerabilities.

- **Development** marks a package that is meant for the developers' machines. It is a risk
  only if it was installed on the server. Ask whether it was.
- **Malicious package: remove it** means that the package itself is malware. Do not update
  it. Remove it, and find out what it had access to.
- **Not checked** next to the packages means that the scan had no data about them.

<a id="accepted-vulnerabilities"></a>

## Accepted findings

A report can have a section "Accepted findings". Somebody has looked at
these findings and decided to leave them for now, for example because no fix
exists. Each has the reason and the last day the decision counts.

They are still there: the code is installed, and the finding is as serious as its
rating says. They are only left out of the number at the top ("3 possible known
vulnerabilities [...]; 1 accepted"). After that last day the finding is counted
with the others again, and the report says that the acceptance has expired. The same happens
when the vulnerability is known to be exploited, unless the decision was made knowing that.

If a reason does not convince you, ask. FleetRune prints what was written and cannot
tell whether it is true.

## The details of each finding

Below the table, each finding has the severity, the component with its
installed version, "fixed in" (the first later version without this
problem), a title and a link to the source's page about it. "CVE-..." is the
vulnerability's public number, useful for searching. The text report shows
at most three per component and then a count; the Markdown report shows all.

## Could not be checked

> Could not be checked: cache-control (must-use plugin). Its installed version is
> unknown or could not be compared, so it was not found safe; check it by
> hand.

There are known vulnerabilities for something with this name, and the
report cannot tell whether the installed copy is affected. Treat it as an
open question. Find the installed version and compare it with each
affected range. Here the advisory covers versions up to and including
2.4.0. It lists 2.4.1 as the fix. Older inventories may have only the
component name. Scan again or use `rematch` to get the ranges.

## How fresh the vulnerability data is

The "Advisory data" line says when the list of vulnerabilities was
downloaded. A vulnerability published after that moment is not in the
report. The default limit is 7 days. Repeat the first scan with a one-hour
limit in place of the ten-year sample limit. The sample is older than
one hour, so this time the status line and stderr warn too.

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=1h
[...]
  ! The advisory data was older than the allowed age when this scan ran. Advisories published since
    it was fetched are missing. Refresh it with: fleetrune-advisories fetch --source=wordfence
    --out-dir=testdata/advisories
[...]
fleetrune: warning: the advisory dataset is older than the allowed age [...]
```

The refresh command is for real data on the machine that fetches it.
Skip it for this example. Ask for a new scan with fresh data before you
rely on a real report.

A report that says "Vulnerability check not run" is only a list of what is
installed. It says nothing about vulnerabilities.

## Updates

With [release data](../guides/find-updates.md), check its date and age first.
An old file can miss newer releases. For WordPress the report can show both
a newer release on your branch and the newest release overall. Neither says
which vulnerabilities are fixed. See the findings for that.
If an entry says "identity uncertain", check its origin with the person
who installed it.

## What the report does not cover

Every report ends with its limits. In plain words, and with one more that the
report does not name (drop-ins):

- **Whether a plugin is switched on.** Deactivated plugins are listed and
  checked too, because their files are still on the server and can sometimes
  still be attacked. The fix for an unused plugin is to delete it.
- **Custom code and most paid plugins.** The vulnerability list covers
  published plugins; nobody publishes findings for code only you have.
- **Plugins in a renamed folder**, such as `woocommerce-old`.
- **Drop-ins**: single files in `wp-content`, such as `object-cache.php`, that
  caching plugins or the host put there. They are not scanned, and the report
  does not say whether the site has any.
- **Attacks that already happened.** It does not look for malware, changed
  files or unknown administrators.
- **Passwords, server settings, backups**: not looked at.

"0 possible known vulnerabilities" therefore means "nothing on the known
list matched the installed versions on this date", not "secure".

## Read a saved report in a terminal

If you have the JSON inventory, use `report --width=N` to fit the text
to your window. Give 40 to 300 columns. Without it FleetRune uses
`COLUMNS` in that range, otherwise 100.

```sh
fleetrune report testdata/inventories/gallery-after.json --width=80
```

`report --color` keeps colour when you pipe the text to a pager such as
`less -R`. Use `--no-color` to turn colour off. Give only one of the two.
Neither changes Markdown.

Some scripts use `scan --offline` or `scan-all --offline` to make clear
that the scan runs offline. The flag has no effect. The scanner has no
network code.

## Passing it on

- Keep the attribution paragraph at the end of the report, and the links,
  when you forward findings: the licence of the vulnerability data requires
  it ([licence and attribution](../guides/vulnerability-data.md#licence-and-attribution)).
- A report lists exactly where a site is weak. Send it only to people
  responsible for the site, not to a public ticket system or a mailing list.
- Before and after a maintenance round, ask for
  `fleetrune fleet diff` as Markdown: it lists what was updated and which
  findings went away ([Client maintenance report](../guides/client-report.md)).

## Questions to ask

Before acting on a report, or forwarding it:

1. Is the scan newer than the last round of updates?
2. How old is the vulnerability data? More than a week: scan again.
3. Is it partial? If so, what is missing, and does it matter?
4. Is anything known to be exploited? That comes first. Then: which rows have critical or high findings? When can they be updated?
5. Which have no fix? Accept, replace or remove, and who decides?
6. Which are accepted? Is each reason still true?

More detail, for developers: [how matching works](../reference/matching.md) and where it can be
wrong, and [every reason](../reference/output.md#partial-results-and-reason-codes) a check can be partial.
