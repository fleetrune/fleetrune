---
title: "Glossary"
description: "The words that FleetRune and these pages use: slug, inventory, dataset, advisory, finding, partial, known exploited, brief and more."
weight: 15
---

# Glossary

Short explanations, with a link to the page that has the details.

## Accepted finding

A [finding](#finding) you have looked at and decided to live with, with a reason and an end
date. It stays in the report. It counts for `--fail-on` again when the
acceptance expires or is suspended. FleetRune suspends it when a finding
is [known to be exploited](#known-exploited) unless the entry says
`"accept_exploited": true`.
[Accept findings](../guides/accept-findings.md).

## Advisory

A published note that certain versions of a plugin, theme, package or WordPress itself have a
vulnerability. It often has a [CVE number](#cve). A [dataset](#dataset) is a list of advisories.

## Answer

What an AI assistant writes about a [brief](#brief): the findings sorted into batches of work, with
sites and findings named only by their IDs. `fleetrune fleet check-answer` checks it against the
brief. [Brief and answer](brief-and-answer.md#the-fields-of-an-answer).

## "At least"

Said in "Update to": less than this version is not enough, but FleetRune cannot confirm that this
one is enough: another advisory may cover it, or FleetRune cannot tell, because the result has
schema 1.0, is from 0.2.0 or earlier,
or the sites in a `fleet` view need different versions.
Read the advisory and take the newest version without a known vulnerability.
[What to update](matching.md#what-to-update-the-action-table).

## Brief

One JSON file with the findings of saved [inventories](#inventory), without the names of sites,
paths or reasons: the sites are `site-01`, `site-02` and so on. `fleetrune fleet brief` writes it for
an AI assistant or another tool. [Work with an AI assistant](../guides/ai-assistant.md).

## Check by hand

FleetRune could not tell whether an advisory applies. Find the installed
version and compare it with the affected versions in the advisory.
These items count separately from findings.
[Read the work list](../start/read-a-report.md#the-work-list).

## Client ID

The value of `--client`, such as `north`. The inventory stores it in
`client`. Use the same ID, including case, to [group sites](../guides/scan-many-sites.md#group-sites-by-client)
or select a group. Each site still has its own label.

## Component

Anything FleetRune lists with a version: WordPress core, a plugin, a must-use plugin, a theme or
a Composer package.

## Composer package

A PHP library that a site installs with the tool Composer. The file `composer.lock` names each
package and its version. Sites built with Bedrock have one; most others do not.
[Check Composer packages](../guides/check-composer-packages.md).

## Coverage

The [COVERAGE block](../start/read-a-report.md#coverage) shows whether
the inventory is complete, how many versions are known and which
vulnerability data the scan used. A complete inventory can still have
[incomplete coverage](#incomplete).

In a [brief](#brief), coverage lists unfinished checks, old data and old results,
with the number of sites affected. An [answer](#answer) must repeat each warning.
[What was not checked](brief-and-answer.md#what-was-not-checked).

## CVE

A public number for one vulnerability, such as CVE-2020-35489. The same number means the same
vulnerability, whoever writes about it.

## CVSS

A score from 0 to 10 for how bad a vulnerability can be. Above 0 it is rated low, medium, high or
critical. It says nothing about whether attackers use the vulnerability; for that, see
[known exploited](#known-exploited).

## Dataset

A file of vulnerability data that a scan reads without a network. FleetRune contains none:
`fleetrune-advisories` fetches it. [Get vulnerability data](../guides/vulnerability-data.md).

## Display name

The text in a [client report](../guides/client-report.md) heading.
Give it with `--client-name` or list it beside the [client ID](#client-id)
in `--client-names`. It never selects sites or changes file names.

## Drop-in

A file directly in `wp-content`, such as `object-cache.php`, `advanced-cache.php` or `db.php`, that
takes the place of a part of WordPress. FleetRune neither reads nor lists drop-ins: check them by hand.
[FAQ](../faq.md#are-drop-ins-such-as-object-cachephp-scanned).

## Exit code

A number a program ends with. Scripts, cron and CI systems act on it, and take every number except
`0` as a failure. In FleetRune `0` means that the command did its work, not that there are no
findings. A scan gives `1` for a [partial](#partial) result, `5` for a finding
or core file that meets a threshold, and `6` for [incomplete](#incomplete)
coverage with `--fail-on=incomplete`. Exit 5 takes precedence over 6.
[All exit codes](exit-codes.md).

## Finding

An installed version that an [advisory](#advisory) covers. It is a *possible* known vulnerability,
by version: no proof that the site can be attacked.
[How matching works](matching.md).

## Fleet

All the sites you look after. The commands `fleetrune fleet ...` answer questions about many
saved [inventories](#inventory) at once.

## Incomplete

Coverage has a gap. For example, a scan can list every plugin but have
no advisory data to check it against. With `--fail-on=incomplete`, a gap
can give exit 6 in `scan`, `scan-all` or `fleet findings`. A missing
optional lockfile alone is no gap.
[Which gaps count](exit-codes.md#incomplete-coverage).

## Informational notice

A finding whose advisory has no severity rating. Reports show it last and leave it out of the count of
vulnerabilities, and it never counts for `--fail-on`, except for `exploited`.
`fleet findings --min-severity=informational` lists them.
[Severity](matching.md#severity-confidence-and-undetermined).

## Inventory

The result of one scan of one site: what is installed, and which findings there are. Saved as a
JSON file, it can be read, compared and searched later without another scan.
[Inventory schema](inventory-schema.md).

## KEV

Short for "known exploited vulnerabilities". See [known exploited](#known-exploited).

## Known exploited

A vulnerability that attackers are known to use. The list is published by CISA, a US government
agency. A vulnerability that is not on it may still be used by attackers.
[See which findings are exploited](../guides/known-exploited.md).

## Label

The name you give a site, with `--label` or in a list of sites. It names the site in every report
and is how two results of the same site are matched.

## Layout

Where a site keeps WordPress itself and its plugins and themes. FleetRune recognises the standard
layout and Bedrock (`web/wp` and `web/app`). For any other, name the folders with `--core-dir` and
`--content-dir`. [Layouts](layouts.md).

## Low confidence

A finding about a plugin whose `Update URI` header names another source of updates than
WordPress.org. It is probably a premium or custom plugin that only shares its [slug](#slug) with the
plugin in the advisory. Reports mark its version with `*`.
[Confidence](matching.md#severity-confidence-and-undetermined).

## Must-use plugin

A plugin in the folder `mu-plugins`. WordPress loads it always, and the admin pages cannot switch
it off. Hosts and agencies put their own code there, often without a version number.

## No fix

A finding whose advisory names no version with the fix. An update does not clear it, and "NO FIX" in
the reports counts such findings. With Wordfence data WordPress itself always has one. You can
[accept](#accepted-finding) it with a reason and an end date.
[Findings without a fix](matching.md#findings-without-a-fix).

## Partial

A scan that could not check everything: a file could not be read, a plugin has no version, a link
was not followed. The report says what is missing. "Not listed" then does not mean "not there".
[Reason codes](output.md#partial-results-and-reason-codes).

## Release data / update available

A local file of public releases for WordPress core, plugins and themes.
With `--releases`, a scan reports `update_available` when the file lists
a newer release. This says nothing about whether it fixes a vulnerability.
[Find updates](../guides/find-updates.md).

## Rematch

[`fleetrune rematch`](cli/rematch.md) checks saved versions against fresh
advisory data. `collected_at` says when the site was read. `matched_at`
says when the comparison ran. A rematch keeps the release comparisons
from the scan. Scan again to confirm a fix.

## Slug

The folder name of a plugin or theme: `akismet`, `contact-form-7`. WordPress.org uses the same name
in the address of the plugin's page. FleetRune finds advisories by slug, so a plugin in a renamed
folder can miss a match. For [one repository](cli/scan.md#component-repositories),
set `--slug` or check the `Text Domain` header.

## Snapshot

A copy of the few files a scan needs, made so that the live site need not be touched. It holds no
passwords, uploads or database. [Scan a snapshot](../guides/scan-a-snapshot.md).

## Spelling

How a version was written. For example, `v1.5` and `1.5` name one release.
The fleet views count it once. A change of spelling alone appears under
"Spelling only" in `fleet diff`.
[Version comparison](matching.md#version-comparison).

## Stale

Older than the allowed age, seven days by default for advisory data,
release data and the collection used by a rematch. The limits are
`--max-advisory-age`, `--max-release-age` and `--max-collection-age`.
[Stale advisory data](../guides/vulnerability-data.md#staleness) can give
exit 6 with `--fail-on=incomplete`. Stale release data gives a warning
only. A stale collection makes a rematch partial (exit 1).

## Undetermined

A component that has advisories, but whose version is unknown or cannot be compared. Reports say
"could not be checked". It was not found safe: check it by hand.

## Update URI

A plugin header that names where the plugin gets its updates. One that points away from WordPress.org
makes a finding [low confidence](#low-confidence).

## Work list

In `scan` and `fleet findings`, the [work list](../start/read-a-report.md#the-work-list)
groups the open findings shown into one job per component and site.
Known exploitation comes first, then severity. Several main files of one
plugin can share a job.

For an AI [answer](#answer), the list gives the action, the components with their versions, and
the sites. FleetRune puts it together from the answer and the brief, so the versions and links are
FleetRune's. `fleet check-answer --work-list` prints it with site numbers.
[What the work list says](brief-and-answer.md#what-the-work-list-says).
