---
title: "Read findings in FleetRune Cloud"
description: "Site states, a site's summary, inventory, checks and history, the findings list, your team's review, findings accepted in the scan, and version baselines."
weight: 40
---

# Read findings in FleetRune Cloud

Cloud shows what your reports said, and how sure that is. A finding is a
**possible** vulnerability: the installed version matches an advisory. Whether the
plugin is active, and whether the site can be attacked through it, is unknown,
because the scanner reads files and nothing else. **Unknown is never shown as
safe**: a stale or incomplete scan says so on every page.

Every list has an **Environment** selector at the top for production, staging or
both. Search, at the top of every page (⌘ K), finds sites, components and clients.
The bell lists the active findings with the latest news, and when each collector
last checked in. Cloud sends no email about findings.

## Site states

**Sites** lists every site with its WordPress version, state and the time of the
last scan. A site has the first of these states that applies:

| State | Meaning |
| --- | --- |
| Awaiting scan | No report has arrived yet. Nothing is known about the site. |
| Stale scan | No new report for longer than **Mark sites stale after** in [Settings](set-up.md#workspace-settings). The last one is shown, with its date. |
| Partial scan | The latest scan could not check everything, or a finding stays from an earlier scan because the latest could not check it again. |
| Needs review | At least one possible vulnerability or version below your baseline is open. |
| No open findings | There are findings, but a person closed each of them or they are accepted in the scan. No scan has shown that they are gone. |
| No findings | The latest scan matched no advisory. The page says "No known findings in what could be compared" when something, such as Composer packages, was not compared. |

**No findings does not mean that the site has no vulnerabilities.** Custom code,
premium plugins without public advisories, and advisories newer than your dataset
can be outside what the scan could compare.

## A site

Click a site to open its details. Four tabs:

| Tab | What is in it |
| --- | --- |
| Summary | The latest inventory: WordPress version, layout, number of plugins, core files compared, the collector and the **site ID**. Then what could not be checked or has no known version, the findings, available updates and the external check. |
| Inventory | Core, plugins, themes and Composer packages with their versions and listed releases. Activation is unknown: the scan reads files only. |
| Checks | The scanner version and report format, each check of the scan and its result, the vulnerability datasets with their dates, the list of exploited vulnerabilities, whether an accepted file was used, the release data, the report label and when the scan was made. |
| History | Each report received, with its time, and when the site was assigned to its collector. |

**Kept from earlier scans** lists findings that the latest scan did not report,
but did not prove gone either, for example because the dataset was missing or
stale, or the plugin's version could not be read. They stay until a scan shows that
the version is gone. If the reason will not change, a person can resolve such a
finding.

## Findings

**Findings** lists the findings that are active: open or in review. The columns
are severity, affected sites, status, when it was first seen and its owner.

**One finding covers one version of one component** across the workspace: a
plugin in version 1.2.3 on 40 sites is one finding with 40 affected sites. A review
applies to all of them.

| Kind | Meaning |
| --- | --- |
| Possible vulnerability | The installed version matches an advisory of the dataset the scan used. |
| Below policy baseline | The version is older than your [baseline](#version-baselines). Not in itself a vulnerability. |
| Stale inventory | One finding for every site whose scan is stale. |
| Incomplete scans | One finding for every site whose scan could not check everything. |

Marks next to a finding:

- **Known to be exploited**: the vulnerability is on the public list that the scan
  used ([known exploited](../guides/known-exploited.md)). Deal with it first. The
  list names vulnerabilities, not sites: it does not say that this site was attacked.
- **Reported as malware**: the advisory says the package itself is malicious.
  Remove it.
- **Now on 3 more sites (last 7 days)**: the same version turned up on more sites.
- **Accepted in the scan, until** a date: see [below](#findings-accepted-in-the-scan).

The filters choose by severity, **Workflow status**, owner and whether a finding is
known to be exploited. *Active* is the default. *All statuses* also shows
resolved and snoozed ones, and *Accepted in the scan* those accepted in your scans.

### Review a finding

Open a finding. **Evidence** shows the installed version, how sure the match is,
the version to update to, and each advisory with its ID, CVE, severity, CVSS,
fixed version, source and link, and the date of the dataset. **Affected sites**
lists the sites, and **Review history** what happened to the finding.

Under **Review**, choose an **Owner** and a **Status**, then *Save review*. Every
member can do this.

| Status | Meaning |
| --- | --- |
| Open | New, or back after it was closed. |
| In review | Someone is working on it. |
| Snoozed | Out of the list for 24 hours, then open again. A new advisory that raises the severity ends it at once. |
| Resolved | Closed. With *Why it is closed (optional)* your team can say why. |

The reason is for your team. **Do not name a client in it**: the finding can
concern several clients. A client report shows a reason only if you choose so
there, and you can change the words first. Only admins can change the reason
later.

Cloud also closes and opens findings itself:

- A finding that is on no site any more is resolved: a scan showed that the version
  is gone.
- A resolved finding opens again when it turns up on another site, or when a new
  advisory is found for the same version. One that a person closed stays closed
  while its sites and advisories stay the same.
- A review never changes what the scans said: the evidence stays as it was
  received.

## Findings accepted in the scan

An accepted finding is one in your [accepted file](../guides/accept-findings.md),
with a reason and an end date, that the scan used with `--accepted`. Cloud gets the
decision with the report, and the reason only if you send it with
`--include-reasons` ([accepted findings](../guides/upload-to-cloud.md#accepted-findings)).

In Cloud:

- The finding is marked "Accepted in the scan, until" the date, and its details
  have a section **Accepted in the agency's own list** with the reasons and the
  sites.
- While every site's acceptance holds, the finding is not in the active list and
  the site is not *Needs review*. *Accepted in the scan* under **Workflow status**
  lists them.
- **Accepted is not gone.** A site whose only findings are accepted reads *No open
  findings*, never *No findings*.
- The acceptance is apart from your team's status in Cloud. Where they differ, the
  stricter one counts.

An acceptance ends after its last day (midnight UTC), when a scan reports the
finding without it, or when the vulnerability becomes known to be exploited and
the acceptance does not cover that. The finding is then back in review, and the
bell shows it.

Cloud has no button to accept a finding: add it to the accepted file and scan
again. To put one aside for a day, snooze it. To close it, resolve it.

## History

- A site's **History** tab lists every report received. Cloud keeps each site's
  latest report and those that its open findings rest on for as long as needed,
  and the others for the [retention time](audit-and-data.md#how-long-data-is-kept),
  180 days unless an admin changes it.
- A finding's **Review history** lists when it was opened, reviewed, resolved and
  opened again, and why.
- The overview's **Findings activity** shows the trend.

## Inventory

**Inventory** searches the installed versions of all sites: by name, slug or
version, by component type, and *Updates available* for components with a newer
listed release. Click a component to see its findings, its baseline and the latest
listed release. The release data comes from your scans with
[`--releases`](../guides/find-updates.md); without it Cloud says *Not supplied*. A
newer release does not say whether it is compatible with the site.

## Version baselines

An admin can set the minimum version your agency supports for a component:
**Settings**, **Version baselines**. A site with a known version below it gets a
*Below policy baseline* finding: high for core, medium for a plugin, low for a
theme or a Composer package. An unknown version never counts as below, and a
version that cannot be compared, such as a Composer branch, gives no finding.

## Lists as CSV

**Sites**, **Findings**, **Inventory** and **Audit log** each have *Export CSV*:
the rows of the list as it is filtered. The file of the Sites page has the site IDs.
Exports hold client and site names and possible vulnerabilities: keep them as
private as the reports.
