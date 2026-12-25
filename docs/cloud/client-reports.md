---
title: "Client reports in FleetRune Cloud"
description: "Make a report for one client from the latest uploads, choose what it says, save it and download it as one HTML file."
weight: 50
---

# Client reports in FleetRune Cloud

A client report sums up one client's sites from the latest reports that Cloud has:
how complete the scans were, the findings with the work to do, and the updates.
Every member can make one. **Cloud sends nothing to the client**: you download the
file and send it yourself.

Without Cloud, the scanner makes a similar report offline:
[client maintenance report](../guides/client-report.md).

## Make a report

1. Choose *Create report*: on **Reports**, on the overview, in a client's details,
   or *Client report* in a site's details.
2. Choose the **Client** and the **Environment**: *All environments*,
   *Production* or *Staging*.
3. Choose what goes in:
   - **Include review status**: each finding shows your team's status, such as
     *In review*. Owners are never shown.
   - **Show why your team closed findings**: tick each closed finding whose reason
     should appear, and change its words for this report if needed. The changes
     are for this report only. **A finding can concern other clients too**, and
     the page warns about each such one: read its reason before you tick it.
   - **What happens next**: a few words at the top of the report. Leave it empty
     to say nothing.
4. Choose *Preview report*. *Edit* goes back. *Save report* keeps it.

## What is in it

| Part | What it says |
| --- | --- |
| Heading | Your agency name, the client's name, a summary, and what happens next |
| Inventory coverage | Each site with its WordPress version, the time of its last scan, what the scan could not check, its state and its most serious finding |
| Findings and recommended work | Each finding with its severity, the sites it is on, the work to do, such as the version to update to, and until when it is accepted in the scan |
| Closed by a person | Findings your team closed that no scan has shown gone, with the reasons you chose to show |
| Updates available | Newer listed releases, when the scans had release data |
| Sources and licences | The links of the advisories it names, and the credits that the data sources require |

**Everything in it comes from that client's own scans.** A finding can be on the
sites of several clients. The report takes its severity, text, links and marks
only from the reports of this client's sites, so nothing that another client's
scan said reaches it, and it lists only this client's sites.

A stale or partial scan is called so in the report, as in Cloud. The last line
says up to when the reports it uses had arrived.

## Save and download

A saved report keeps the data it was made with. Later uploads do not change it, and
it stays when the site or the finding is deleted. **Reports** lists the saved ones
with the client, the environment, the date and who made it.

Open one to:

- **Download HTML**: one file, named after the client and the date. It has no
  scripts, fonts or images and opens in any browser without contacting a server.
  Its only links go to the advisories' own pages.
- **Print / PDF**: opens your browser's print dialog. To get a PDF, choose to save
  as PDF there.

Cloud does not make PDF files or send reports by email: neither is available yet.

An admin can *Delete* a saved report. Copies that were downloaded are not affected,
and the audit log keeps a record. Deleting a client also deletes its saved
reports. Otherwise saved reports stay until someone deletes them: the
[retention times](audit-and-data.md#how-long-data-is-kept) do not remove them.
