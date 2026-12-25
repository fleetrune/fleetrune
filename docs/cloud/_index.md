---
title: "FleetRune Cloud"
description: "The hosted service for agencies: from the invitation to nightly uploads, findings per client and client reports."
weight: 50
---

# FleetRune Cloud

**FleetRune Cloud is in a private pilot.** During the pilot an account
comes only from an invitation ([get access](get-access.md)). These pages are for
agencies that have one. The address is `https://cloud.fleetrune.com`.

Cloud keeps the reports that your own machines make with the scanner and shows
them per client and site: the history of each site, the findings with your
team's review, the findings you accepted in the scan, client reports, an audit
log, roles, exports and deletion. The scanner stays offline. You send its
reports with a separate program, [`fleetrune-upload`](../guides/upload-to-cloud.md),
after you have seen what it would send.

## What Cloud does not do

- It holds no SSH keys, passwords or other access to your sites, and it sends no
  commands to the machines that upload. Its answer to an upload is an ID and a
  time, nothing else.
- It does not scan. What it knows about a site is what your reports said, and
  each page says how old that is.
- It sends nothing to your clients. A client report is a file that you download
  and send yourself.

The one request Cloud can make to a site is the optional external check. When the
service has it turned on and you gave the site a URL, it makes one HTTPS request
at regular intervals and records the status, the response time and when the certificate
expires. A redirect is recorded, not followed. The site page says *Not enabled*
under **External checks** when there is none.

## From the invitation to a client report

| Step | Page | Who |
| --- | --- | --- |
| 1 | [Get access](get-access.md): accept the invitation, choose a password, turn on two-step login | everyone |
| 2 | [Set up a workspace](set-up.md): invite your team, add clients, collectors and sites, issue an upload token | admins |
| 3 | [Upload reports](uploads.md): send them every night, and what Cloud refuses | admins, on your own machine |
| 4 | [Read findings](findings.md): sites, findings, your review, accepted findings and history | everyone |
| 5 | [Client reports](client-reports.md): preview, save and download | everyone |
| 6 | [Audit log, export and deletion](audit-and-data.md) | everyone; export and deletion admins |
| 7 | [What Cloud stores](what-cloud-stores.md) | for whoever decides about client data |

## Words used in Cloud

| Word | Meaning |
| --- | --- |
| Workspace | Your agency in Cloud. Clients, sites, findings and reports belong to one workspace, and only its members see them. One account can be a member of several workspaces. |
| Client | A group of sites, for lists and client reports. |
| Site | One WordPress installation, in production or staging. Each site has a site ID of 26 letters and digits, which the uploader needs. |
| Collector | A machine of yours that uploads, such as the server that runs the nightly scans. Its tokens can upload only to the sites assigned to it. |
| Inventory | One report of the scanner about one site, as uploaded. Cloud keeps each as a snapshot. See the [glossary](../reference/glossary.md). |
| Finding | Something to look at: a possible vulnerability, a version below your baseline, a stale or an incomplete scan. One finding covers every site with the same component version. |

## Getting help

- **Questions about Cloud, your account or the pilot:** support@fleetrune.com.
  Write from the address of your account. Never send a token, password, recovery
  code or report.
- **A security problem** in Cloud or in the programs: security@fleetrune.com, not
  a public issue. See [report a vulnerability](../security/report-a-vulnerability.md).
- **The uploader stops or refuses a report:** [if something goes
  wrong](../guides/upload-to-cloud.md#if-something-goes-wrong), and the answers of
  Cloud in [uploads](uploads.md#what-cloud-refuses).
- **Privacy:** [what Cloud stores](what-cloud-stores.md) and
  [privacy](../privacy.md).
