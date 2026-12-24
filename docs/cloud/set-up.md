---
title: "Set up a workspace"
description: "Roles, inviting your team, and the clients, sites and collectors that uploads need, with an upload token for each collector."
weight: 20
---

# Set up a workspace

An upload needs three things in Cloud: a **site**, the **collector** it is
assigned to, and a **token** of that collector. Only admins can add them. In this
order:

1. [Invite your team](#invite-your-team), if others will use the workspace.
2. [Add a client](#clients) for each client.
3. [Add a collector](#collectors) for each machine that uploads, and
   [issue it a token](#issue-a-token).
4. [Add the sites](#sites) with their client and collector.

Then [upload](uploads.md).

## Roles

A workspace has two roles. Every member can see everything in it.

| | Analyst | Admin |
| --- | --- | --- |
| Overview, sites, findings, inventory, clients, reports, collectors, audit log | yes | yes |
| Review findings: owner, status, why a finding is closed | yes | yes |
| Create, save and download client reports | yes | yes |
| Export the lists as CSV | yes | yes |
| Change the reason of a finding that is already closed | | yes |
| Delete saved client reports | | yes |
| Clients, sites, site import | | yes |
| Collectors and upload tokens | | yes |
| Version baselines | | yes |
| Settings of the workspace, data retention, requiring two-step login | | yes |
| Members, roles and invitations | | yes |
| Export the whole workspace, delete it | | yes |

Roles cover what people do in Cloud. Access to the sites themselves stays with
your agency: no role in Cloud gives any.

## Invite your team

**Settings**, **Team members**, *Invite a member*: the email address and the role.
An invitation as admin asks for your password. The link works once and expires
after 7 days.

- **Invitations** lists the open ones. *Resend* sends a new link, and the old one
  stops working. The **x** revokes it. "Not sent, the email failed" means that the
  mail did not go out: check the address and resend.
- To change a role, choose it in the list next to the member and enter your
  password. All admins get an email when someone becomes an admin or stops being
  one.
- The **x** next to a member removes them. They lose access with their next
  request. Findings they own keep them as owner until someone changes it.
- **A workspace always has at least one admin.** The last admin cannot be
  removed, made an analyst or leave.

### Require two-step login

**Settings**, **Two-step login**, *Require it for everyone*. Set it up for your own
account first ([how](get-access.md#turn-on-two-step-login)). The card lists who has
not set it up. They stay members and nothing is deleted, but the next time they
open the workspace they see only the setup page until it is done. *Stop requiring
it* asks for your password.

## Clients

**Clients**, *Add client*. A name is unique in the workspace. Open a client to see
its sites, add one with *Add site*, *Rename* it or *Delete client*. A client can be
deleted only when it has no sites, and its saved client reports are deleted with it.

## Collectors

A collector stands for a machine of yours that sends reports: usually the computer
or server that runs the nightly scans. Use one collector for each such machine,
so that a token that leaks can upload only to that machine's sites, and you can
revoke it without stopping the others.

**Collectors**, *Add collector*: a name, unique in the workspace, and an optional
region. The region is only a label for you.

The collector card shows its status:

| Status | Meaning |
| --- | --- |
| Never seen | no upload has arrived with its tokens |
| Online | an upload arrived within the stale time of the workspace ([settings](#workspace-settings)) |
| Offline | the last upload is older than that |
| Revoked | its tokens no longer work |

An upload that Cloud already had, or that was older than what it has, still
counts as a check-in.

### Issue a token

Open the collector, then under **Upload tokens** choose *Issue token*. Give it a
name, such as the machine and the date, and if you like an expiry date, at most 5
years ahead. **The token is shown only once.** Cloud stores only a hash, so nobody
can show it again. Choose *Copy token* and store it at once on the machine as a
file that only the uploading user can read:
[step 1 of the upload guide](../guides/upload-to-cloud.md#1-set-up-fleetrune-cloud).
Never put it in a command line, a script, a ticket or a chat.

What a token can do:

- **Upload only.** It cannot read anything from Cloud.
- **Assigned sites only.** It works for the sites assigned to its collector, and an
  upload to any other site ID is refused with the same answer as for an ID that does
  not exist.

A token starts with `frc_` and the 8 characters that the list shows, such as
`frc_ab12cd34_…`. The list also shows when it was last used, when it expires, and
whether it is *Active*, *Expired* or *Revoked*.

Keep one active token for each collector. Have a second one only while you replace
the first.

### Replace a token

1. Issue a new token on the same collector.
2. Replace the token file on the machine with the new token.
3. Run an upload by hand, or wait for the next night. **Last used** of the new
   token shows the time.
4. Choose *Revoke* next to the old token. Uploads that use it stop at once.

Do this at once when a token may have leaked: it was typed in a command, shown in a
log, put in a ticket, or sent to an address that was not Cloud. The uploader says
so when that happens. Revoking a token deletes nothing that Cloud has stored.

### Revoke a collector

*Revoke collector* in the collector's details stops all its uploads: all its tokens
stop working, and new reports for its sites are refused. The sites keep what they
have and turn stale. **This cannot be undone**: add a new collector for that machine.
Afterwards, *Move its sites* gives all its sites to another collector in one step.
Their site IDs stay the same, and the other collector sends with its own token.

## Sites

**Sites**, *Add site*:

| Field | What to enter |
| --- | --- |
| Site name | A host name, such as `shop.example.com`: letters, digits, hyphens and dots. Unique in the workspace. |
| Client | One of your clients. |
| Environment | Production or Staging. Lists and client reports can show one of them. |
| Collector (optional) | The collector whose token sends this site's reports. **Without one, uploads for the site are refused.** |
| URL (optional) | Used only for the optional [external check](_index.md#what-cloud-does-not-do). It must start with `https://` and name a public host, not an IP address or `localhost`. |

A new site shows *Awaiting scan* until its first report arrives.

**The site ID** is 26 letters and digits. It is on the site's **Summary** tab, and
on *Edit site* under **Upload endpoint**. *Export CSV* on the Sites page has a
column *Site ID* for every site in the list, which can
[fill in the upload list](../guides/upload-to-cloud.md#many-sites).

The site name in Cloud and the label in the scanner's report are separate. Your
upload list ties each report to a site ID and checks its label, so a mixed-up file
is not sent to the wrong client ([labels](../guides/upload-to-cloud.md#2-make-two-lists)).

### Import many sites

**Sites**, *Import*: a CSV file, or rows pasted in, with one site per row:

<!-- docs-check: skip (CSV rows to paste into Cloud) -->
```text
name,client,environment,collector,url
shop.example.com,Bakery Ltd,production,office-server,https://shop.example.com
staging.shop.example.com,Bakery Ltd,staging,office-server,
```

- The header row is optional. With one, the columns can be in any order.
- The client is created if it does not exist. The collector must exist, or the cell
  is empty.
- At most 1,000 rows and 1 MiB. A cell that starts with `=`, `+`, `-`, `@` or a tab
  is refused.
- Every row is checked first, and nothing is saved until you confirm. Then all rows
  are imported, or none.
- An import only adds sites. Leave out the rows of sites that are already there.

### Change or delete a site

*Edit site* changes the name, client, environment, collector or URL. The changes
apply to new reports. What earlier reports said stays as it was.

*Delete site* on the same page deletes the site with all its inventories and its
links to findings. A finding that is then on no site is resolved. Saved client
reports keep their copy, and the audit log keeps its entries about the site. This
cannot be undone.

## Workspace settings

**Settings**, **Workspace**. Every member can see these, only admins can change
them.

| Setting | Meaning |
| --- | --- |
| Agency name | Shown in the menu and at the top of every client report. |
| Mark sites stale after (hours) | 1 to 168, 36 unless changed. A site with no new report for longer is a *Stale scan*, and a collector without uploads for longer is *Offline*. For a nightly scan keep it above 24: one night that runs late would otherwise make every site stale. |
| Compact table rows | Shorter rows in the lists, for everyone in the workspace. |

**Data retention** is in [audit log, export and deletion](audit-and-data.md#how-long-data-is-kept).
**Version baselines** are in [read findings](findings.md#version-baselines).
