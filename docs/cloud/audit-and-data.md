---
title: "Audit log, export and deletion"
description: "What the audit log of a Cloud workspace records, how long data is kept, how to export a workspace, and how deleting a workspace or an account works."
weight: 60
---

# Audit log, export and deletion

## The audit log

**Audit log**, under **System**, lists what happened in the workspace: the
activity, its source, who did it and when. Search it, filter it by source, or
choose *Export CSV*. Every member can read it.

| Source | What is recorded |
| --- | --- |
| Workspace | members invited, joined, removed or leaving, role changes, two-step login required or not; clients, sites and site imports; collectors added, revoked or moved, tokens issued and revoked; baselines; settings and retention times; each review of a finding; client reports saved and deleted; workspace exports; old data removed |
| Collectors | each report received, or received as partial, and the first refused upload of a site |

Changes to an account, such as a new password, two-step login turned on or off,
a changed email address or a deleted account, are recorded in every workspace the
person belongs to. Entries name the token by its first characters and never hold a
token, a password or a code.

Nobody can change or delete an entry in Cloud. Entries go only when they are
older than the retention time, or with the workspace.

## How long data is kept

**Settings**, **Data retention**. Every member can see the times, only admins can
change them. Older data is removed every night and cannot be brought back.

| Data | Kept | Can be set to |
| --- | --- | --- |
| Inventory snapshots: the reports as received | 180 days | 30 to 730 days |
| The audit log | 365 days | 180 to 1825 days |

Each site always keeps its latest report, and the earlier ones that its open
findings still rest on, whatever their age. Findings and their review history do
not depend on old reports and stay. Saved client reports stay until someone
deletes them. A shorter time asks for your password, because it deletes data for
good.

## Export a workspace

Admins: **Settings**, **Export or delete**, *Export workspace*, with your password.
You get one JSON file with the clients, sites, inventories, findings, reviews,
client reports, collectors, members and audit log of the workspace. Collector
tokens are not in it.

- **The last entry of a whole file is `complete`**, with the number of rows of each
  table. A file without it is not whole: the download broke off.
- The file shows one moment, whatever is uploaded or deleted while it is made.
- A large workspace takes a while before the download starts. One export runs at a
  time for each workspace.
- The audit log says "Workspace export requested", then whether it was sent,
  broke off or failed. "Sent" does not prove that the file arrived.

**The file lists possible vulnerabilities of your clients' sites.** Keep it as
private as the reports.

## Delete a workspace

Admins: **Settings**, **Export or delete**, **Delete workspace**. Type the name of
the workspace and your password.

**The workspace is deleted at once.** There is no waiting period and no way to
bring it back, so export first if you need a copy. Deleted: the clients, sites,
inventories, findings, reviews, client reports, collectors and their tokens,
invitations, baselines, external checks and the audit log. The page lists the
numbers before you confirm.

- Collectors can no longer upload: their tokens are gone with the workspace.
- All members lose access but keep their own accounts. Admins get an email.
- The catalogue of plugin, theme and package names that all workspaces share
  stays. It does not say who uses them.
- Nothing changes on your clients' sites.

## Delete your account

**Your account**, *Delete account*. While you are the only admin of a workspace,
it is refused: first make someone else an admin in **Settings**, or delete the
workspace. Then type your email address and your password.

**The account is deleted at once**, and you are signed out everywhere. Deleted:
your sign-in details, two-step login, memberships, and invitations you sent that
are still open. A workspace of yours that is empty is deleted too.

The workspaces you worked in keep your reviews and reports, without your name. Their
audit logs keep your name and email address as they were, until their retention
time ends.

## Backups

Deleting in Cloud is final at once. The service's backups still hold deleted data
until they expire, after about 60 days. Cloud keeps a list of what was deleted, by
ID only, so that it is deleted again if a backup is ever restored.
