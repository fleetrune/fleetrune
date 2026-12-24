---
title: "What FleetRune Cloud stores"
description: "Which data Cloud keeps about your sites, your team and your uploads, what the uploader leaves out, and what Cloud never receives."
weight: 70
---

# What FleetRune Cloud stores

For whoever decides whether client data may go to Cloud. Cloud gets only what
`fleetrune-upload` sends, and the uploader shows all of it before you send
anything: `--details` for a summary, `--print-body` for every byte
([look at what would be sent](../guides/upload-to-cloud.md#3-look-at-what-would-be-sent)).

## What Cloud never receives

The scanner does not read these, so no report can hold them: the site's
`wp-config.php` or `.env`, its database, passwords and keys, uploads, logs, and
the contents of any file. Cloud has no access to the sites or to the machines that
scan them: it holds no SSH keys or site logins, and it can send no commands.
[Every file the scanner opens](../security/data-collection.md).

Not sent by the uploader either: the names of your report files, your upload list,
other reports, and the host name and user name of the machine that sends.

## What each upload holds

One report of one site, in a format that Cloud accepts:

- the WordPress version and layout;
- each plugin, must-use plugin and theme: its slug, the file it was found in, its
  version and the PHP and WordPress versions it says it needs. Activation is sent
  as unknown;
- Composer packages, with their names and versions, only if you choose
  `--include-composer`;
- the findings: advisory IDs, titles, CVE numbers, severity, fixed versions and the
  links of the vulnerability data you scanned with, and which findings are known
  to be exploited;
- which findings you accepted in the scan and until when, and the reasons you wrote
  only with `--include-reasons`;
- the result of each check, and the names and dates of the datasets used;
- with `--releases`, the latest listed versions and the name of the release file;
- with `--core-checksums`, the counts of core files compared and the names of the
  core files that differ, are missing or were not read;
- the scanner version, the time of the scan, and the site label unless you use
  `--remove-label`.

The uploader always removes the client ID, the details of a saved WP-CLI list, the
plugin coverage and marks of Composer branches checked by hand. The exact list,
field by field: [what fleetrune-upload sends](../security/data-collection.md#what-fleetrune-upload-sends).

With each upload Cloud also gets the site ID, the token, the name and version of
the uploader, and the IP address of the connection.

**A component list is still sensitive.** Which plugins and versions a site runs,
and which are vulnerable, is what an attacker wants. A custom plugin's slug or a
label can name the client. Read
[what can still be sensitive](../security/data-collection.md#what-can-still-be-sensitive),
and mark a report `skip` in the upload list if it must stay with you.

## What Cloud keeps

| Data | Where it comes from | How long |
| --- | --- | --- |
| Each report as received, and the components of each site | uploads | [180 days unless changed](audit-and-data.md#how-long-data-is-kept); the latest and those that open findings need, as long as needed |
| Findings, their reviews, owners and closing reasons | the reports and your team | until the workspace is deleted |
| Clients, sites with their names, environments and URLs, baselines | your admins | until deleted |
| Collectors with their name and region; tokens as a hash, with their first characters, name and dates | your admins | until deleted; a token is never stored as it was shown |
| Saved client reports, each a frozen copy | your team | until deleted |
| The audit log | every change and upload | 365 days unless changed |
| Members: name, email address, role, password as a hash, two-step login key encrypted, recovery codes as hashes | your team | until the account is deleted |
| Signed-in sessions, with the IP address and browser of each | signing in | while the session lasts |
| Invitations: role, expiry, and the email address until the invitation is accepted | your admins | the address is removed when it is accepted |

The external check, when it is on, adds the status, response time and certificate
expiry of the site's URL.

What deleting removes, and the backups that still hold it for about 60 days:
[audit log, export and deletion](audit-and-data.md#backups).

The catalogue of plugin, theme and package names is shared by all workspaces. It
holds names only, not who uses them.
