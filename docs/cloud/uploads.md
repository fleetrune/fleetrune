---
title: "Uploads to FleetRune Cloud"
description: "Send reports every night, what Cloud does with each one, what it refuses and why, and where a refusal shows."
weight: 30
---

# Uploads to FleetRune Cloud

Reports reach Cloud only through `fleetrune-upload` (or the same request with
`curl`), from a machine of your agency, never from a client's server. How to build
it, preview what it would send, leave details out, send and run it every night is
in the guide [Upload to FleetRune Cloud](../guides/upload-to-cloud.md). For
Cloud, the address is:

<!-- docs-check: skip (the address of the service) -->
```text
--url=https://cloud.fleetrune.com
```

## The first upload

1. [Set up the workspace](set-up.md): a site assigned to a collector, and a token
   of that collector in a file on the uploading machine.
2. Make the upload list with the site IDs
   ([step 2 of the guide](../guides/upload-to-cloud.md#2-make-two-lists)).
3. Preview without `--send` and read it
   ([step 3](../guides/upload-to-cloud.md#3-look-at-what-would-be-sent)). It needs
   no token and opens no connection.
4. Send with `--send` ([step 5](../guides/upload-to-cloud.md#5-send)).
5. In Cloud, open **Sites**: the site now shows the time of the scan. The audit log
   says "Inventory received", and the collector is *Online*.

## Every night

[upload-nightly.sh](../guides/upload-to-cloud.md#6-run-it-every-night) runs the
nightly scan and then sends what it has just reported. Put it in the crontab in
place of `nightly.sh`.

- Keep **Mark sites stale after** in [Settings](set-up.md#workspace-settings)
  above 24 hours for a nightly job: 36, the default, allows for a night that
  runs late.
- When something is not sent, you get mail from the job, and `last-upload.txt` in
  the folder has what the last upload said. A missing night shows in Cloud only
  when the site turns stale.
- A new site, a report with another label, and a first report with Composer
  packages or reasons of accepted findings all wait until you decide. The guide
  lists [what waits for you](../guides/upload-to-cloud.md#6-run-it-every-night).

## What Cloud does with a report

1. It checks the report strictly: every field, its length and its format. A report
   that fails is not stored at all.
2. It stores it as the site's newest inventory and replaces the site's list of
   components.
3. It works out the findings again: new ones open, those that the scan shows gone
   are resolved, and those that the scan could not check stay. See
   [read findings](findings.md).
4. It updates the site's state, the collector's last check-in, the token's
   **Last used**, and writes "Inventory received" or "Partial inventory received"
   to the audit log, with the collector as its source.

Cloud answers with an ID and a time. **The answer never holds an instruction**:
Cloud cannot ask the uploader to do anything.

The same report sent again is stored once, so after an interrupted run you can
run the same command again. Cloud accepts the reports of current scanner
releases, in the format that the uploader sends. The collector's details list the
formats under **Report format**.

## What Cloud refuses

| Answer | Why | `fleetrune-upload` says | What to do |
| --- | --- | --- | --- |
| 401 | The token is unknown, expired or revoked, or its collector is revoked. | `the service did not accept the token` (exit 3) | Issue a new token ([replace a token](set-up.md#replace-a-token)). |
| 404 | There is no site with this ID, **or the site is not assigned to this token's collector**. Cloud does not say which, so a token cannot find out which sites exist. | `the service has no such site for this token` | Check the ID in the upload list, and the collector on *Edit site*. A site without a collector refuses every upload. |
| 409 | Cloud already has a report of this site that is as new or newer. | `the service already has a report of this site that is as new or newer` | Scan again. An older report, or the same scan sent with other flags, is never stored over a newer one. |
| 413 | The report is larger than 8 MiB. | `the service refused the report as too large` | Keep the report local, or see what [can be left out](../guides/upload-to-cloud.md#4-leave-things-out). |
| 422 | Not a valid report: a format Cloud does not accept, a [rematch](../reference/cli/rematch.md), a scan time more than 10 minutes in the future, or a field outside the format. | `the service refused the report as invalid`, with Cloud's reasons below it | Read the reasons. For a date, check the clock of the machine that scanned. |
| 429 | More than 120 uploads a minute with one token. | `the service asked to send less often` | Wait. The uploader tries again by itself after a wait of up to two minutes, and gives up when Cloud asks for a longer one. |

With `curl`, a body that is not sent as `application/json` gets 415.

### Where a refusal shows in Cloud

Only an invalid report (422) leaves a mark in Cloud, because only then does Cloud
know which site it was for and that the token was right:

- the site's page says *Uploads refused*, when and why;
- the Sites page marks the site, and its *Export CSV* has the column *Upload
  refused*;
- the overview counts such sites, and the collector's details list them under
  **Uploads refused**;
- the audit log says "Upload refused" once, for the first refusal after a report
  that was accepted.

Nothing from the refused report is shown. The mark goes away with the next report
that Cloud accepts. A wrong token or a wrong site ID leaves no trace in Cloud:
read the uploader's output, or `last-upload.txt`.

## When reports stop

A site with no new report for longer than **Mark sites stale after** shows as a
*Stale scan*. Its last report stays, with its date, and the finding *Stale
inventory* lists every such site. Nothing in Cloud reads as current or safe when it
is not. A report that could not check everything makes the site a *Partial scan*.
The collector turns *Offline* after the same number of hours without an upload.
