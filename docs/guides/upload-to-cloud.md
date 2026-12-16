---
title: "Upload to FleetRune Cloud"
description: "Send inventories you have approved to the hosted service: see first what would be sent, leave details out, and run it unattended."
weight: 110
---

# Upload to FleetRune Cloud

**FleetRune Cloud, the hosted service, is not publicly available yet.** This
page is for people who have been given access, and for everyone who wants to
check beforehand what would leave their machine. Nothing else in FleetRune
needs the service.

`fleetrune-upload` is a separate program. It sends inventories you already have
from `fleetrune scan` or `fleetrune scan-all`, and it sends nothing until you
add `--send`. It never reads a site, and the scanner stays offline. Run it on a
machine of your agency, not on a client's server: the token does not belong
there.

It is not in the 0.1.2 release. Until the next one,
[build it from source](../start/install.md#build-from-source).

## 1. Set up FleetRune Cloud

You need to be an admin of your workspace. In this order:

1. **Clients**, *Add client*: one for each client.
2. **Collectors**, *Add collector*: one for the machine that will upload. Then open
   it and choose *Issue token*. The token is shown only once.
3. **Sites**, *Add site*: choose its client and the collector. A token can send only
   to the sites of its own collector.
4. Open the site and choose *Edit site*. The **Site ID** is under *Upload endpoint*:
   26 letters and digits. You need it in the next step.

Put the token into a file that only you can read:

<!-- docs-check: skip (asks for a token) -->
```sh
mkdir -p -m 700 "$HOME/.config/fleetrune"
read -rs TOKEN          # paste the token, press Enter; it is not shown
(umask 077; printf '%s\n' "$TOKEN" > "$HOME/.config/fleetrune/cloud-token"); unset TOKEN
```

## 2. Make two lists

They look alike, so give them different names:

| File | Read by | One line |
| --- | --- | --- |
| `scan-list.txt` | `fleetrune scan-all --sites-file=` | `LABEL DIR`: which directory to scan |
| `upload-list.txt` | `fleetrune-upload --sites=` | `REPORT.json SITE-ID LABEL`: which report goes where |

**Give every site a label of its own in `scan-list.txt`**, such as `bakery` and
`florist`. Without labels, FleetRune up to 0.1 names the sites after their folders,
and folders with the same name get numbers: `wordpress`, `wordpress-2`. The numbers
follow the order of the list, so after you add or remove a site they mean other
sites. `fleetrune-upload` does not send such reports, nor reports that share a
label.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
printf '%s\t%s\n' bakery testdata/sites/standard florist testdata/sites/bedrock > "$HOME/fleetrune-demo/scan-list.txt"
fleetrune scan-all --out="$HOME/fleetrune-demo/reports" --sites-file="$HOME/fleetrune-demo/scan-list.txt" \
  --include-composer --advisories=testdata/advisories/sample-advisories.json
fleetrune-upload "$HOME/fleetrune-demo/reports" --sites-template > "$HOME/fleetrune-demo/upload-list.txt"
```

The last command writes the second list for you to fill in. The program never
guesses which site a report belongs to. Replace each `SITE-ID` with the site's id,
or with `skip` for a report that must stay with you. The columns are separated by
tabs:

```text
bakery.json	01jfz3k8r2x9q4m7v6c5b1n0ta	bakery
florist.json	01jfz3k8r2x9q4m7v6c5b1n0tb	florist
```

The third column is the label in the report. If the file later holds a report with
another label, it is not sent, so a mixed-up file does not end up under the wrong
client. Keep both lists in version control and review changes to them. A label that
you give to another site later is the one mix-up that the program cannot see.

## 3. Look at what would be sent

<!-- docs-check: skip (the upload list must be filled in first) -->
```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/upload-list.txt"
```

```text
Preview. Nothing has been sent.

Address: https://cloud.example.com

bakery.json -> site 01jfz3k8r2x9q4m7v6c5b1n0ta
  label: bakery
[...]

florist.json -> site 01jfz3k8r2x9q4m7v6c5b1n0tb
  WOULD NOT BE SENT: has a list of Composer packages, and nobody has decided whether to send it
    Add --include-composer or --remove-composer.
  label: florist
  scanned 2026-12-16 21:51 UTC by fleetrune 0.2.0-dev, complete
  WordPress 6.6.2 (bedrock layout), 6 plugins, 1 theme
  11 Composer packages
  1 finding from the advisory source wordfence
  5,787 bytes
[...]
1 report ready to be sent, 1 not ready.
To send, run the same command with --send.
```

The preview needs no token and opens no connection. To read every byte that
would be sent for one report, use `--print-body`:

```sh
fleetrune-upload "$HOME/fleetrune-demo/reports/florist.json" --remove-label --remove-composer --print-body
```

## 4. Leave things out

| Flag | What the service gets |
| --- | --- |
| `--remove-label` | no label (`null`) |
| `--remove-composer` | no Composer packages, and a Composer check that says "skipped, not enabled", as if you had scanned without `--include-composer` |

Everything else in the report is sent as the scanner wrote it, and your file is
not changed. If a Composer check could not finish, the report still says so and
stays partial.

**Plugins, themes and findings cannot be left out**, not even custom or unknown
ones. The report format has no way to say "something was removed here". A report
without a plugin would look like a site without it, its findings would be gone
too, and the site would look safer than it is. Renaming a plugin would break the
vulnerability check in the same way. If a site has a plugin whose name must not
leave your machine, mark its report `skip`.

## 5. Send

<!-- docs-check: skip (needs a token and sends) -->
```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/upload-list.txt" --remove-composer \
  --token-file="$HOME/.config/fleetrune/cloud-token" --send
```

Instead of `--token-file`, the token can be in the environment variable
`FLEETRUNE_CLOUD_TOKEN`. There is no flag for the token itself.

Each report gets one line with what happened, and the run ends with a summary. A
report that fails does not stop the others, with these exceptions, after which the
rest would fail too or go astray:

- the token, the certificate or a redirect is refused;
- something answers that is not FleetRune Cloud, such as a web page or a 404 of
  another server. That one report and the token went to that address: if you do not
  know it, revoke the token;
- the service fails for three reports in a row, or asks you to wait longer than two
  minutes.

Sending a report again is safe. The service recognises the same bytes and keeps
one copy, so after an interrupted run you run the same command again. Use the
same flags: with other ones the bytes differ, and the service answers that it
already has a scan from that time.

## 6. Run it every night

This script scans into a new directory each day and uploads from it. Save it as
`~/fleetrune/nightly.sh`, next to the two lists, and change the address:

<!-- docs-check: skip (needs real sites, a token and the service) -->
```sh
#!/bin/sh
PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin
umask 077
cd "$HOME/fleetrune" || exit 2
out="reports/$(date +%F)"          # one directory for each day
mkdir -p reports

fleetrune scan-all --out="$out" --sites-file=scan-list.txt --advisories=advisories.json
scan=$?

fleetrune-upload "$out" --url=https://cloud.example.com --sites=upload-list.txt \
  --remove-composer --token-file="$HOME/.config/fleetrune/cloud-token" --send
upload=$?

[ "$upload" -ne 0 ] && exit "$upload"
[ "$scan" -gt 1 ] && exit "$scan"  # 1: a scan was partial; its report says so
exit 0
```

Run it once by hand, then every night with cron (`crontab -e`). Cron mails you the
output if mail is set up on the machine; [schedule](schedule.md) has other ways to
get an alert.

<!-- docs-check: skip (crontab entry) -->
```text
30 4 * * *  sh "$HOME/fleetrune/nightly.sh"
```

**Do not upload from a directory that you use again every night.** If a site cannot
be scanned, its old report is still there. It is sent again, the service says
"already there", and the upload looks successful although nobody has scanned the
site. In a new directory the report is missing, and the upload says so with exit
code 1.

`--send` on the command line is the only switch: no variable or file turns sending
on.

What you approved does not grow by itself. These wait for you, and the exit code
is 1:

- a report that is not in the list, such as a new site;
- a report with another label than in the list, or one whose label is numbered or
  not in the list;
- a report with Composer packages, when the command has neither
  `--include-composer` nor `--remove-composer`;
- a report in a format newer than this version of the program can show you.

A new plugin on a site you have approved is sent with the next report. That is
the point of the upload, but know it before you turn it on.

| Exit code | What to do |
| --- | --- |
| 0 | nothing |
| 1 | read the output: at least one report needs you |
| 2 | fix the command or the list; nothing was sent |
| 3 | replace the token |
| 4 | read the message: run it again later, or correct the address |

In CI, store the token as a protected secret, pass it to this step only, and do
not run the step for pull requests from others.

## If something goes wrong

| Message says | Reason |
| --- | --- |
| `the service has no such site for this token` | the id is wrong, or the site is not assigned to this token's collector. The service does not say which |
| `the service already has a report of this site that is as new or newer` | you sent an older report, or the same scan with other flags. Scan again |
| `the service refused the report as invalid` | the service's reasons follow, marked as its words |
| `the answer is not one that FleetRune Cloud gives` | `--url` is wrong, or a proxy, login page or web server in front of the service answers |
| `has a label that scan-all may have numbered` | give every site a label in `scan-list.txt`, scan again, and change the labels in `upload-list.txt` |
| `not confirmed` | there was no clear answer, so the service may have stored the report. Run the same command again |

All flags, limits and rules: [fleetrune-upload](../reference/cli/fleetrune-upload.md).
What a report can reveal:
[what can still be sensitive](../security/data-collection.md#what-can-still-be-sensitive).
