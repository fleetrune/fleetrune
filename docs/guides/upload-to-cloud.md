---
title: "Upload to FleetRune Cloud"
description: "Send inventories you have approved to the hosted service: see first what would be sent, leave details out, and run it unattended."
weight: 150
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

Build it from source, in a [clone of the repository](../start/install.md#build-from-source):

<!-- docs-check: skip (builds into the repository) -->
```sh
CGO_ENABLED=0 go build -trimpath -o bin/fleetrune-upload ./cmd/fleetrune-upload
sudo install -m 0755 bin/fleetrune-upload /usr/local/bin/
```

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
mkdir -p -m 700 "$HOME/.config" "$HOME/.config/fleetrune"
read -rs TOKEN          # paste the token, press Enter; it is not shown
(umask 077; printf '%s\n' "$TOKEN" > "$HOME/.config/fleetrune/cloud-token"); unset TOKEN
```

## 2. Make two lists

They look alike, so give them different names:

| File | Read by | One line |
| --- | --- | --- |
| `sites.txt` | `fleetrune scan-all --sites-file=` | `LABEL DIR`: which directory to scan |
| `upload-list.txt` | `fleetrune-upload --sites=` | `REPORT.json SITE-ID LABEL`: which report goes where |

**Give every site a label of its own in `sites.txt`**, such as `bakery` and
`florist`. Labels of your own never change, and you decide what name the service
gets. Without one, `scan-all` [makes the label from the
path](../reference/cli/scan-all.md#labels-and-file-names): `/home/bakery/public_html`
becomes `bakery-public_html`, with the name of the client or the account in it, and it
can change when you add a site.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
printf '%s\t%s\n' bakery testdata/sites/standard florist testdata/sites/bedrock > "$HOME/fleetrune-demo/sites.txt"
fleetrune scan-all --out="$HOME/fleetrune-demo/reports" --sites-file="$HOME/fleetrune-demo/sites.txt" \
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
later belongs to another site is the one mix-up that the program cannot see: do not
give an old label to a new site.

**Reports made by FleetRune 0.1** can have labels with numbers, `wordpress` and
`wordpress-2`, that follow the order of the list: after you add or remove a site, they
mean other sites. `fleetrune-upload` holds such reports back. Scan again with 0.2 or
newer. It also holds back reports that share a label.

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
  label: bakery (sent with the report)
[...]

florist.json -> site 01jfz3k8r2x9q4m7v6c5b1n0tb
  WOULD NOT BE SENT: has a list of Composer packages, and nobody has decided whether to send it
    Add --include-composer or --remove-composer.
  label: florist (sent with the report)
  scanned 2026-12-16 21:51 UTC by fleetrune 0.2.0-dev, complete
  WordPress 6.6.2 (bedrock layout), 6 plugins, 1 theme
  11 Composer packages
  1 finding from the advisory source wordfence
  5,787 bytes
[...]
Labels are sent. If you gave a site none, scan-all made it from directory names
(bakery-public_html), so it can be the name of a client or an account.
--remove-label leaves it out.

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
| `--remove-label` | no label (`null`). Your upload list still checks the label in the file |
| `--remove-composer` | nothing that names a Composer package: not the list, the [findings about packages](check-composer-packages.md), the packages that could not be checked, or the package names in findings about plugins and themes. The Composer check says "skipped, not enabled", as if you had scanned without `--include-composer` |

Everything else in the report is sent as the scanner wrote it, and your file is
not changed. If `composer.lock` could not be read completely, the report still says so and
stays partial.

With `--remove-composer` the service does not learn that there were findings about
packages, or that some packages could not be checked. The preview says how many, and
names the second kind:

```text
  Composer packages: removed; the report does not claim to have checked them
  2 findings about Composer packages: removed; the service will not know of them
  1 Composer package that could not be checked: removed; the service will not know of them: example/private-lib dev-main
  your report is partial; without what is removed it is sent as complete
  the report still shows that a list was left out, but not what was in it
  1 finding from the advisory source wordfence
```

**Complete does not mean that the packages are fine.** A report is partial when a check
had a problem, and a check that was skipped is not a problem. So follow up the
packages in your own report: the service cannot remind you.
[What the service can still see](../reference/cli/fleetrune-upload.md#what---remove-composer-leaves-behind)
depends on the report.

A finding that both datasets had stays, without the package's name. It keeps its
severity, which can be the one from the package's advisory. The report then names the source of that
advisory, such as `osv-packagist`. It also keeps the number of plugins and themes that
`composer.lock` names and the scan did not find, without their names: they were not checked,
and the service should know. The preview mentions both. With `--include-composer`
the preview counts the findings that name packages, and all of it is sent.

**Plugins, themes and the findings about them cannot be left out**, not even custom or unknown
ones. The report format has no way to say "something was removed here". A report
without a plugin would look like a site without it, its findings would be gone
too, and the site would look safer than it is. Renaming a plugin would break the
vulnerability check in the same way. If a site has a plugin whose name must not
leave your machine, mark its report `skip`.

### Accepted findings

A report of a scan with [`--accepted`](accept-findings.md) also holds the **reasons
you wrote**, word for word. They can say how a site is protected. A report that has any
is not sent until you choose:

| Flag | What the service gets |
| --- | --- |
| `--include-reasons` | the reasons as you wrote them |
| `--remove-reasons` | no reason (`null` in the report). It still gets which findings are accepted, until when, and whether that covers known exploited vulnerabilities |

This also holds for an acceptance that has expired, or that is
[suspended](known-exploited.md#accepted-findings) because the vulnerability is known to be exploited: the
report keeps its reason. The preview shows every reason once:

```text
bakery.json -> site 01jfz3k8r2x9q4m7v6c5b1n0ta
  WOULD NOT BE SENT: has reasons of accepted findings, and nobody has decided whether to send them
    Add --include-reasons or --remove-reasons.
[...]
  6 findings from the advisory source wordfence, 3 of them accepted
  these reasons from your accepted file are in the report:
    The settings page is blocked at the web server. Reviewed by the web team. (2 findings, accepted until 2027-06-30)
```

`--include-reasons` in a nightly job also covers the reasons you write later.

### Known exploited vulnerabilities

After a scan with [`--exploited`](known-exploited.md) the report says which findings are on
the public list, and when the list was released. Those are public facts, so there is
nothing to decide. The preview names the CVE numbers:

```text
  1 finding marked as known to be exploited, by the public list cisa-kev of 2026-12-14: CVE-2026-90009
```

### Report formats

FleetRune Cloud takes report formats 1.0 and 1.1. A scan with `--accepted`, `--exploited` or a
dataset for Composer packages writes format 1.1, also when nothing in it is accepted or
marked, and no `--remove-` flag changes that. You do not need a scan of its own for the
upload.

If the service answers `the service refused the report as invalid`, the lines below it say
why, and nothing of that report was stored. Only a reason about the format has to do with
these options.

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
`~/fleetrune/upload.sh`, next to the two lists, and change the address:

<!-- docs-check: skip (needs real sites, a token and the service) -->
```sh
#!/bin/sh
PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin
umask 077
cd "$HOME/fleetrune" || exit 2
out="for-cloud/$(date +%F)"        # one directory for each day
mkdir -p for-cloud

fleetrune scan-all --out="$out" --sites-file=sites.txt --advisories=data/wordfence.json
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
30 4 * * *  sh "$HOME/fleetrune/upload.sh"
```

**Do not upload from a directory that you use again every night.** The report of a site
that you renamed or took off the list is still there and is sent again. The service says
"already there", and the upload looks successful although nobody has scanned the
site. In a new directory the report is missing, and the upload says so with exit
code 1.

`--send` on the command line is the only switch: no variable or file turns sending
on.

What you approved does not grow by itself. These wait for you, and the exit code
is 1:

- a report that is not in the list, such as a new site;
- a report with another label than in the list, or with a label that the list does
  not name;
- a report with Composer packages, when the command has neither
  `--include-composer` nor `--remove-composer`;
- a report with reasons of accepted findings, when the command has neither
  `--include-reasons` nor `--remove-reasons`. So if you add `--accepted` to the
  nightly scan, the upload stops until you have decided;
- a report in a format newer than this version of the program can show you.

A new plugin on a site you have approved is sent with the next report. That is
the point of the upload, but know it before you turn it on.

Two texts are not held back. With `--site`, for one report, there is no list that
says which label you expect, so a label that you add to the scan later is sent: add
`--remove-label` if that matters. And findings carry the titles and links of the
vulnerability data you scan with. If you write such a file yourself, its texts are
sent too.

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
| `the service refused the report as invalid` | the service's reasons follow, marked as its words. If they are about the format (`schema_version`): [report formats](#report-formats). If they are about the date (`collected_at`): check the clock of the computer that made the scan, and scan again |
| `the answer is not one that FleetRune Cloud gives` | `--url` is wrong, or a proxy, login page or web server in front of the service answers |
| `has a label that scan-all may have numbered` | reports of `shop` and `shop-2` are only sent if both are there and made by FleetRune 0.2 or newer. Scan both again, or give them other labels |
| `not confirmed` | there was no clear answer, so the service may have stored the report. Run the same command again |

All flags, limits and rules: [fleetrune-upload](../reference/cli/fleetrune-upload.md).
What a report can reveal:
[what can still be sensitive](../security/data-collection.md#what-can-still-be-sensitive).
