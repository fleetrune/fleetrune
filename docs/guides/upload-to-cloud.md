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

## 1. Make a list of reports and sites

Start with a directory of inventories:

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/reports" --include-composer \
  --advisories=testdata/advisories/sample-advisories.json \
  testdata/sites/standard testdata/sites/bedrock
```

You say which report belongs to which site in FleetRune Cloud. The program never
guesses it from a name. It can write a list for you to fill in:

```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --sites-template > "$HOME/fleetrune-demo/sites.txt"
```

Replace each `SITE-ID` with the site's id from FleetRune Cloud, or with `skip`
and nothing after it for a report that must stay with you:

```text
bedrock.json	01jfz3k8r2x9q4m7v6c5b1n0tb	bedrock
standard.json	01jfz3k8r2x9q4m7v6c5b1n0ta	standard
```

The third column is the label in the report. If a file later holds a report with
another label, it is not sent. So a mixed-up file does not end up under the
wrong client. Keep the list in version control and review changes to it.

## 2. Look at what would be sent

<!-- docs-check: skip (the sites file must be filled in first) -->
```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/sites.txt"
```

```text
Preview. Nothing has been sent.

Address: https://cloud.example.com

bedrock.json -> site 01jfz3k8r2x9q4m7v6c5b1n0tb
  WOULD NOT BE SENT: has a list of Composer packages, and nobody has decided whether to send it
    Add --include-composer or --remove-composer.
  label: bedrock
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
fleetrune-upload "$HOME/fleetrune-demo/reports/bedrock.json" --remove-label --remove-composer --print-body
```

## 3. Leave things out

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

## 4. Send

The token comes from a file that only you can read, or from the environment
variable `FLEETRUNE_CLOUD_TOKEN`. There is no flag for it.

<!-- docs-check: skip (needs a token and sends) -->
```sh
mkdir -p -m 700 "$HOME/.config/fleetrune"
(umask 077 && cat > "$HOME/.config/fleetrune/cloud-token")   # paste the token, press Enter, then Ctrl-D

fleetrune-upload "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/sites.txt" --remove-composer \
  --token-file="$HOME/.config/fleetrune/cloud-token" --send
```

Each report gets one line with what happened, and the run ends with a summary. A
report that fails does not stop the others. When the token, the certificate or
the address is wrong, or the service is down, the run stops instead of trying
every site.

Sending a report again is safe. The service recognises the same bytes and keeps
one copy, so after an interrupted run you run the same command again. Use the
same flags: with other ones the bytes differ, and the service answers that it
already has a scan from that time.

## 5. Run it every night

Put the same command, with `--send`, after the scan in your cron job, systemd
timer or CI job ([schedule](schedule.md)). `--send` on the command line is the
only switch: no variable or file turns sending on.

Scan into a new directory each night. `scan-all` also exits 1 when a scan was
only partial, so do not join the two commands with `&&`: a partial report says
that it is partial, and can be sent. A site that could not be scanned has no file
in the new directory, and the upload reports it.

What you approved does not grow by itself. These wait for you, and the exit code
is 1:

- a report that is not in the list, such as a new site;
- a report with another label than in the list;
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
| 4 | run it again later |

In CI, store the token as a protected secret, pass it to this step only, and do
not run the step for pull requests from others.

## If something goes wrong

| Message says | Reason |
| --- | --- |
| `the service has no such site for this token` | the id is wrong, or the site is not assigned to this token's collector. The service does not say which |
| `the service already has a report of this site that is as new or newer` | you sent an older report, or the same scan with other flags. Scan again |
| `the service refused the report as invalid` | the service's reasons follow, marked as its words |
| `not confirmed` | there was no clear answer, so the service may have stored the report. Run the same command again |

All flags, limits and rules: [fleetrune-upload](../reference/cli/fleetrune-upload.md).
What a report can reveal:
[what can still be sensitive](../security/data-collection.md#what-can-still-be-sensitive).
