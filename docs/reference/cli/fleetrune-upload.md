---
title: "fleetrune-upload"
description: "Preview, redact and send inventories to FleetRune Cloud: every flag, the sites file, how the program connects, and what it sends."
weight: 60
---

# fleetrune-upload

Sends inventories to FleetRune Cloud, a hosted service that is **not publicly
available yet**. It shows what it would send and sends nothing without `--send`.
It never reads a site. Step by step:
[upload to FleetRune Cloud](../../guides/upload-to-cloud.md).

<!-- BEGIN GENERATED: upload-help -->

```text
fleetrune-upload sends inventories written by fleetrune to FleetRune Cloud, a
hosted service. The service is not publicly available yet.

Without --send it sends nothing: it checks the reports and shows what would be
sent, and where. It never reads website files. The scanner, fleetrune, has no
network access and does not need this program.

Usage:
  fleetrune-upload DIR         --url=URL --sites=FILE [--send]
  fleetrune-upload REPORT.json --url=URL --site=ID    [--send]
  fleetrune-upload DIR --sites-template
  fleetrune-upload REPORT.json --print-body
  fleetrune-upload --version | --help

DIR is a directory written by "fleetrune scan-all --out=DIR"; REPORT.json is
the output of "fleetrune scan --format=json".

Where to:
  --url=URL            Address of the service, without a path. https only;
                       plain http only to this computer, for tests.
  --site=ID            The site's id in FleetRune Cloud, for one report.
  --sites=FILE         Which report belongs to which site, one per line:
                         REPORT.json  SITE-ID  LABEL
                         REPORT.json  skip
                       separated by tabs (or spaces). A report whose label is
                       not LABEL is not sent; without LABEL it is not checked.
                       Reports that are not in the file are never sent.
  --sites-template     Print such a file for DIR, to fill in the site ids.

What to send:
  --remove-label       Leave out the label given with --label or by scan-all.
  --remove-composer    Leave out the list of Composer packages. The report then
                       says that they were not checked.
  --include-composer   Send the list of Composer packages. A report that has
                       one is not sent until you choose one of the two.
  --print-body         Print exactly what would be sent for REPORT.json.

  Plugins, themes and findings cannot be left out: the report format cannot
  say that something was removed, so the site would look safer than it is.

Sending:
  --send               Send. Nothing else turns sending on: no environment
                       variable and no file does.
  --token-file=FILE    Read the token from FILE, which only its owner may be
                       able to read (chmod 600). Without it, the token comes
                       from the FLEETRUNE_CLOUD_TOKEN environment variable.
                       It is never accepted as a flag and never printed.

Sending a report again is safe: the service recognises it and stores it once.
A report is tried up to 3 times; redirects are never followed.

Examples:
  fleetrune-upload reports --sites-template > sites.txt   # then add the ids
  fleetrune-upload reports --url=https://cloud.example.com --sites=sites.txt
  fleetrune-upload reports --url=https://cloud.example.com --sites=sites.txt \
    --token-file="$HOME/.config/fleetrune/token" --send

Exit codes:
  0  every report was stored, was there already or is marked skip; in a
     preview, every report is ready to be sent
  1  at least one report was not sent and needs your attention; the others
     were handled
  2  invalid usage, or a path or the sites file cannot be used; nothing sent
  3  the token is missing, malformed or not accepted
  4  the service could not be reached, reported an error or asked to wait too
     long; or interrupted; or writing to stdout failed. Run it again later
```

<!-- END GENERATED -->

## Reports

The argument is one inventory file, or a directory. From a directory it takes
the regular files directly inside it whose names end in `.json`. A file must be a
valid inventory in format 1.0, as `fleetrune validate` checks it, and at most
8 MiB. A newer format is refused until this program can describe it in the
preview.

In a directory, reports that share a label are not sent, also when one of them is
marked `skip`: `scan-all` numbers such files in the order of its arguments, so the
file name does not say for certain which site it is. Give every site its own
label.

## The sites file

UTF-8 text, at most 1 MiB. One report per line; empty lines and lines that start
with `#` are ignored. Columns are separated by tabs, or by spaces when the line
has no tab.

| Column | Value |
| --- | --- |
| file name | as in the directory, without a path |
| site id | 26 characters, from FleetRune Cloud, or `skip` |
| label | optional; the report's label must be exactly this |

One line that cannot be read, or the same file or site twice, refuses the whole
file with exit code 2, and nothing is sent.

## What is sent

One HTTP request per report:

- `POST URL/api/v1/sites/SITE-ID/inventories` with the report as the body. Without
  `--remove-...` the body is the file, byte for byte; with one, only the removed
  values differ. `--print-body` prints it.
- The headers `Authorization` with the token, `Content-Type`, `Accept` and
  `User-Agent` (`fleetrune-upload` and its version). No file name, no host name, no
  cookies.

The service also sees the IP address of the connection.

## How it connects

- HTTPS with the system's certificates, TLS 1.2 or newer. There is no flag to turn
  the check off. Plain `http` works only with `localhost` and loopback addresses,
  for tests.
- `HTTPS_PROXY` and `NO_PROXY` are honoured, and on Linux `SSL_CERT_FILE` and
  `SSL_CERT_DIR` ([environment variables](_index.md#environment-variables)).
- A redirect is never followed, not even on the same host, because the request
  carries the token. It stops the run.
- One minute per attempt, at most 3 attempts per report. It tries again after a
  network failure, a server error (5xx) or 429, and waits as long as `Retry-After`
  asks, up to 2 minutes; a longer wait ends the run with exit code 4.
- The run stops at a rejected token, a redirect, a certificate that does not
  verify, a rate limit that does not end, Ctrl-C, or 3 reports in a row that
  failed because of the service or the network. The summary counts what was not
  tried.
- At most 64 KiB of an answer is read. Its text is data: control characters are
  removed, it is cut to a few short lines and marked as the service's words, and
  nothing in it changes what the program does. A report counts as stored only
  when the answer has the expected status and an id.

## The token

`--token-file` names a regular file, not a symbolic link, that belongs to you or
root and that nobody else can read (`chmod 600`). On Windows the program cannot
check that and refuses `--token-file`. Without the flag, the token comes from
`FLEETRUNE_CLOUD_TOKEN`. A `--token` flag is refused, because other users can
see command lines and shells keep them. The token is never printed. A preview does
not read it.

## Output

The preview and one line per report go to stdout; errors go to stderr as
`fleetrune-upload: error: MESSAGE`. The program writes no files.

Exit codes: [fleetrune-upload](../exit-codes.md#fleetrune-upload).
