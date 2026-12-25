---
title: "fleetrune-upload"
description: "Preview, redact and send inventories to FleetRune Cloud: every flag, the sites file, how the program connects, and what it sends."
weight: 60
---

# fleetrune-upload

In the release since 0.7.0 ([install](../../start/install.md#the-program-for-fleetrune-cloud)).

Sends inventories to [FleetRune Cloud](../../cloud/_index.md), a hosted service in a
private pilot, by invitation. It shows what it would send and sends nothing without `--send`.
It never reads a site. Step by step:
[upload to FleetRune Cloud](../../guides/upload-to-cloud.md).

<!-- BEGIN GENERATED: upload-help -->

```text {class=flow}
fleetrune-upload sends inventories written by fleetrune to FleetRune Cloud, a
hosted service in a private pilot. Accounts are by invitation.

Without --send it sends nothing: it checks the reports and shows what would be
sent, and where. It never reads website files. The scanner, fleetrune, has no
network access and does not need this program.

Usage:
  fleetrune-upload DIR         [--url=URL] --sites=FILE [--details | --send]
  fleetrune-upload REPORT.json [--url=URL] --site=ID    [--details | --send]
  fleetrune-upload DIR --sites-template
  fleetrune-upload REPORT.json --print-body
  fleetrune-upload --version | --help

DIR is a directory written by "fleetrune scan-all --out=DIR"; REPORT.json is
the output of "fleetrune scan --format=json". Upload the original scan.
Cloud does not yet store reports from fleetrune rematch.

Where to:
  --url=URL            Address of the service, without a path. https only;
                       plain http only to this computer, for tests.
                       Required only with --send.
  --site=ID            The site's id in FleetRune Cloud, for one report.
  --sites=FILE         Which report belongs to which site, one per line:
                         REPORT.json  SITE-ID  LABEL
                         REPORT.json  skip     LABEL
                       separated by tabs (or spaces). LABEL is the label in the
                       report: with another one, or with none here, the report
                       is not sent. Two lines may not have the same label.
                       Reports that are not in the file are never sent.
  --sites-template     Print such a file for DIR, to fill in the site ids.
                       Preview warns for each SITE-ID left to fill in.
                       With --send, one placeholder stops the whole run.

What to send:
  --remove-label       Leave out the label. If you gave the site none, scan-all
                       made it from directory names (bakery-public_html), so it
                       can be the name of a client or an account.
  --remove-client      Leave out the client ID (format 1.3 and later). It is
                       the name that --client gave the site in the scan, so
                       it can be the name of a client.
  --remove-composer    Leave out the Composer packages: the list, the findings
                       about them, which of them could not be checked, and
                       their names in other findings. The report then says that
                       they were not checked, and can change from partial to
                       complete; the preview says so. It keeps the number of
                       plugins and themes that composer.lock names and the scan
                       did not find, without their names.
  --include-composer   Send all of that. A report with a list of Composer
                       packages is not sent until you choose one of the two.
  --remove-reasons     Leave out the reasons of accepted findings. The report
                       still says which findings are accepted and until when,
                       with null in place of each reason.
  --include-reasons    Send the reasons as you wrote them in the accepted file.
                       A report that has any, also of an acceptance that has
                       expired or is suspended, is not sent until you choose
                       one of the two.
  --print-body         Print exactly what would be sent for REPORT.json.

  Plugins, themes and the findings about them cannot be left out: the report
  format cannot say that something was removed, so the site would look safer
  than it is.

Preview:
  --details            Show the full preview for each report, including reasons
                       and package details. Without it, one or two lines per
                       report. Only for a preview.

  With --core-checksums the full preview counts files outside the read rules,
  files too large to compare and files not read before a limit.
  With --releases the full preview counts available updates and shows the age of
  the release data at scan time. The comparisons and file name are sent.
  A missing optional composer.lock is reported even with --remove-composer.
  Formats 1.3 and 1.4 are sent as the scan wrote them, and need a FleetRune
  Cloud that reads them. The full preview shows the client ID, counts the
  activation states and the slugs without advisory records, and names the
  WP-CLI list, each further WordPress dataset and the Composer branches
  checked by hand with their end dates.
  Cloud has no site for a component scan. Upload a WordPress site scan instead.

Sending:
  --send               Send. Nothing else turns sending on: no environment
                       variable and no file does.
  --token-file=FILE    Read the token from FILE, which only its owner may be
                       able to read (chmod 600). Without it, the token comes
                       from the FLEETRUNE_CLOUD_TOKEN environment variable.
                       It is never accepted as a flag and never printed.

Sending a report again is safe: the service recognises it and stores it once.
A report is tried up to 3 times; redirects are never followed. The run ends at
the first answer that FleetRune Cloud would not give, so that a wrong address
does not get every report.

Examples:
  fleetrune-upload reports --sites-template > upload-list.txt   # then add the ids
  fleetrune-upload reports --url=https://cloud.example.com --sites=upload-list.txt
  fleetrune-upload reports --url=https://cloud.example.com --sites=upload-list.txt \
    --token-file="$HOME/.config/fleetrune/cloud-token" --send

Exit codes:
  0  every report was stored, was there already or is marked skip; in a
     preview, the address and SITE-ID placeholders may still be missing
  1  at least one report was not sent and needs your attention; the others
     were handled
  2  invalid usage, or a path or the sites file cannot be used; nothing sent
  3  the token is missing, malformed or not accepted
  4  the service could not be reached, reported an error or asked to wait too
     long, or something else answered at this address; or interrupted; or
     writing to stdout failed. Read the message, then run it again
```

<!-- END GENERATED -->

## Reports

The argument is one inventory file, or a directory. From a directory it takes
the regular files directly inside it whose names end in `.json`. A file must be a
valid inventory in format 1.0 through 1.4, as `fleetrune validate` checks it, and at most
8 MiB. A newer format is refused until this program can describe it in the
preview. A scan writes 1.0 by default or 1.1 with `--accepted`, `--exploited`
or a Composer dataset. It writes 1.2 with `--releases`, `--core-checksums` or
`--no-composer-dev`, when `--include-composer=if-present` finds no lockfile,
when it lists advisories to check by hand,
or instead of 1.1 when `update_advice` says more than `update_to`.
A client ID needs [1.3](../inventory-schema.md#what-13-adds).
Saved coverage, a WP-CLI list, a component scan or a Composer branch
checked by hand needs [1.4](../inventory-schema.md#what-14-adds).

Preview works without `--url`. It warns for each `SITE-ID` left in
the template. `--send` requires the address and a completed list.
By default each report takes one or two lines. Use `--details` for the
full preview, including reasons and package details. It cannot be combined
with `--send`, `--print-body` or `--sites-template`.
A finding counts once per advisory, component and site. When several
entry files match, the full preview also gives the number of records
in the upload. It counts advisory records to check by hand, including the
IDs, severity, affected versions and fixes that would be sent.

The uploader sends 1.3 and 1.4 site scans unchanged, with their format
number, and needs a FleetRune Cloud that reads them. Cloud has no site for a
component scan, so the uploader refuses one. The full preview shows the client
ID, counts activation states and slugs without advisory records, and names the
WP-CLI list, each further WordPress dataset and each Composer branch checked by
hand with its end date ([report formats](../../guides/upload-to-cloud.md#report-formats)).
`--remove-client` leaves out `client`. Check the site label separately. It can
name the same client. An older Cloud refuses these formats with
`schema_version` (exit 1). The uploader then says that this Cloud does not read
the format yet and to contact support. It does not send an older format instead.

A report that has reasons of accepted findings needs
`--include-reasons` or `--remove-reasons`, and one that has a list of Composer packages
needs `--include-composer` or `--remove-composer`. These options leave the format alone.
1.0 cannot say that a finding is accepted and would show it as open. The uploader
sends original scans in 1.0 through 1.4. It refuses a report
with `rematched: true` (exit 1). The message gives the comparison date and
the collection date. Upload the original scan.

`update_advice` (format 1.2) holds version numbers and a state, and nothing that names
anything else, so it needs no decision. The full preview counts the components that have it. No
option changes it: `--remove-composer` takes a package's findings away with their advice, and a
finding about a plugin or theme keeps its own. The core comparison of 1.2 (`core_checksums`,
`mismatched_checksum_version` and the sixth check) holds counts, a digest and paths of WordPress
core that the checksum file lists, and no option changes it either
([what that sends](../../guides/upload-to-cloud.md#core-files)). The full preview sums it up in one
line, and names `--no-composer-dev` while `composer_development_left_out` is true. Nothing that
the format does not have is sent: a report with an unknown field is invalid.

The full preview counts [available updates](../../guides/upload-to-cloud.md#available-updates)
by component type and shows when the data was generated and its age at scan time.
It marks stale data. The service gets `release_data` and each component's
`release` unchanged, except for entries removed with their Composer packages.

### Refused flags

`--remove-plugins`, `--remove-themes` and `--remove-findings` give exit 2.
The inventory has no way to say those entries were removed. The report
could make the site look safer than it is. Mark the whole report `skip`
in the sites file if you cannot share it.

`--token` also gives exit 2. A command line can be visible to other users
and saved in shell history. Use `--token-file` or `FLEETRUNE_CLOUD_TOKEN`.

### What `--remove-composer` leaves behind

With no package list there is nothing to remove. A skipped check keeps
`not_enabled` or `optional_not_found`. The latter means that the scan
looked for an optional `composer.lock` and found none.

After removing a list, the report reads like a scan without `--include-composer`
and without the dataset for packages: the check of the packages is skipped, and the check
against the vulnerability data says only how the other components went. If packages were the
only thing that was checked, the report says that nothing was. Three things stay:

- a problem with `composer.lock` itself;
- in format 1.1, when plugins and themes were read, `missing_software`: the number of plugins
  and themes that `composer.lock` names and the scan did not find;
- in a finding about a plugin or theme that a package's advisory was merged into: the
  severity, the fixed version, the CVE numbers and the mark of a known exploited
  vulnerability. Some of them may come from the package's advisory, and the file does not say
  which. They describe the plugin or theme and name no package. Without them the finding
  would look less urgent than it is. `update_to` and, in format 1.2, `update_advice` stay too:
  the package's advisories can be why the scan names a later version than the highest fix.

In format 1.2, `composer_development_left_out` becomes `false` with the Composer check, as in a
scan without `--include-composer`. When the check keeps a problem with `composer.lock`, the field
stays as it was: it says how that check ran.

What the service can and cannot know from such a report:

| | |
| --- | --- |
| The packages were not checked, as far as this report says | yes: the Composer check is `skipped` with `not_enabled` or `optional_not_found`, or has the problem with `composer.lock`, and there is no dataset for packages |
| A list was left out | yes, when `missing_software` is a number, also 0, while `composer` is `null`. Otherwise the report reads like a scan without `--include-composer`: in format 1.0, or when plugins or themes were not read |
| A dataset for packages was used | not stated. The format, or the source of a severity, can give it away. So can format 1.2 without a core comparison and without any `update_advice` that `update_to` could not say: what needed 1.2 may have been a package's advice, or `--no-composer-dev` |
| How many packages there were, and how many findings about them | no, only that there were at least as many packages as `missing_software` says |
| That some packages could not be checked, how many and which | no |
| That the report was partial because of them | no: it is sent as `complete` when nothing else was partial |

The format has no field for the last three. The full preview tells you about the findings, the
packages that could not be checked and the change to complete.

### Labels that are held back

Some labels do not say for certain which site a report is about. Their reports are
not sent, and `--sites-template` leaves them out:

- **The same label twice** in a directory, also when one of the two is marked
  `skip`. `scan-all` numbers such files (`shop.json`, `shop-2.json`) in the order of
  its arguments.
- **Numbered labels:** `shop-2` and higher, when there is also a `shop` in the
  directory or in the sites file. Up to 0.1, `scan-all` made such labels from
  directories with the same name, also in the order of its arguments. Newer versions
  never number a label, so these reports are sent if all of them are there and were
  made by 0.2 or newer. If one is missing, the others wait too: the list may still be
  from the time of the numbers.

Give every site a label of its own in the `--sites-file` of `scan-all`, and scan
again.

## The sites file

UTF-8 text, at most 1 MiB. One report per line; empty lines and lines that start
with `#` are ignored. Columns are separated by tabs, or by spaces when the line
has no tab.

| Column | Value |
| --- | --- |
| file name | as in the directory, without a path |
| site id | 26 characters, from FleetRune Cloud, or `skip` |
| label | the report's label, letter for letter. A report that has a label is not sent without it. A report that has none can only be sent with a warning |

One line that cannot be read, or the same file, site or label twice, refuses the whole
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
- A new connection for each request, one minute per attempt, at most 3 attempts per
  report. Between them it waits as long as `Retry-After` asks, up to 2 minutes, or
  2 and then 8 seconds; a longer wait ends the run with exit code 4.
- Ctrl-C and SIGTERM end the run with a summary.

What each answer means:

| Answer | Tried again | May have been stored | The run |
| --- | --- | --- | --- |
| 201, 200 with an id | | stored, already there | goes on |
| any other 2xx | no | yes | stops |
| 3xx | no | no | stops |
| 401 | no | no | stops, exit code 3 |
| 404 with the service's message for an unknown site | no | no | goes on |
| 409, 413, 422 in the service's error format | no | no | goes on |
| 407, also when a proxy refuses the connection | no | no | stops |
| 408 | yes | yes | stops after 3 such reports in a row |
| 429 | yes | no | stops if it does not end |
| 5xx, such as 500, 503 or 524 | yes | yes | stops after 3 such reports in a row |
| every other 4xx, or a web page | no | no | stops |
| no connection, or TLS fails | yes | no | stops after 3 such reports in a row |
| the certificate does not verify | no | no | stops |
| the connection breaks, or no answer in time | yes | yes | stops after 3 such reports in a row |

Where several attempts differ, one that may have been stored counts. Such a report is
"not confirmed" in the summary; sending it again is safe. The summary also counts
what was not tried.

Other rules:

- At most 64 KiB of an answer is read. Its text is data: control characters are
  removed, it is cut to a few short lines and marked as the service's words, and
  nothing in it changes what the program does. Only the advice after it differs: about
  the format when the service names `schema_version`, about the clock when it names
  `collected_at`. A report counts as stored only
  when the answer has the expected status and an id.

## The token

`--token-file` names a regular file, not a symbolic link, that belongs to you or
root and that nobody else can read (`chmod 600`). On Windows the program cannot
check that and refuses `--token-file`. Without the flag, the token comes from
`FLEETRUNE_CLOUD_TOKEN`; both together are an error.

On macOS, access can also be given by an access control list, which the program does
not see. `ls -le FILE` shows it, `chmod -N FILE` removes it. On Linux such access
shows in the group part of the mode, and the file is refused.

The token is never printed. A preview does not read it.

## Output

The preview and one line per report go to stdout; errors go to stderr as
`fleetrune-upload: error: MESSAGE`. The program writes no files.

Exit codes: [fleetrune-upload](../exit-codes.md#fleetrune-upload).
