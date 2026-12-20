---
title: "fleetrune report"
description: "Show a saved inventory in text or Markdown. Make a Markdown report for each client."
weight: 25
---

# fleetrune report

Shows one saved inventory as a readable report, without scanning again. Use it to look
at one site after a [`scan-all`](scan-all.md) run, or to make the Markdown for a ticket
from a file you already have. You can also turn a directory of
inventories into [one report per client](#for-a-client).

<!-- BEGIN GENERATED: help report -->

```text {class=flow}
Usage: fleetrune report FILE [flags]
       fleetrune report DIR --audience=client [--client=ID | --out-dir=DIR]

Shows saved inventories from scan, scan-all or rematch. A directory needs
--audience=client. Select a client or give an output directory if the
inventories have different client IDs. Nothing is checked again.
For a rematch it gives both dates and names the builds that collected
and compared the versions. As in scan, each list
of core paths shows up to 20 names and the number left out. The JSON
inventory keeps the full lists.
Coverage shows gaps at scan time and notes must-use plugins without a
version header. The headline and work list count each advisory once per component,
even for a plugin with several main files. Exploited findings come first,
then the worst severity. Review a component with no fix for its worst finding.
Check unconfirmed advisories by hand. They are counted separately.
Text warns on stderr too when data was stale at scan time.
An acceptance that has run out since the scan counts as expired.

Flags:
  --format=text|markdown   text for people (default), markdown for tickets and
                           maintenance reports. --format=md also gives Markdown.
  --audience=client        Markdown with a summary, open and accepted findings,
                           a count of items to check by hand, updates and dates.
                           For changes use fleet diff OLD NEW --audience=client
  --sites=FILE             with --audience=client, include sites on the scan-all
                           list without a current inventory as not scanned
  --client=ID              with --audience=client, select this exact client ID
  --out-dir=DIR            with --audience=client, save one Markdown file per
                           client ID. Linux and macOS only. Give a new or
                           empty directory outside every site. Leave out
                           --client and --client-name. Sites without a client ID
                           are skipped with a warning.
                           Prints each file name on stdout after writing it.
  --client-names=FILE      with --out-dir, one client ID, a tab and a display name
                           per line. Up to 1 MiB and 5,000 lines. An ID missing
                           from the file stays in the heading.
                           A bad line stops the command before writing (exit 2).
  --client-name=TEXT       display name in the heading, with --audience=client
  --agency-name=TEXT       who prepared it. Both names take up to 100 printable
                           characters on one line
  --all-findings           text: detail every finding, as for scan
  --width=N                columns of the text, 40 to 300 (default: COLUMNS, else
                           100)
  --color                  colour also when the output is not a terminal, such as
                           for less -R
  --no-color               no ANSI colour

Format 1.4 can show saved plugin coverage and the age of an activation list
at scan time, with the number of names that did not match a plugin or theme.
Client reports omit the activation list. They give vulnerability data
dates and name sources only in the required attribution. Finding titles
link to the notices. Addresses with a source ID go with the attribution.

"Update to" names the version that a scan found to clear all findings of a
component that have a fix, and to bring no other known vulnerability. An
inventory of schema 1.2 or later holds what the scan said also when that is not the
highest "fixed in" version ("6.7.2, not 6.7.1"), or when no version is clean.
One of schema 1.0 does not hold it, and one made by 0.2.0 can have it wrong. For
these, and for one of schema 1.1 where the highest "fixed in" version is
vulnerable itself, report gives that version as "at least". Only the report of
the scan itself can then name a better one.

FleetRune 0.2.0 and earlier missed vulnerabilities of a WordPress version with two
numbers, such as 6.9. The report of such a file says so: scan the site again.

Exit code 0 when printed or saved, 1 for missing sites with --sites,
2 for invalid usage and 4 for an input or output failure.
For several sites: fleetrune fleet summary DIR.

Examples:
  fleetrune report "$HOME/fleetrune/inventories/2026-12-15/acme.json"
  fleetrune report acme.json --format=markdown > acme.md
```

<!-- END GENERATED -->

```sh
fleetrune report testdata/inventories/acme-shop.json
fleetrune report testdata/inventories/acme-shop.json --format=markdown
fleetrune report testdata/inventories/clinic.json --width=60
```

## For a client

Use `--audience=client` for a shorter Markdown report. It includes the
reasons for accepted findings. An expired decision counts as open today.
For a [monthly report](../../guides/client-report.md) with the changes
since an earlier scan, use `fleet diff OLD NEW --audience=client`.

With `--audience=client` you can also give one directory of inventories.
Use `--client=ID` to select one group or `--out-dir=DIR` to write
[one file per client ID](../../guides/client-report.md#one-directory-for-all-clients).
Add [`--sites=FILE`](fleet.md#sites-without-a-scan) to include missing
sites in the summary, even for a client with no inventory. The report
gives counts and the data date first. It counts items to check
by hand. Leave out `--audience=client` for the advisory details.

Set the display name with `--client-name` for one report or `--client-names=FILE` with
`--out-dir`. Each saved file name goes to stdout. `--agency-name` works for
one report or all of them. The same [rules for client Markdown](fleet.md#client-markdown)
apply to all three commands.

For a [component scan](scan.md#component-repositories), the report covers
the theme or plugin and any locked packages. It leaves out site checks.
A guess from the folder name needs checking by hand. JSON keeps the
skipped checks. A saved branch review shows its last day, if given.
The report keeps the decision at scan time.

## How it differs from the scan

The report has the same sections, the same order and the same date as the one `scan` printed. Two
things can differ:

- **Acceptances run out.** An accepted finding whose last day has passed since the scan counts as
  open again, as in the [fleet views](fleet.md#findings). The day is judged in UTC.
- **"Update to" says "at least" more often.** During a scan, FleetRune checks whether a version
  clears all findings of a component that have a fix and brings no other known vulnerability. Schema 1.0 does not store
  that answer, so the report gives the highest fixed version among the findings. Schema 1.1 has it
  in [`update_to`](../inventory-schema.md#which-version-to-update-to), but not the later version that `scan`
  names when the highest one is vulnerable: where `scan` said "6.7.2, not 6.7.1", the report says "at least
  6.7.1". Schema 1.2 has that too, in `update_advice`, and the report then says what `scan` said.
  See [when FleetRune writes 1.2](../inventory-schema.md#what-12-adds). In a file made by 0.2.0 the
  answer can be wrong, so it is not used.

A file that FleetRune 0.2.0 or earlier made about a WordPress version with two numbers, such as 6.9, [misses
findings](../matching.md#two-spellings-of-one-release). The report says so above them.

The headline counts an advisory once per component. Matching entries
with the same findings share a row. The inventory keeps each entry.
When a version could not be checked, a 1.2 or later report can show the advisory
ID, severity, affected versions and fixes saved in `details`.

`report` uses only the findings already saved. Use [rematch](rematch.md)
to compare the same versions with newer data. When you open that result,
the collection age is shown as of today. Its status and the age of the
data are those at the time of the comparison. The version checks above
use `matched_by` for a rematch. The original build is in `scanner_version`.

The [coverage and work list](../../start/read-a-report.md#coverage) use
the saved versions, checks, dates and findings. To check for gaps in a
script, use `fleet findings FILE --fail-on=incomplete`. A successful
`report` gives 0 whatever the scan found. With `--sites`, a missing scan gives 1.

## What is refused

| Given | Result |
| --- | --- |
| A directory without `--audience=client` | exit 4, with a pointer to `fleetrune fleet summary` |
| A missing file, or one that is not a valid inventory | exit 4, nothing on stdout |
| `--format=json` | exit 2: the file itself is the JSON |

The file is read with the rules of the [fleet views](fleet.md#inputs): at most 8 MiB, no
symbolic link.
