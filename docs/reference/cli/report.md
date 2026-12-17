---
title: "fleetrune report"
description: "Show one saved inventory as the report that the scan printed, in text or Markdown."
weight: 25
---

# fleetrune report

Shows one saved inventory as a readable report, without scanning again. Use it to look
at one site after a [`scan-all`](scan-all.md) run, or to make the Markdown for a ticket
from a file you already have.

<!-- BEGIN GENERATED: help report -->

```text {class=flow}
Usage: fleetrune report FILE [flags]

Shows one saved inventory (fleetrune scan --format=json, or a file that
scan-all wrote) as the report scan prints. It reads that file only, never the
site, and checks nothing again: the report is as old as the scan, whose date it
gives. An acceptance that has run out since the scan counts as expired.

Flags:
  --format=text|markdown   text for people (default), markdown for tickets and
                           maintenance reports
  --all-findings           text: detail every finding, as for scan
  --width=N                columns of the text, 40 to 300 (default: COLUMNS, else
                           100)
  --color                  colour also when the output is not a terminal, such as
                           for less -R
  --no-color               no ANSI colour

An inventory of schema 1.0 does not hold the version that a scan found to clear
all findings of a component. Where scan confirms such a version, report then
gives the highest "fixed in" version as "at least". Schema 1.1 has it.

Exit code 0 when the report was printed, also when it has findings; 4 when the
file cannot be used. For several sites: fleetrune fleet summary DIR.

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

## How it differs from the scan

The report has the same sections, the same order and the same date as the one `scan` printed. Two
things can differ:

- **Acceptances run out.** An accepted finding whose last day has passed since the scan counts as
  open again, as in the [fleet views](fleet.md#findings). The day is judged in UTC.
- **"Update to" says "at least" more often for an inventory of schema 1.0.** During a scan,
  FleetRune checks whether a version clears all findings of a component. Schema 1.0 does not store
  that answer, so the report gives the highest fixed version among the findings. Schema 1.1 has it
  in [`update_to`](../inventory-schema.md#which-version-to-update-to).

It never knows about vulnerabilities published after the scan. The line with the age of the advisory
data says how old the answer is; scan again for a new one.

## What is refused

| Given | Result |
| --- | --- |
| A directory | exit 4, with a pointer to `fleetrune fleet summary` |
| A missing file, or one that is not a valid inventory | exit 4, nothing on stdout |
| `--format=json` | exit 2: the file itself is the JSON |

The file is read with the rules of the [fleet views](fleet.md#inputs): at most 8 MiB, no
symbolic link.
