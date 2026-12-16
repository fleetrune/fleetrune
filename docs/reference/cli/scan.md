---
title: "fleetrune scan"
description: "Inventory one WordPress site and, with a dataset, list its possible known vulnerabilities. Every flag, with examples."
weight: 10
---

# fleetrune scan

Lists what is installed in one site and, with `--advisories`, which of it has
known vulnerabilities. Read-only and offline.

<!-- BEGIN GENERATED: help scan -->

```text
Usage: fleetrune scan DIR [flags]
       fleetrune scan --explain | --list-checks | --list-data-fields

Lists WordPress core, plugins, must-use plugins and themes found in DIR (and
Composer packages if asked), and matches them against a local advisory
dataset if one is given. DIR is the site directory itself: FleetRune never
searches for installations and never reads outside DIR except the dataset and
the accepted file.

Output:
  --format=text|json|markdown   text for people (default), json for files and CI
                                (one document on stdout, nothing else), markdown
                                for tickets and maintenance reports
  --all-findings                text: detail every finding. By default at most 3
                                per component, the worst first, and a line that
                                counts the rest by severity. json and markdown
                                always hold them all.
  --label=TEXT                  site name stored in the inventory (fleet views use it)
  --no-color                    no ANSI colour (also: NO_COLOR=1, TERM=dumb, or
                                output that is not a terminal)

Vulnerability check:
  --advisories=FILE             dataset written by fleetrune-advisories; must be
                                outside DIR. May be a symbolic link, such as
                                advisories.json -> advisories-2026-12-15.json; the
                                file it leads to is checked. Without this flag no
                                vulnerability check runs.
  --fail-on=low|medium|high|critical
                                exit with code 5 when a finding is at or above this
                                severity (needs --advisories; informational notices,
                                which have no severity rating, never count). With
                                Wordfence data 'medium' and 'low' are hit on every
                                site: see 'fleetrune help ci'
  --accepted=FILE               findings you have reviewed and accepted, each with a
                                reason and an expiry date (needs --advisories). They
                                stay in every report, marked, but do not count for
                                --fail-on. Must be outside DIR; an invalid file is an
                                error. See 'fleetrune help accepted'
  --max-advisory-age=AGE        warn and mark the dataset stale when it was fetched,
                                or the feed was last updated, longer than this before
                                the scan (default 7d; e.g. 36h, 14d). A dataset dated
                                more than 24 hours after the scan counts as stale too

What to read:
  --include-composer            also read DIR/composer.lock (up to 16 MiB). Off by default:
                                package names can reveal private code.
  --core-dir=PATH               directory holding wp-includes/, relative to DIR
  --content-dir=PATH            directory holding plugins/ and themes/, relative to DIR
                                (default: wp-content next to core; web/app for Bedrock)
                                Values starting with '-' are refused (a forgotten PATH).
  --offline                     accepted for scripts that want to say so; FleetRune
                                is always offline

Explain instead of scanning (no site needed, nothing is opened):
  --dry-run                     show exactly which paths a scan of DIR would read
  --explain                     what is read, never read, output, and not knowable
  --list-checks                 the checks, their limits, statuses and reason codes
  --list-data-fields            every field of the JSON output and what it means

Examples:
  fleetrune scan ./example.com
  fleetrune scan ./example.com --advisories=$HOME/fleetrune/advisories.json --fail-on=high
  fleetrune scan ./bedrock-site --include-composer --format=markdown > report.md
  fleetrune scan ./project --core-dir=public/wp --content-dir=public/content

Write output files outside DIR: scan itself writes nothing, but a shell
redirect into the site tree would. To save many inventories, use scan-all.

Exit codes: 0 complete, 1 partial, 2 usage, dataset or accepted file error, 3 no or ambiguous
WordPress layout, 4 cannot scan, 5 --fail-on hit. See 'fleetrune help exit-codes'.
```

<!-- END GENERATED -->

## Details

- **`DIR`** is the site directory itself: the one holding `wp-includes/` or, for
  Bedrock, `web/`. Exactly one directory, never the current directory
  implicitly. `DIR` may itself be a symbolic link (deploy tools use `current`
  links); it is resolved once, and no link below it is followed. `/`, your home
  directory and any directory above it are refused.
- **`--label`** takes 1 to 100 printable characters, without control or
  invisible formatting characters. Without it the label is `null`.
- **`--advisories`**: without it the vulnerability check is `skipped` with
  reason `no_dataset`.
- **`--fail-on`**: with Wordfence data use `high`.
  [Why lower levels hit on every site](../matching.md#findings-without-a-fix).
- **`--accepted`**: findings you have reviewed, with a reason and an expiry date.
  It needs `--advisories` and changes the JSON to schema 1.1.
  [How to write the file](../../guides/accept-findings.md),
  [every rule](../accepted-file.md).
- **`--max-advisory-age`** takes a Go duration (`36h`, `90m`) or whole days
  (`14d`); it must be positive and at most 3,650 days.
  [How staleness is decided](../../guides/vulnerability-data.md#staleness).
- **`--core-dir`** and **`--content-dir`**: rules and examples are in
  [layouts](../layouts.md).

## Examples, one per flag

```sh
fleetrune scan testdata/sites/standard
fleetrune scan testdata/sites/standard --format=json
fleetrune scan testdata/sites/standard --format=markdown --label="Standard demo"
fleetrune scan testdata/sites/standard --no-color
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json
fleetrune scan testdata/sites/bedrock --include-composer
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content
fleetrune scan testdata/sites/bedrock --offline
fleetrune scan testdata/sites/bedrock --dry-run --include-composer --advisories=testdata/advisories/sample-advisories.json
fleetrune scan --explain
fleetrune scan --list-checks
fleetrune scan --list-data-fields
```

`--fail-on` (exit code 5 here: the standard fixture has three findings at
high or above):

<!-- docs-check: exit 5 -->
```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --fail-on=high > /dev/null
fleetrune: --fail-on=high: 3 possible known vulnerabilities at or above high
```

`--accepted` with the same limit. The three findings are accepted until a date in
2027 (after it, the exit code is 5 again):

```console
$ fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --accepted=examples/accepted.json --fail-on=high > /dev/null
fleetrune: --fail-on=high: none open at or above high; 3 accepted and not counted
```

Error and warning messages never print the exit code; the shell's `$?`
has it.

`--max-advisory-age` (accepts the sample dataset for 10 years, so it is
never reported stale):

```sh
fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

## Look before you scan

`--dry-run` takes a directory, prints the paths a scan of it would read and
exits 0 without opening anything in it. `--explain`, `--list-checks` and
`--list-data-fields` describe the tool itself. They take no directory, cannot
be combined with each other, and accept only `--no-color` and `--offline`
alongside. Their output is on the pages
[data collection](../../security/data-collection.md) and [output](../output.md).

## Next

- [How to read a report](../../start/read-a-report.md)
- [Output formats and reason codes](../output.md)
- [`fleetrune scan-all`](scan-all.md) for more than one site
