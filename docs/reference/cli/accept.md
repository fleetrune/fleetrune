---
title: "fleetrune accept"
description: "Add, list and remove reviewed findings in the file for --accepted."
weight: 26
---

# fleetrune accept

Record a finding you have reviewed. The command works offline.
It does not scan a site or change a saved inventory. Give the file to the
next scan with `--accepted`. See [accept findings](../../guides/accept-findings.md)
for a worked example.

<!-- BEGIN GENERATED: help accept -->

```text {class=flow}
Usage: fleetrune accept --file=FILE --advisory=ID SCOPE --reason=TEXT --expires=DATE [--by=NAME]
[--accept-exploited]
       fleetrune accept --file=FILE --remove --advisory=ID SCOPE
       fleetrune accept --list [--file=FILE]

Record one decision for scan --accepted. Give the advisory ID.
With --from-report, a CVE that matches only by number gives a hint
with the advisory IDs. No decision is saved in that case.
For the scope, give --type and --slug with --site or --all-sites, or use
--from-report to take them from a saved inventory.

  --file=FILE          accepted file outside every site. Use a simple name
                       ending in .json in an existing directory you control
  --type=TYPE          plugin, theme, core or composer
  --slug=SLUG          wordpress for core, vendor/package for Composer
  --site=LABEL         limit the decision to one exact site label
  --all-sites          apply it on every site scanned with this file
  --from-report=FILE   fill in the component and label. Give --type and --slug
                       if several components match. For an inventory without a
                       label give --site or --all-sites
  --exploited=FILE     without --from-report, check CVEs against this local
                       list when adding a decision
  --advisories=FILE    look up the advisory ID, type and slug for that check.
                       Give once per dataset, as for scan
  --accept-exploited   required to add a finding marked as exploited in the
                       report or found on the list. Sets accept_exploited to true
  --reason=TEXT        one line, visible in reports, at most 500 characters
  --by=NAME            append "Reviewed by NAME." within the same limit
  --expires=DATE       last day in UTC (YYYY-MM-DD), today to 12 months ahead
  --list               show all entries, including expired ones. The default
                       for --list is accepted.json in this directory
  --remove             remove just this site, or with --all-sites only an
                       entry that applies everywhere

No data files are found automatically. If exploitation cannot be checked,
accept prints a note. Use --from-report with a scan made with --exploited.

On Linux and macOS, creates or replaces the file atomically (0600). The
directory must pass the same permission checks as scan-all --out. An entry
cannot overlap another, even one that expired. See 'fleetrune help accepted'.
Exit 0 on success, 2 for invalid arguments or decisions, 4 for a file or
output error.
```

<!-- END GENERATED -->

## Choosing the entry

A finding can occur in several files of one plugin. One entry covers
them all. The ID can also come from a second report of the same
vulnerability in `also_reported`. The [file rules](../accepted-file.md)
apply to the whole list, including expired entries. Use `--list` before
removing a decision. Removing the last label removes the entry.

`--from-report` checks the exploitation mark on every matching finding,
including one selected by a second ID. Adding a marked finding without
`--accept-exploited` gives exit 2 and leaves the file alone. The flag
sets `accept_exploited` to `true` even without a report.

When adding without a report, use `--exploited=FILE` with
`--advisories=FILE` for WordPress, Composer or both (one file each).
The command checks every CVE on records matching the ID, type and slug.
If the ID itself is a CVE, the list alone can check that number. The
entry still needs the actual advisory ID to match a finding.
A hit on the list also requires `--accept-exploited`. An invalid input
file stops the edit even with that flag. Leave the data options out
with `--remove`, `--list` or `--from-report`.

There is no default data directory. Without a list or a CVE to look up,
the command prints a note and can still save the entry. Use
`--from-report` with a current inventory made with `--exploited`.
See [known exploitation](../../guides/accept-findings.md#known-exploited-vulnerabilities).

## Saving the file

Use a name like `accepted.json`, up to 120 bytes including the extension.
Start with a letter, digit or underscore. Use ASCII letters, digits,
underscores, dots and hyphens. The directory must exist and meet the
[output directory rules](scan-all.md#the-output-directory). Leave sites
unmounted. Give the actual path, without symbolic links.

Adding the first entry creates the file. An edit checks the original file
and the complete replacement. It keeps entry order, indents by two spaces
and ends with a newline. It leaves out optional fields at their default
values. Only an edit writes the file. The file stays in
[format 1.0](../accepted-file.md). There is no separate reviewer field.

A file that fails validation during an edit gives exit 2. A file that
cannot be listed, opened, locked or saved gives exit 4. If printing the
confirmation fails, check `--list` before trying again.
