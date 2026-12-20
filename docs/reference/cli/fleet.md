---
title: "fleetrune fleet"
description: "Questions across saved inventories: summary, updates, find, components, coverage, findings and diff, and a brief without names of sites for an AI assistant."
weight: 30
---

# fleetrune fleet

Answers questions about all your sites from saved inventories, without touching
a site.

<!-- BEGIN GENERATED: help fleet -->

```text {class=flow}
Usage: fleetrune fleet COMMAND FILES-OR-DIRS... [flags]

Works on saved inventories (fleetrune scan --format=json), never on sites.
A directory argument stands for the *.json files directly in it: sorted,
regular files only (symlinks are not followed), hidden files skipped, no
subdirectories. Files that fail to load are listed on stderr and skipped, and so
are directories without such a file (exit code 1); if nothing loads, the exit
code is 4. With --sites, an empty directory can show missing sites.

For find, components, findings and updates, add --active or --inactive
to show only plugins and themes in that state. Both leave out unknowns,
core and Composer packages. Collect states with scan --wp-cli=FILE.
The filter never narrows --fail-on. Leave it out for client reports.
A saved activation list gives its date, age at the scan and unmatched count.
The scan marks lists older than --max-wp-cli-age (default 7d) as stale.

Commands:
  summary    FILES...                 one row per site: WordPress, counts, findings, status
  find       SLUG-OR-GLOB FILES...    which sites have a component, at which version
               --type=plugin|theme|composer|core|any   (default: plugin, or
                                      composer when the query has a '/')
               --version='<8.2.1'     only versions matching (<, <=, >, >=, =, !=);
                                      a bare version such as 8.2 means =8.2,
                                      which also finds 8.2.0.
                                      Give it once; for a range, join comparisons
                                      with commas: --version='>=4.0,<5.3.2'
  updates    FILES...                 only components behind. Latest releases,
                                      sites behind and coverage. Uses only results
                                      saved by scan with --releases. Core rows
                                      show the newest release on the installed
                                      branch when listed. Counts separate sites
                                      behind on that branch from those current
                                      there with a newer major available.
               --all                  include current and unchecked entries
               --since=DIR            compare with saved inventories by site name.
                                      Text or Markdown only. Exit 5 for new
                                      updates from fresh release data. Stale at
                                      scan time: listed separately, exit 3 unless
                                      a fresh update is new. An empty DIR starts
                                      the first run.
                                      Later, * marks each site with a new update.
  coverage   FILES...                 sites and coverage counts per plugin or
                                      theme. Scan with --plugin-coverage.
               --by=site              list names with no advisory record by site.
                                      CSV and JSON always use these rows.
  components FILES...                 every component and the versions in use.
                                      Counts sites with a matching component.
               --client=ID            select by exact client ID
               --drift                only components with more than one release
  findings   FILES...                 every possible known vulnerability: those
                                      known to be exploited first, then the worst
               --by=site              group work by site, exploited first, then
                                      highest severity and site name
               --work-list            counts, jobs, warnings and sources
                                      (text or Markdown, also with --by=site)
               --advisory=ID          show only this advisory ID or CVE number,
                                      including other reports of the same issue
               --min-severity=low|medium|high|critical|exploited
                                      (or informational: also list informational
                                      notices). What is known to be exploited is
                                      always listed; exploited lists only that
               --fail-on=low|medium|high|critical|exploited|checksums
                                      exit code 5 when hit; high,exploited means
                                      either. Counts every open finding, also
                                      those hidden by either filter (informational notices count
                                      only for exploited). Exit code 1 when a site was
                                      not, or only partly, checked: no advisory
                                      result, a partial scan, Composer packages
                                      listed but not checked, or, for exploited,
                                      a scan without --exploited. stderr names
                                      the sites
               --fail-on=incomplete   as for scan, exit 6 for gaps at scan time
                                      on any loaded site. Can be combined with
                                      the other values. Exit 5 wins over 6
  diff       OLD NEW                  what changed between two scans: of one site
                                      (two files), or of all sites (two
                                      directories, compared by site label)
               --new-only             only what needs attention: new findings,
                                      findings now known to be exploited or with a
                                      higher severity, acceptances that no longer
                                      count, and what is checked less than in
                                      OLD. Prints one line when there is nothing
                                      of the kind
               --min-severity=LEVEL   as for findings
               --fail-on=low|medium|high|critical|exploited|checksums
                                      exit code 5 when something of this kind is
                                      new. diff does not accept incomplete.
                                      Counts also what the flags above leave out.
                                      Exit code 1 when less was checked than in
                                      OLD: a site was not scanned now or could
                                      not be compared, a scan is partial for
                                      another reason, a finding could not be
                                      checked again, or composer.lock names
                                      another plugin or theme that was not
                                      found. What OLD could not check
                                      either is only named: for a gate that
                                      wants every site checked, use findings
  brief      FILES...                 the findings without names of sites, as JSON
                                      or Markdown, for an AI assistant or another
                                      tool
  check-answer BRIEF ANSWER           is the answer of an AI assistant to a brief
                                      complete, with nothing invented? For both,
                                      see 'fleetrune help brief'

Common flags: --format=text|markdown|csv|json  --no-color

--format=md is short for --format=markdown.

For summary, coverage, findings, updates, components, find and diff:
  --sites=FILE             use the scan-all list to name sites not scanned.
                           Match by label and client ID in the current results
                           (NEW for diff). Exit 1 for missing sites. For a
                           nightly run use scan-list.txt.

If --client matches nothing, check the list with scan-all --missing.
The error lists up to ten known client IDs.

For summary, coverage, findings and updates:
  --client=ID              select sites by the exact client ID in the inventory.
                           This also selects which sites --fail-on checks.
  --by=client              one section and totals per client. Sites without a
                           client ID come last. JSON has by_client, CSV starts with
                           the client ID and the counts for that group.
                           Text and Markdown give the full source notices
                           once at the end, after all clients.

For a client (updates and diff only):
  --audience=client        write Markdown without command hints. With updates,
                           list releases by site. Add --all to include every
                           entry. Leave out --since. With diff OLD NEW, make
                           one monthly report of fixes, open findings, accepted
                           findings and updates. Start with counts and a data
                           date. Count items to check by hand separately.
                           Give two files or two directories. Leave out --by.
                           Leave out --new-only, --min-severity
                           and --fail-on. Only the required attribution
                           names the data sources.
  --client=ID              select by client ID. With diff, select both months.
  --out-dir=DIR            one Markdown file per client ID on Linux and macOS.
                           Give a new or empty directory outside all sites.
                           Leave out --client and --client-name. Sites without
                           a client ID are skipped with a warning.
                           Prints each file name on stdout after writing it.
  --client-names=FILE      with --out-dir, one client ID, a tab and a display name
                           per line. Up to 1 MiB and 5,000 lines. An ID missing
                           from the file stays in the heading.
                           A bad line stops the command before writing (exit 2).
  --client-name=TEXT       display name in the heading, up to 100 printable characters
  --agency-name=TEXT       who prepared it, same limit. Neither selects sites.
                           A file that fails to load stops the report (exit 4).

In text and Markdown, summary shows coverage when any site has a gap.
Scans complete counts the sites with STATUS complete. They can still have gaps.
summary includes rematched and matched_at in JSON and CSV. Both CSV cells
are empty for scans. The collection date stays in collected_at.
The summary CSV always has the core file and update columns. Without
those checks the cells are empty. In updates JSON, branch_latest,
branch_status and note are null when they do not apply.
Without --releases, updates says "no data" and exits 0 for valid inputs.
Each advisory counts once per component and site, even for a plugin with
several main files. The work list starts with exploited findings, then goes
by worst severity, action and name. Filters leave out jobs but keep the
update needed for all open findings. With --by=site, text and Markdown
refer to shared advisory details and list sites without matches.
Text and Markdown rank unconfirmed advisories in the work list too.
Check them by hand. They never count as findings or trigger --fail-on.
With updates --since, the headline counts updates from stale data apart.

summary counts sites with different or missing core files. diff shows new
differences. Only a different or missing file can be marked resolved.
--new-only omits resolved files.
Add checksums to --fail-on for these differences, alone or with a level,
as in high,checksums. Only new differences count in diff. --min-severity
filters vulnerability findings only. A new gap in a requested core check
gives 1 with --fail-on=checksums. A file that still differs does not
count again, even if it changed again. No file checksums are saved.

Findings accepted at scan time (scan --accepted) are counted and listed apart
from the open ones and never count for --fail-on. An acceptance that has
expired since the scan no longer counts here. diff reports findings that were
accepted, acceptances that expired or were withdrawn, and findings that are
now known to be exploited, between the scans.

diff on two directories: a site only in OLD is "not scanned now". A site only in
NEW has nothing to compare with, so all its findings count as new. The flags
--new-only and --min-severity on two files show the same view for one site.

diff says when both reports use the same collection and names the sites that
used different advisory data. A finding that disappears on rematch is "no
longer in the advisory data". The same applies when a new scan checks the
same version with different data and loses the finding. On a new scan this
gives 1 with --fail-on for findings, also with --new-only. A changed version
or a removal can still resolve a finding. If the component could not be
checked, diff says so. A component is "removed" or "added" only when the
list of the other scan is complete, and else "not seen now" or "not known
before".

"Update to" is the version that clears all findings of a component that have a
fix and brings no other known vulnerability. Findings that nobody has a fix for
remain ("unfixed"). An inventory of schema 1.2 or later can name a later version than the
highest fix ("6.7.2, not 6.7.1"), or say that every fix in the data has a known
vulnerability ("later than 6.7.1"). It says "at least" when that version may
bring another one, when the sites need different versions, or when an inventory
does not say: one of schema 1.0 or 1.1, or made by 0.2.0. Then the report of the
scan itself can name a better version. "Fixed in" is about one finding only.

FleetRune 0.2.0 and earlier missed vulnerabilities of a WordPress version with
two numbers, such as 6.9. The views name the sites with such a result: scan them
again. The first diff after that can have new or resolved findings on a site
that did not change, and says so.

Text and Markdown name the sites that were not, or only partly, checked, and say
what --min-severity leaves out. With CSV and JSON, stderr says it. A site where
composer.lock names plugins or themes that were not found is named too.
This counts for --fail-on=incomplete, as in scan.

The views print the attribution the advisory data requires; keep it in every
copy you pass on. JSON: the "attribution" field. CSV: the last column of
findings and diff (once per text, on the first row it covers), and on stderr.
fleet diff on two files warns on stderr when OLD is newer than NEW or the labels
differ.

Workflow: scan every site into one dated directory, then ask questions
across all of them.

  out="$HOME/fleetrune/inventories/$(date +%F)"
  fleetrune scan-all --out="$out" --advisories="$HOME/fleetrune/data/wordfence.json" \
    /srv/www/acme /srv/www/bakery
  fleetrune fleet summary "$out"
  fleetrune fleet findings "$out" --min-severity=high

Zero-day morning ("is anyone below the fixed version?"):
  fleetrune fleet find contact-form-7 "$out" --version='<6.0.2'

After a maintenance window:
  fleetrune fleet diff "$HOME/fleetrune/inventories/2026-12-08/acme.json" "$out/acme.json"

What is new since yesterday, for a nightly job:
  fleetrune fleet diff "$HOME/fleetrune/inventories/2026-12-08" "$out" \
    --new-only --fail-on=high,exploited

A leading v or V, also with a dot, does not count. A release shown as both
3.4.1 and v3.4.1 counts once. The views show both spellings. WordPress 6.9
and 6.9.0 are one release. Plugin and theme tags 2.0 and 2.0.0 count as two.
Neither is newer. A search for <2.0.0 includes 2.0 because an advisory can
cover that tag. Different words such as hotfix and lts can also tie. They
count as two releases. Check versions marked "not comparable" by hand.
A plugin build such as 1.0+abc has no order. find --version lists it as
unknown. Advisory checks still read + as a separator, as PHP does.

In components CSV, also_written lists the other spellings or is empty.
In diff CSV, change=spelling means that only the spelling changed.

--version and --drift only compare version numbers. Whether a version has a
known vulnerability is decided during the scan; ask for that with findings.
```

<!-- END GENERATED -->

```sh
fleetrune fleet summary testdata/inventories
fleetrune fleet summary testdata/inventories --format=csv
fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2'
fleetrune fleet find 'woo*' testdata/inventories
fleetrune fleet find wordpress testdata/inventories --type=core --version='<6.7'
fleetrune fleet components testdata/inventories --drift
fleetrune fleet findings testdata/inventories --min-severity=high
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json --format=markdown
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json --new-only
```

<!-- docs-check: exit 5 -->
```console
$ fleetrune fleet findings testdata/inventories --fail-on=critical > /dev/null
fleetrune: --fail-on=critical: 3 findings at or above critical
fleetrune: warning: --fail-on=critical: not checked for vulnerabilities: dental. Scan with --advisories=FILE
fleetrune: warning: --fail-on=critical: Composer packages listed but not checked: events. Scan with the Composer dataset as well: --advisories can be given twice
fleetrune: warning: --fail-on=critical: only partly checked (plugins check: symlink_skipped; themes check: not_found): clinic
```

Sites whose Composer packages were listed but not checked are named too, as are those where
only the packages were checked, and with `exploited` those scanned without the list.

The two warnings alone would give exit code 1: a site that was not checked is not a
pass ([exit codes](../exit-codes.md#fleetrune-fleet)).

## Inputs

- Every file is strictly validated as an inventory (unknown fields,
  duplicate keys, broken grammars and files over 8 MiB are refused). Files are
  opened without following symlinks and without blocking (a FIFO is refused at
  once). At most 5,000 files per command.
- A site's name is its `label`, else the file name without `.json`, with
  control and invisible characters removed and runs of spaces collapsed (at
  most 100 characters). Duplicate names get ` (2)`, ` (3)`. Keep one inventory
  per site in a directory (date the directories), or `summary` will count the
  same site twice.
- Two different sites with the same label, for example `www` on two servers, also become `www` and
  `www (2)`, and nothing says which is which. Give every site a label that is unique in the whole
  fleet, such as `web1-www` and `web2-www`; `fleet diff` pairs sites by label, so a label that two
  sites share compares the wrong scans.
- A directory without inventories is named on stderr, with the files in it that were
  not read and why (a symbolic link, a name such as `a.JSON`, a hidden file), and the
  exit code is 1: the sites you expected from it are missing. A link or a `.JSON` file
  next to inventories is named too, without a change of the exit code.
- Flags may come before or after the file arguments, but the subcommand must
  come first.

- When you give a directory that has no inventories itself but holds dated folders, such as
  `inventories`, the message names the newest of them.

## Client groups

`summary`, `coverage`, `findings` and `updates` take `--client=ID`
and `--by=client`. Use the [client ID saved by the scan](../../guides/scan-many-sites.md#group-sites-by-client).
`components` also accepts `--client=ID`. An ID that matches nothing
gives exit 4 and a list of up to ten client IDs from the inventories.
Case matters. A filter selects the sites before counting or checking
`--fail-on`. Files that cannot be read still count as failures.
With `--since` and either option, both the site and client ID must match
the earlier scan. A site in another group with the same label does
not change that match.

`--by=client` groups the selected sites. Text and Markdown use natural
order. JSON and CSV use byte order. Sites without a client ID form one
last group, “No client ID”, with an empty ID in JSON and CSV.

## coverage

`fleetrune fleet coverage DIR` shows one row per plugin or theme in
text and Markdown. Each row counts sites by type and slug. Several
plugin files with that slug on one site count once. Use
[`--plugin-coverage`](../../guides/premium-and-custom-plugins.md) at scan time.

| Count | What it means |
| --- | --- |
| Checked | The dataset had a record and the scan compared the installed versions. This includes versions with findings |
| To check by hand | There was a record but at least one version was unknown or could not be compared |
| With no advisory record | The site's WordPress dataset had no record for the slug |
| Without saved coverage | The scan listed the software but did not save the comparison |

The last two counts say nothing about whether an update is needed.
A [review already done by hand](../../guides/check-composer-packages.md#check-a-branch-by-hand)
applies only to Composer packages. This view covers plugins and themes.

Use `--by=site` to list only names with no advisory record, one row per
type, slug and site. CSV and JSON always use these rows. Use
`--by=client` for the default view of each client in the chosen format.
For one client's site rows use `--client=ID --by=site`.

“Not found in the release data” (`not_listed`) means the slug was
missing from the public directory snapshot. It may be premium or
removed. The snapshot can miss entries too. `not_confirmed` covers the
rest, including custom update sources. Without release data the value
is `not_checked`.

A site without saved coverage has no per-site rows. Text and Markdown
name it in a warning. JSON lists it in `without_coverage`. CSV and JSON
also give a warning on stderr. No matches or missing coverage alone
leave the exit code at 0.
With [`--sites`](#sites-without-a-scan), a site without a scan appears
separately and gives exit 1.

### Sites without a scan

Give `--sites=FILE` to `summary`, `coverage`, `findings`, `updates`, `find`, `components`
or `diff`. Use the [list given to scan-all](scan-all.md#labels-and-file-names).
For a nightly job use that run's `scan-list.txt`. A regular file up to
1 MiB and 5,000 lines is allowed. Give it once. Keep it outside the sites.

The view matches the exact label and client ID against loaded inventories.
For `diff` it uses the later set. A missing pair or a failed copy appears
as “not scanned”, even in a client group with no scans. A readable
current directory can be empty. A missing site gives exit 1 unless
another error or threshold takes precedence. The list never assigns
an inventory to a client. Inventories outside the list still count.
Use a fresh directory per run. A matching label says nothing about age.

For a file check by name, run `scan-all --missing` with the same list
and output directory. That check can also explain a file kept as `.json.old`.

## Activation

For a saved list in 1.4, the views show its date, age at the scan and
number of unmatched names, even with a filter. The scan marks stale lists.
The comparison ignores fractions of a second. A later second shows as
“after the scan”.
JSON keeps the original wording in `activation_lists`, including
`(stale)`. CSV keeps the same columns and gives the notes on stderr.
A comparison uses the later scan. Client reports omit these notes.

Give `--active` or `--inactive` to `find`, `components`, `findings` or
`updates`. Both require a known state in the [saved inventory](../inventory-schema.md#what-13-adds).
They leave out core, Composer packages and unknown states. An empty
result can mean that no site had [a list](scan.md#wp-cli-lists).
Give only one filter. Client reports cover the whole site.

`findings` applies the filter to open and accepted findings and to the
work list. Coverage and `--fail-on` still use every site selected by
`--client`, or all supplied sites without it.
An inactive critical finding still gives exit 5 with `--fail-on=critical`,
even with `--active`. In `updates --since` the filter selects current
entries. The comparison still checks the earlier version whatever
its activation at the time. CSV columns stay the same.

## summary

It starts with the totals: critical and high findings and the sites that have them, all possible
known vulnerabilities, what is known to be exploited, partial scans and sites that were not
checked. Then the top vulnerable components, one row per site (WordPress version, component
counts, findings by severity, status, scan date and age, dataset age), and the WordPress versions
in use. Sentences name at most ten sites and count the rest; the table, the CSV and the JSON hold all
of them.

When a site has a gap, the coverage line counts scans with STATUS complete, known
versions, sites that used vulnerability data and sites with stale data.
The last count is how many sites would give 6 with
[`--fail-on=incomplete`](../exit-codes.md#incomplete-coverage) alone.
It covers only the inventories that were read. A scan can be complete and
still have a gap. For example, a missing `composer.lock` with
`--include-composer` leaves a gap. With `--include-composer=if-present` it does not.

After a [rematch](rematch.md), SCANNED still gives the collection date
and its age. DATA measures the age of the advisory data at `matched_at`.
A lower count can mean the new dataset covers fewer components.

In the JSON of `fleet summary`, each entry in `sites` has these fields.
The CSV always has the corresponding columns.

| Field | Scan | Rematch |
| --- | --- | --- |
| `collected_at` | UTC time the site was read | Same time as in the original scan |
| `rematched` | JSON `false`, empty in CSV | `true` |
| `matched_at` | JSON `null`, empty in CSV | UTC time of the latest comparison |

Both times use the inventory's RFC 3339 spelling. The CSV column
`scan_age_days` still measures time since collection.

In all four formats a finding is one advisory on one component on one site.
The inventory keeps a record for each matching entry file of a plugin.
The summary says how many extra records it left out of the open vulnerability
count. In JSON this number is `totals.findings_repeated`.

When an [acceptance](../../guides/accept-findings.md) runs out within 30 days, a line names the
finding, the date and the number of sites. `scan-all` ends with the same summary. In JSON it
is `acceptances_expiring`.

With `--exploited` at scan time, an EXPLOITED column counts the findings that are
[known to be exploited](../../guides/known-exploited.md), and those sites come first. `-` (`null` in
JSON) means that the site was scanned without the list, so nothing is known. A line says on how
many sites Composer packages were checked, and names the sites where they were only listed.

A site where `composer.lock` names plugins or themes that the scan did not find is named, with their number: they
were [not checked](../../guides/check-composer-packages.md#what-the-report-means). In JSON and CSV it is
`missing_software`; `null` means that it is not known, for example without `--include-composer`. When only
the plugins or only the themes could be read, the number is that of the ones that were read.

The status is the inventory's own, `complete` or `partial`, with a line
explaining `partial`. The `file` field (JSON and CSV) is the path as you gave
it, or only the file name when you gave an absolute path, so a shared CSV does
not reveal your home directory.

### Which version to update to

UPDATE TO in the list of vulnerable components is the version that clears all findings of the component that
have a fix, on every site that has it, and that brings no other known vulnerability. A scan or rematch checks that. An
inventory of [schema 1.1](../inventory-schema.md#which-version-to-update-to) has the answer when it is the highest
fixed version, and one of schema 1.2 or later also when it is not. The view then names the version as the scan did, and
explains it below the table:

- "6.7.2, not 6.7.1": the highest fix, 6.7.1, has a known vulnerability itself, and 6.7.2 does not.
  `top_components[].update_to` in the JSON of `summary` is then `6.7.2`, a later version than `fixed_in`.
- "later than 6.7.1": 6.7.1 and every later fix in the data have a known vulnerability. Look for a newer release.
- "at least 6.7.2, not 6.7.1": 6.7.2 clears every finding that has a fix, but one without a fix may cover it too.

The view says "at least" and the highest fixed version in all other cases, and `update_to` in JSON is then `null`,
with the highest fixed version in `fixed_in`:

- that version has a known vulnerability that the site does not have yet, or may have one, and the inventory is of
  schema 1.1;
- the sites need different versions, or say different things about them;
- one of the sites has an inventory of schema 1.0, which does not say it, or one made by 0.2.0, which could name a
  version with a known vulnerability;
- an accepted finding has the highest fix. What the scan checked is about all findings, the accepted one too, so
  the view names the highest fix of the open ones, as `scan` and `report` do.

Findings that nobody has a fix for remain after the update: "6.7.1 (some unfixed)". With Wordfence data WordPress core
always has [one](../matching.md#findings-without-a-fix).

"At least 6.7.1" is no advice to install 6.7.1. Take the newest release, or scan one of the sites: the
text of `scan` [names a later version](../matching.md#what-to-update-the-action-table) when the data has one, and
so does its JSON when it is of schema 1.2 or later.

In JSON, each finding of `findings` and `diff` has the field
[`update_advice`](../inventory-schema.md#which-version-to-update-to) of its site, `null` for inventories of schema
1.0 and 1.1. It is copied from the file, so it is about all findings of the component, accepted ones too. The JSON
of `summary` has no findings, so it has no `update_advice`; only `top_components[].update_to` shows it. The CSV has
no column for it.

In `findings` and in the new findings of `diff`, "fixed in" is about that one vulnerability. When other findings of
the component need another version, a line below says which one, also with "at least", and how many findings without a
fix remain. The Markdown table has a column for it: "6.7.1 (1 unfixed)".

## find

- The pattern may contain `*`, which matches any run of characters
  including `/` (for Composer names like `wpackagist-plugin/*`). Matching is
  ASCII case-insensitive. Allowed characters: letters, digits, `. _ - / *`.
- `--type=core` matches WordPress core (slug `wordpress`).
- `--version` takes `<`, `<=`, `>`, `>=`, `=`, `==` or `!=` followed by a
  version; no operator means `=` (a tie in release order). The
  version must start with a digit after any `v`, `V`, `v.` or `V.` and have no empty
  parts; anything else (`~8.2`, `8..2`, `-1`) is a usage error, exit 2.
  Quote it in the shell (`--version='<6.0.2'`). For a range, join up to four
  comparisons with commas; all must hold: `--version='>=4.0,<5.3.2'`. In JSON,
  `query.constraint` then has the next comparison in `and`. A second `--version`
  is a usage error.
- The filter uses [release order](../matching.md#version-comparison).
  `--version=6.9.0` finds `6.9` too. A plugin or theme search for `<2.0.0` also
  includes `2.0` because [an advisory can cover that tag](../matching.md#two-spellings-of-one-release).
  `>2.0` does not make `2.0.0` newer. A Composer branch or a plugin version
  with a build name such as `1.0+abc` has no order in fleet views.
  `find --version` lists it to check by hand (`version_unknown` is true).
  A [reviewed branch](../../guides/check-composer-packages.md#check-a-branch-by-hand)
  says "checked by hand" with the last day if given. CSV and JSON give
  `checked_by_hand` as true. Read the date from the saved inventory.
  The automatic result stays `undetermined` and the finding count stays
  unknown. JSON omits the mark for other entries.
  For WordPress, plugins and themes, [advisory matching](../matching.md#version-comparison)
  still reads `+` as a separator, as PHP does.
- A site whose list for the asked type is not available is reported, for
  example "2 sites could not answer because their plugin list is missing:
  bakery, clinic." So is a site whose list is there but misses something, because the
  scan skipped a symbolic link or could not read a folder. `--type=any` asks for
  Composer packages too, so it names the sites scanned without `--include-composer`.
- Without a match, the answer says how many inventories were searched, and how many sites have the
  component in another version. With `--format=csv` that note is on stderr.

## findings

Text and Markdown give a [work list](../../start/read-a-report.md#the-work-list)
for the open vulnerabilities shown, one line per component and site.
Exploited findings come first, then the worst severity, action and name.
The headline and work list count each advisory once per component and
site. The details and data formats keep each matching entry file.
By default the details group findings by advisory, with exploited
findings and malicious packages first.

The work list also gives one line per unconfirmed advisory, component
and site. Check these by hand. The headline counts them separately.
`--min-severity` uses the advisory's severity. `--advisory` can match
the saved ID. Older inventories without details give only the component
and no severity. These jobs have no exploited mark. They leave finding
counts, exit codes, JSON and CSV unchanged.

- `--by=site` lists work for each site. A site with an open exploited
  finding comes first. Within each group the highest severity comes
  first, then site name. In text and Markdown, each site refers to the
  advisory details below unless you selected one with `--advisory`. Sites checked without matches have a line of
  their own. JSON adds `by_site`. CSV keeps a row per
  matching entry file and adds `site_severity`, `site_exploited` and `update`.
  Accepted findings are marked and do not set the order.
- `--work-list` prints the counts, jobs, warnings and sources in text or
  Markdown. Add `--by=site` to see them site by site.
- `--advisory=ID` selects open and accepted findings by advisory ID
  (including `also_reported`) or CVE number (including `other_cves`).
  Use it alone or together with `--min-severity` and `--by=site`.
  `--fail-on` still tests the full fleet.
- Filters select the jobs to show. The version to install takes account of
  all open findings for the component, including those hidden by a filter.
  “At least” gives a lower bound when the inventory has no checked target.

```sh
fleetrune fleet findings testdata/inventories --by=site
fleetrune fleet findings testdata/inventories --by=site --work-list
fleetrune fleet findings testdata/inventories --advisory=CVE-2026-90010 --by=site --format=csv
```

`--fail-on=incomplete` checks [coverage](../exit-codes.md#incomplete-coverage)
even on sites without a finding. `--min-severity` takes a severity,
`exploited`, both together, or `informational`. It never hides
what is known to be exploited, so `high` and `high,exploited` show the same findings; `exploited` alone
shows only that. A value with `exploited` also says when no site was compared with the list of them. Every format says which filter was used and how many open
findings it leaves out. Informational notices count separately. A finding is shown if any of its entry files matches.

The sites that were not, or only partly, checked are named after the list, with the reason. "No possible
known vulnerabilities on the sites that were checked (1 of them only partly)" is no answer for those; when no
site was checked, the view says only that. With `--format=csv` and `--format=json` the same sentences are on
stderr. In JSON see also `not_checked`, `composer_listed_not_checked`, `partly_checked` and `missing_software`.
A site with WordPress `6.9`, or another version of two numbers, that FleetRune 0.2.0 or earlier scanned counts as
only partly checked, because that version [misses findings](../matching.md#two-spellings-of-one-release) there. `--fail-on` then
ends with 1. Scan the site again. `summary`, `find` and `components` name these sites too; with `--format=csv` and
`--format=json` on stderr.
A site with plugins or themes that only `composer.lock` has is named too.
This counts for `--fail-on=incomplete`, as in `scan`.

Informational notices (advisories with no severity rating) are never
counted as vulnerabilities: the summary and findings totals leave them out
and say how many there are, `TOP VULNERABLE COMPONENTS` skips them, and
`--fail-on` ignores them. The CSV summary has an `informational` column.

Accepted findings ([`--accepted`](../../guides/accept-findings.md)) have a reason and expiry date.
By default they follow the open findings. `summary` counts them in
an ACCEPTED column, `find` next to the open count. The three views compare the
expiry date with today, so an acceptance that has run out since the scan no longer
counts.

`summary` and `findings` also name the sites whose Composer packages were listed but not
checked for vulnerabilities. Inventories made by an earlier version with
`--include-composer` are such sites: scan them again with the
[Composer dataset](../../guides/check-composer-packages.md).

## Client Markdown

Use `--audience=client` with `updates` or `diff`. This selects Markdown.
A different format is an error. The display name (`--client-name`) and
credit (`--agency-name`) take one line each. Markdown characters are escaped.
Neither selects sites. Use `--client=ID` for one group.
With mixed groups, select one or use `--out-dir=DIR` to save each
named group separately. Leave out `--by`. Use `--agency-name` for a
shared credit. Leave out `--client-name` when writing several files.

For separate headings with `--out-dir`, add `--client-names=FILE`.
Give one client ID, a tab and a display name on each line. For example,
use `north`, a tab and `North Gallery`. IDs match exactly. An ID left out of the
file stays in the heading. Display names are plain text, escaped for
Markdown. They never select sites or supply file names.

Use a regular UTF-8 file outside the sites, up to 1 MiB and 5,000 lines.
The reader refuses a final symbolic link. A repeated ID, a missing field
or a display name outside 1 to 100 printable characters stops the command before
it writes any reports (exit 2). Keep the file private and check the
headings before sharing reports.

The summary gives counts for the software checked and the oldest date
of the current data. Only a comparison can show fixes and upgrades.
Open findings exclude accepted findings and informational notices.
Items to check by hand have a count only. Use the ordinary report
for advisory IDs, data sources and affected versions. Client Markdown
gives data dates and keeps the required source notices at the end.
With [`--sites`](#sites-without-a-scan), a client with an ID can get a report
even if every scan failed.

Client tables group changes and available updates by installed component
on each site. When entry files disagree, the row shows each version pair.
Findings keep distinct warnings and acceptance decisions.

On Linux and macOS, `--out-dir` needs a new or empty directory under
the [same permission rules as scan-all](scan-all.md#the-output-directory).
No symbolic links. Files are private (0600), one per client ID in
byte order, for example `0001-north.md`. Sites without a client ID are skipped
with a warning. A bad inventory stops the command before writing.
Each successful write prints the file name on stdout. A later error
can leave earlier reports in the directory.

For [one monthly report](../../guides/client-report.md), give `diff` two
files for the same site or two directories. Each client gets only the
scans that named it, including sites seen in just one directory. It uses
the decisions as of each scan. A site with only one scan gets no claims
about fixes. A file that fails to load, ambiguous site labels or a pair
in reverse date order stops the report (exit 4). Leave out `--new-only`, `--min-severity` and
`--fail-on`. For updates only, use `updates` without `--since`.

## updates

Run `fleetrune fleet updates DIR` on [saved comparisons](../../guides/find-updates.md).
By default all formats list only entries with a newer public release.
Use `--all` for current and unchecked entries too. The headline counts one
update per component and site, even with several plugin entry files.
An extra plugin entry with the same version as its main file adds no
row. The line for other entries counts files separately. Unknown includes
versions that could not be compared.

`--since=DIR` compares with earlier inventories by site name, component
type, slug, entry file and latest version. Give each site a unique label.
Use text or Markdown. Exit 5 means at least one `update_available`
is new and the release data was fresh at scan time. A star after a site
marks it in the list. An empty directory starts a first comparison.
All fresh updates count then and none gets a star. When data is stale,
the headline counts confirmed updates separately from excluded updates.

The scan sets `release_data.stale` using its `--max-release-age`.
The comparison lists stale sites and their updates separately. It gives
3 if any current site has stale data and no new fresh update gives 5.
An earlier stale result cannot rule out a new update. Without `--since`,
the totals include stale sites. Text and Markdown name them.

Text, Markdown, JSON and CSV show the latest listed version, installed versions
with site counts and the sites behind. A site counts once per installed version
even if two plugin entries share it. Entries with different latest versions
or coverage stay separate under the same name in text and Markdown.
JSON and CSV keep separate rows. A private copy never gets the public
version of another copy. A plugin with no clear main file keeps its `note`. See the site report for entry paths and
reasons why a source could not be checked. A scan without the file says `no_data`.
The summary counts components without a file, including core on each site.
A missing slug counts as `not_listed`, even when the fetch missed some
entries. Text and Markdown show coverage once. If files differ in coverage,
the report gives the lowest percentage for each directory.
Scan again with the same file for a common comparison date.

Core rows also separate different `branch_latest` versions and
`branch_status` values. Both are columns in CSV and fields in JSON.
`latest` and `sites_behind` still refer to the newest release overall.
For sites with an update, `behind` means a newer release exists on the
installed branch. `newer_major` means the site has the newest release on
its branch and a newer major exists. The counts in `coverage` and in
`summary` are `core_behind` and `core_newer_major`. The summary CSV repeats both fleet counts on each site row.
Other sites count towards neither. Missing values of `branch_latest`,
`branch_status` and `note` are blank in CSV and `null` in JSON.
Without release data, the view says "no data" and exits 0 for valid inputs.
[Show only components with sites behind](../../guides/find-updates.md#which-sites-to-update-first).
Without a listed branch, neither branch field is available.

Installed versions count [releases](../matching.md#version-comparison), as
in `components`: `v7.2` and `7.2` share a row, and `spellings[]` in JSON or
`also_written` at the end of the CSV row lists the others. The state of each
site uses the same version key. A plugin or theme tag that only ties with the
latest release, such as `2.0.0` for `2.0`, is `not_comparable`.

JSON holds `components`, `partial_sites` and `coverage`. CSV has one row per
installed version. Its `sites_behind` lists only sites behind on that version.
The coverage counts installed entries, including core and unchecked entries.
`known` counts those with a latest version. A missing installed version can
still prevent comparison. `summary` adds `release_coverage` and a count of
`updates` for each site scanned with release data. Both are `null` without
release data. Without `--since`, updates never change the exit code. Release data never counts
towards `--fail-on=incomplete`.

## components

Lists the plugins and themes of all sites with the versions in use; Composer packages are not
included (use `find --type=composer`). A site whose list of plugins or themes is missing or
incomplete is named, as in `find`: a component that is not shown may still be there.

`--drift` counts [releases](../matching.md#version-comparison). A version
shown as "3.4.1 (also written v3.4.1)" counts once, also when a site has
both spellings in different main files. `2.0` and `2.0.0` count separately.
So do `2.1-ce` and `2.1-ee`, even though neither ranks higher.
An unknown version still has its own row. The WordPress version counts in
`summary` group `6.9` with `6.9.0`. Each site's own row keeps its spelling.

## diff

OLD and NEW are two inventories of one site, or two directories with the inventories of all sites.

"Spelling only" shows both versions and does not count as an update.
A change between distinct tags that tie in release order has no direction.
"Not comparable" means that at least one version has no order. The
`--new-only` view leaves out all three along with the other component rows.

A plugin with several main files has a row for each file, in a diff. Text and Markdown name the
file (`agency-tools (plugin) (agency-tools/agency-tools.php)` in a Markdown comparison of two files), and the counts are of these rows. CSV and
JSON have `entry_id`.

For a [rematch](rematch.md) of the same collection, new findings include
matches from a dataset the original lacked. The label, collection time,
WordPress details and component lists must agree. Either or both reports
can be rematches. The rule applies to each site separately.

JSON marks such a pair with `same_collection: true`. A finding that
disappears on the same collection after another check is "no longer in
the advisory data".

The same applies when a **fresh scan** checks the same installed version
against different data and the finding disappears. This holds even if
another component changed. A version written differently, such as `v1.2`
for `1.2`, is the same version. A version change or removal of the affected
component can still resolve the finding.

For each site, `diff` compares the source, fetch time, feed update time
and record count of each dataset used in both reports. It checks the
WordPress and Composer datasets separately. The inventory has no hash
of the advisory records. Two files with the same details can differ
without `diff` noticing.

JSON lists the missing findings in `findings_no_longer_in_data`. The fleet
totals use the same field for the count. Both are always there, as `[]`
and `0` when nothing is missing. CSV uses `finding_no_longer_in_data`.
`--new-only` leaves out the rows and keeps the totals. The directory view
marks sites that used different data with `different_advisory_data: true`
in JSON, the others with `false`. `same_collection` is `false` for a site
that was read again. Text and Markdown name the sites. The note goes to
stderr with CSV and JSON.

### Two inventories

Shows updated, added and removed components, and resolved and new findings.

A finding that is gone counts as resolved only when the second scan could check the component: it has a
version that was compared, or a complete list does not have it any more. Otherwise it is counted and
listed apart as "could not be checked now": the folder could not be read, the plugin was replaced by a
symbolic link, it has no version any more, the package is on a branch, or `composer.lock` is missing or
broken. In JSON these are in `findings_unconfirmed`, not in `findings_resolved`; in the CSV the change is
`finding_unconfirmed`.

The same goes for components. "removed" and "added" mean that a complete list of the other scan does not have
the component. When that list is incomplete, for example because a symbolic link was skipped, the component is "not
seen now" or "not known before". When one scan has no list of plugins or themes at all, one line says how many
components that concerns, instead of a row for each. In JSON see `not_seen_now` and `not_known_before`; the CSV has a
row for each component, with these names as the change. Composer packages are not compared when only one of the
scans lists them, and a note says so.

With accepted findings it also shows which findings were accepted between the two
scans, whose acceptance expired, and which are still found but no longer accepted.
It compares the scans as they were, whatever today's date is.

Findings in both scans that are known to be exploited only in the second are listed as
`now exploited`, or as `suspended` when an acceptance no longer counts for that reason. Only
what both scans checked is compared: when one of them had no Composer dataset, findings about
packages are not compared and a note says so. With CSV and JSON, the notes are also on stderr.

`diff` notes when the two inventories used different advisory data (then
some finding changes come from the data, not the site). It warns on stderr
when the labels differ (probably two different sites) and when OLD was
scanned after NEW (arguments swapped); the diff is still printed.

### Core files

In `summary` JSON, `totals.sites_with_core_differences` is `null` when no
scan requested [core checksums](../../guides/core-checksums.md). Each site's
`core_differences` is the number different or missing, or `null` without a
result. The CSV always has both columns. It repeats the total on each
row and leaves it blank when no scan requested the check.
`summary` and `findings` name sites where a requested comparison was incomplete,
even without advisory data. A new gap gives 1 with `diff --fail-on=checksums`.

`diff` lists `core_files` changes for a site, also without advisories. Each has
`site`, `change` (`different`, `missing` or `resolved`), `count` and `paths`.
The count includes changes beyond the first 20 paths shown per kind. CSV uses `core_different`,
`core_missing` or `core_resolved` in `change` and the available paths in `entry_id`.
`--new-only` leaves out resolved paths. A path can be resolved only if it was
different or missing and now matches.
The eligible path list must be the same and fully examined, without a release
mismatch. A file already different can change again without showing up in
`diff`. No file checksums are saved. With
`--fail-on=checksums` a newly different or missing file gives 5. On a first run
`findings --fail-on=checksums` counts every difference or missing file.

## Two directories

Sites are paired by their label, whatever the files are called. The view starts with what could not
be compared, then lists the new findings by advisory, each with its sites, then the other changes.

| In the view | Meaning |
| --- | --- |
| Not scanned now | The site is only in OLD |
| New, with nothing to compare with | The site is only in NEW. All its findings count as new |
| Not compared | A scan without advisory data (except the original of a rematch), two inventories with one label in a folder, or an old scan that is newer than the new one |
| Only partly checked now | The new scan was partial, and the old one was not or for another component or reason; what is new is in brackets |
| composer.lock names plugins or themes that were not found | Those in brackets are new among them. They were [not checked](../../guides/check-composer-packages.md#what-the-report-means) |
| Scanned now with FleetRune 0.2.0 or earlier | The new scan [misses vulnerabilities](../matching.md#two-spellings-of-one-release) of this WordPress version. Scan again with a later FleetRune. In JSON: `core_findings_missing` in `problems` |
| The old scan is from FleetRune 0.2.0 or earlier | The old scan may have missed what is shown as new, so a site that did not change can have new findings. And what it reported for a version such as `6.9` or `v2.1` can have been wrong, so a finding can be resolved without a change. It is said in the first comparison after the upgrade |
| ... is not in the incomplete list | The old scan had this component. The new one skipped something and cannot say whether it is still there |
| ..., as in the old scan | The old scan had the same gap |
| Not seen now, not known before | As for [two inventories](#two-inventories): possibly removed or added, without proof |
| With a higher severity | An open finding of both scans that is rated higher now |
| Could not be checked now, so not shown as resolved | The component is still there without a usable version, its folder could not be read, or the scan has no Composer packages any more ([more](#two-inventories)). The line says how severe the findings were; each finding is a row "not checked now" under the other changes |

"New" compares two scans. A new finding can come from a change on the site, from an advisory that
was published in between, or from a FleetRune that finds more than the one before.

`--new-only` leaves out what got better, what was accepted, and the changes of components. When
nothing is left and nothing is checked less than before, the summary line says how many
sites were compared, how many of them are not fully checked, as in the old scan, and how many findings
`--min-severity` or an acceptance kept out of it:

```console
$ fleetrune fleet diff testdata/inventories/acme-shop.json testdata/inventories/acme-shop.json --new-only
Nothing new (1 site compared).
```

`--fail-on` ends with exit code 5 when an open finding at the level is new, was accepted and is not any
more, or was raised to the level; with `exploited`, also when a finding became known to be exploited. It counts
what `--min-severity` hides. Exit code 1 means that nothing of the kind was found, but less was checked than in
the old scan: a site was not scanned now, could not be compared or has a gap that the old scan did not
have, or a finding of the old scan could not be checked again. The same goes for a new site that was
not fully checked. A plugin or theme that only `composer.lock` has counts in the same way when it was not
so in the old scan. A missing list of exploited vulnerabilities counts only with `exploited`. stderr names
the sites. A gap that both scans have is a note on stderr and does not
change the exit code: `fleet diff` asks what got worse. To fail on every site that is not fully
checked, use `fleet findings --fail-on`. Without `--fail-on`, problems are
shown and the exit code is 0, unless a file could not be loaded.

A rescan that loses findings for unchanged versions with different data
adds `findings_no_longer_in_data` to `problems` and `problems_new`. It counts
as less checked, even with `--new-only`. A comparison of the same collection
keeps the count without adding this problem. A change of data alone does
not change the exit code.

On two files, `--new-only` and `--min-severity` switch to this view. `--fail-on` alone does not change what is
printed.

JSON has one entry per site in `sites`, with `state` (`compared`, `not_compared`, `new_site` or
`not_scanned_now`), `problems`, and a list for each kind of change. `problems_new` has the problems that
the old scan did not have, and `partial_cause_new` what in a partial scan is new. The findings that could not
be checked now are in `findings_unconfirmed` of the site (as for two inventories; the CSV change is
`finding_unconfirmed`), and `findings_not_checked_now` counts them, also those that `--min-severity` leaves
out of the list. `sites_checked_less` in
`totals` counts the sites with a new problem, with findings that could not be checked again, or not scanned
now. `totals` counts everything, also what the
filters left out: `findings_not_checked_now` there is the sum over the sites. The CSV has a row per change, and a
row with the column `problem` for each reason why a site was not, or only partly, compared.

## brief

The findings of all sites in one small document without the names of sites, for an AI assistant or any
other tool outside your computer. What is in it and what is not:
[brief and answer](../brief-and-answer.md). How to work with it:
[work with an AI assistant](../../guides/ai-assistant.md).

```console
$ fleetrune fleet brief testdata/inventories --format=markdown --min-severity=critical
# FleetRune brief b-[...]
- 8 sites: [...]
| f-00130ea9 | critical | unknown | contact-form-7 (plugin) |[...]
```

- `--format=json` is the default and the form that `check-answer` reads. `markdown` is for reading and
  for a chat window.
- `--min-severity=LEVEL` makes it smaller, with the levels of [findings](#findings). What attackers are known
  to use stays in. The brief counts what is left out.
- `--names-for=BRIEF` prints which site is which in a brief you made, and no brief. Give it the same
  inventories and the same version of FleetRune. It works only in a terminal, as does
  `--names-from` below: stdout or stderr has to be one, so `> FILE` is fine, and a script or an assistant
  gets exit code 2. This prevents an accident. It is no protection from a program that wants the names.

When a site has a gap, Markdown shows the same coverage counts as `summary`.
With JSON they go to stderr. The brief names no extra components.
Gaps in the checks are in the brief, and a line on stderr counts them. They do not change the exit code.
Files that were not read do: 1, also for a symbolic link or a name such as `a.JSON`, which the other fleet commands
only name. The brief [cannot know](../brief-and-answer.md#what-was-not-checked) about a site without an
inventory: [`scan-all --missing`](scan-all.md) compares your list with the folder. No message names a site or an
inventory file, because an assistant may have run the command.

## check-answer

`fleetrune fleet check-answer BRIEF ANSWER` compares the answer of an assistant with the brief
([format and rules](../brief-and-answer.md#what-check-answer-checks)). Exit code 0: it
matches. 4: it does not, or a file cannot be used; every problem is listed on stderr. `-` in place of `ANSWER` reads it
from standard input.

- `--work-list` prints a correct answer as a list of work: one line for each batch, then
  [the details](../brief-and-answer.md#what-the-work-list-says) with versions, fixes and links
  from the brief, and what was not checked. Sites are numbers.
- `--names-from=FILE-OR-DIR` prints the same with the real names. Give it the inventories the brief was made
  from; it may be repeated. Only in a terminal.
- `--format=markdown` is for the work list: a table for each batch.
- `--for-client` prints it as the draft of a report for the owner of one website, in Markdown. It refuses a brief
  of several sites, one made with `--min-severity`, one of a site where nothing was checked, and texts with internal words
  ([the rules, and what it does not notice](../brief-and-answer.md#the-draft-for-a-client)).

A wrong answer never becomes a work list. A few plainly bad plans give
[a warning](../brief-and-answer.md#warnings-about-bad-advice) and exit code 0. There is
[an example](../brief-and-answer.md#try-the-checker-without-an-ai) of a right and of a wrong answer.

## Order, CSV and attribution

Text and Markdown views, and the text and Markdown report of `scan`, list
names in natural order: `plugin-2` before `plugin-10`, `shop-9` before
`shop-10`. JSON and CSV keep byte order ([sorting](../inventory-schema.md#sorting)), so
scripts and diffs are not affected.

CSV output has a header row and one record per line. A cell that starts
with `=`, `+`, `-`, `@`, a tab or a carriage return (after optional spaces)
gets a leading `'` so spreadsheet programs do not run it as a formula
(`TestCSVInjection` in `internal/fleet`).

In `components` CSV, one row stands for one release. The last column
`also_written` lists other spellings separated by `; `. It is empty when
there are none. In `diff` CSV, `change=spelling` is a change of spelling
alone. A tie has an empty direction. A version without an order gives
`direction=not comparable`.

Every view that shows or counts findings carries the attribution that the data
licence requires; keep it in copies you pass on. Where it is in each format:
[licence and attribution](../../guides/vulnerability-data.md#licence-and-attribution).

Text and Markdown print each distinct notice once at the end, after
all client sections. Each JSON view keeps its own attribution array.
A grouped findings CSV carries each notice on the first row it covers
across all clients. Include the notices if you split the file.

With CSV it is also printed on stderr, as `fleetrune: note: attribution
required by the advisory data source ...`.

## JSON for scripts

`--format=json` of `summary`, `coverage`, `updates`, `find`, `components`, `findings` and `diff` writes one JSON object to
stdout and nothing else; notes and warnings go to stderr. What a script can rely on:

- A field keeps its name and its meaning. New fields can be added in any release: read fields by
  name and ignore those you do not know.
- A change to an existing field is a breaking change. It is named in the
  [changelog](../../../CHANGELOG.md) and in [upgrading](../../start/upgrade.md), as the changes of
  0.3 to `fleet diff` were.
- Each object has the fields listed [below](#csv-columns-and-json-fields).
  A count of `null` means unknown or unchecked. A count of `0` means none.
  The views include `update_advice` on each finding, with `null` for a
  finding from inventory 1.0 or 1.1.
- The order is the byte order of [sorting](#order-csv-and-attribution), so two runs on the same
  inputs give the same bytes.

[Version comparison](../matching.md#version-comparison) in these views works as follows.

- In `components[].versions[]` and `summary`'s `core_versions[]`, `version` is
  the spelling used on most sites. A tie favours the canonical spelling,
  such as `6.9` for WordPress. If it is absent, prefer a spelling without
  the prefix, then the shorter one, then byte order. `count` and `sites`
  count each site once for that release. With several spellings,
  `spellings[]` gives each `version` and its `sites` in byte order, including
  the main spelling. Otherwise it is empty. A site can be on several lists.
  Releases are listed newest first, ties in byte order and unknown last.
- In `summary`, `top_components[]` uses the same rule for `fixed_in` and
  `update_to`. The lists `fixed_in_spellings` and `update_to_spellings`
  give all spellings in byte order when there are several, otherwise `[]`.
- In `find`, `hits[].version` keeps the site's spelling. With a filter,
  `version_unknown` is true when the version cannot be compared.
- In `diff`, a change of spelling goes in `spellings[]` of
  the file comparison or of each entry in `sites[]`. It has the fields of
  an `updated[]` row, including `old_version` and `new_version`. It leaves
  `core`, `updated` and `totals.component_changes` alone. A tie or an unknown
  has an empty `direction`. Only the latter has `not_comparable: true`.
  With no spelling changes, `spellings` is `[]`.
- `brief` has its own [JSON contract](../brief-and-answer.md). It writes
  1.0 unless it needs 1.1 for `spellings` or `totals.notices`.
  `check-answer` reads both. Answers stay at 1.0.

The six views above have no top-level `format` or `version` field and no JSON Schema, unlike the inventory and the
[brief and answer](../brief-and-answer.md). They are made from inventories for one run of a script
and are not read back by FleetRune; a version number without a schema to check it against would
promise more than is tested. If you keep the output, keep `fleetrune --version` with it.

## CSV columns and JSON fields

Each table gives the CSV columns in header order or the fields of one JSON
object. `[]` after a name marks a list. Follow the links for the fields of
each item. A finding on a site has `site` alongside the finding fields.
A finding with a raised severity has `previous_severity` alongside them.

With `--by=client`, JSON has one array, `by_client`. Each object has
`client`, `sites` and `view` (the usual JSON for that group). `open` and
`accepted` count rated findings shown, once per advisory, component and
site. `updates` counts components behind on each site. A count outside
the view or without data is omitted. CSV adds `client`, `client_sites`,
`client_open`, `client_accepted` and `client_updates` before the usual
columns. The counts repeat on every row. Without matches, one row has
just the group and its counts. Missing counts are blank.

With both `--sites` and `--by=client`, a group with missing scans has
a JSON array `not_scanned` of site labels. CSV adds `not_scanned` after
`client_updates` and one row per missing label with the usual view
columns blank. Site counts cover loaded inventories only. Without
grouping, JSON and CSV keep their usual fields. Missing sites are named
on stderr.

Without grouping the summary CSV has 38 columns. The site counts for updates and core files
are blank without those results. Fleet counts repeat on each row and are
blank if no site supplied the data. In `updates`, CSV has one row per
installed release. JSON groups those releases under `versions`.

<!-- BEGIN GENERATED: fleet-fields -->

### Fields of summary

| CSV column | Meaning |
| --- | --- |
| `site` | Site name. |
| `file` | Inventory file. An absolute path is shortened to the file name. |
| `wordpress` | Installed WordPress version. |
| `plugins` | Plugin entries, including must-use plugins. |
| `themes` | Theme entries. |
| `critical` | Critical findings. |
| `high` | High findings. |
| `medium` | Medium findings. |
| `low` | Low findings. |
| `informational` | Open informational notices. |
| `status` | Inventory status, complete or partial. |
| `incomplete_checks` | Checks that were partial or failed. |
| `collected_at` | When the scanner read the site. |
| `scan_age_days` | Whole days since collection when the view ran. |
| `dataset_fetched_at` | When the oldest WordPress dataset was fetched. |
| `dataset_stale` | Whether either advisory dataset was stale at comparison time. |
| `undetermined` | Components the advisory check could not compare. |
| `findings_without_fix` | Open rated findings without a listed fix above the installed version. |
| `accepted_critical` | Accepted critical findings. |
| `accepted_high` | Accepted high findings. |
| `accepted_medium` | Accepted medium findings. |
| `accepted_low` | Accepted low findings. |
| `accepted_informational` | Accepted informational notices. |
| `expired_acceptances` | Findings open again because acceptance expired. |
| `composer_dataset_fetched_at` | When the Composer advisory data was fetched. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `suspended_acceptances` | Findings open because the acceptance does not cover known exploitation. |
| `exploited_list_fetched_at` | When the list of known exploited vulnerabilities was fetched. |
| `exploited_list_stale` | Whether that list was stale at comparison time. |
| `composer_listed_not_checked` | Whether packages were listed without a check for vulnerabilities. |
| `missing_software` | Plugins and themes found only in the lockfile. |
| `core_differences` | Listed core files that differed or were missing on this site. |
| `sites_with_core_differences` | Sites with at least one different or missing core file. |
| `rematched` | Whether saved versions were checked again. |
| `matched_at` | When the rematch ran. |
| `updates` | Installed entries with a newer release. |
| `core_behind` | Sites behind on their installed WordPress branch. |
| `core_newer_major` | Sites current on their branch with a newer major available. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| `release_coverage` | Fleet counts, null without release data. [Release coverage](#release-coverage) |
| `sites[]` | One row per inventory. [Site summary](#site-summary) |
| `totals` | Counts across the fleet. [Summary totals](#summary-totals) |
| `top_components[]` | Components with open rated findings. [Vulnerable component](#vulnerable-component) |
| `core_versions[]` | WordPress releases in use. [Installed release](#installed-release) |
| `attribution[]` | Source notices to keep with the results. |
| `acceptances_expiring[]` | Acceptances ending soon, earliest first. [Expiring acceptance](#expiring-acceptance) |

### Fields of updates

| CSV column | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `latest` | Newest release in the supplied file. |
| `coverage` | Compared, a reason comparison was unavailable, or no_data. |
| `installed_version` | Installed version of the component. |
| `version_sites` | Distinct sites with this installed release. |
| `site_names` | Names of those sites, separated by `; `. |
| `sites_behind` | Sites behind for this installed release only. |
| `known` | Installed entries with a known public release, across the fleet. |
| `total` | All installed entries across the fleet, including core on each site. |
| `stale_sites` | Sites whose release file was stale at collection. |
| `branch_latest` | Newest listed WordPress release on the installed branch. |
| `branch_status` | For a core update, behind on this branch or newer_major when current on it. |
| `note` | Warning when several entries could be the main plugin file. |
| `also_written` | Other spellings of the installed release, separated by `; `. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| All fields of [Activation filter](#activation-filter) | In this same object |
| `coverage` | Counts across all sites. [Release coverage](#release-coverage) |
| `components[]` | Entries grouped by component, release data and coverage. [Release comparison](#release-comparison) |
| `partial_sites` | Sites with partial inventories. Components may be missing. |

### Fields of find

| CSV column | Meaning |
| --- | --- |
| `site` | Site name. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `version` | Installed version. |
| `kind` | Plugin kind or Composer group, otherwise empty. |
| `findings` | Open finding count, blank if unchecked. |
| `worst_severity` | Highest severity among open findings. |
| `undetermined` | Whether the advisory check could not compare this entry. |
| `version_unknown` | Whether the version filter could not be applied. |
| `accepted_findings` | Accepted finding count, blank if unchecked. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `checked_by_hand` | Whether a Composer branch was checked by hand. The automatic comparison remains undetermined. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| `query` | Component and version filters. [Search terms](#search-terms) |
| `hits[]` | Matches, including entries whose version could not be tested. [Search result](#search-result) |
| `not_checked[]` | Requested lists unavailable to the scan. [Missing list](#missing-list) |
| `attribution[]` | Source notices to keep with the results. |
| `inventories_searched` | Inventories with at least one requested list or a search for core. |
| `sites_with_other_versions` | Sites with the component only in versions excluded by the filter. |
| `incomplete_lists[]` | Lists that were searched but may lack entries. [Incomplete list](#incomplete-list) |

### Fields of components

| CSV column | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `sites` | Distinct sites with the component, across all versions. |
| `distinct_versions` | Installed releases, counting unknown once. |
| `version` | Installed version. |
| `version_sites` | Distinct sites with this installed release. |
| `site_names` | Names of those sites, separated by `; `. |
| `also_written` | Other spellings of the installed release, separated by `; `. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| All fields of [Activation filter](#activation-filter) | In this same object |
| `drift_only` | Whether only components with more than one release were requested. |
| `site_count` | Sites with at least one component shown after filtering. |
| `components[]` | Plugins and themes grouped by type and slug. [Component in use](#component-in-use) |
| `not_checked[]` | Requested lists unavailable to the scan. [Missing list](#missing-list) |
| `incomplete_lists[]` | Lists that were searched but may lack entries. [Incomplete list](#incomplete-list) |

### Fields of coverage

| CSV column | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `site` | Site name. |
| `directory` | With release data, not_listed for a slug missing from the directory and not_confirmed otherwise. Without release data, not_checked. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| `checked` | Sites with saved plugin coverage. |
| `without_coverage[]` | Sites without a saved comparison. Their findings cannot answer this question. |
| `components[]` | One entry per type, slug and site with no advisory record. [Slug without advisory data](#slug-without-advisory-data) |
| `not_checked[]` | Requested lists unavailable to the scan. [Missing list](#missing-list) |
| `incomplete_lists[]` | Lists that were searched but may lack entries. [Incomplete list](#incomplete-list) |

### Fields of findings

| CSV column | Meaning |
| --- | --- |
| `severity` | Severity rating, or unknown for an informational notice. |
| `site` | Site name. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `installed_version` | Installed version of the component. |
| `fixed_version` | Lowest listed fix above the installed version, if any. |
| `cve` | CVE number, if assigned. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `cvss` | CVSS base score when available. |
| `title` | Advisory title or, on a core file row, a summary of the paths. |
| `confidence` | Low for a plugin with its own update source. |
| `source` | Source of the advisory. |
| `reference` | Advisory link, or an empty string. |
| `fixed_version_branch_dependent` | Whether the listed fix is specific to one release branch. |
| `acceptance` | Accepted, expired, suspended or blank. |
| `acceptance_expires` | Last day the acceptance counts, in UTC. |
| `acceptance_reason` | Reason given for the acceptance, if available. |
| `composer_group` | Runtime or development for a Composer package. |
| `malicious` | Whether the package itself is malicious. |
| `other_cves` | Further CVE numbers for this vulnerability. |
| `also_reported` | Other WordPress or Composer reports of the same vulnerability. |
| `known_exploited` | Whether a CVE matched the list. Blank without a list or CVE. |
| `exploited_cve` | CVE that matched the list of known exploited vulnerabilities. |
| `exploited_date_added` | Day the publisher added that CVE to the list. |
| `exploited_ransomware` | Whether the list reports use in ransomware campaigns. |
| `update_to` | Highest listed fix for the component when the scan could confirm it. |
| `severity_source` | Other dataset that supplied the higher rating. |
| `accept_exploited` | Whether the acceptance explicitly covers known exploitation. |
| `attribution` | Source notices to keep with the results. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| All fields of [Activation filter](#activation-filter) | In this same object |
| `advisory` | ID or CVE number given with --advisory. Absent without that filter. |
| `by_site[]` | Sites with open findings shown, in priority order. Only with --by=site. [Work on a site](#work-on-a-site) |
| `core_files[]` | Groups of core file differences. [Core file change](#core-file-change) |
| `min_severity` | Filter applied to findings. |
| `findings[]` | Open findings shown, most urgent first. [Finding on a site](#finding-on-a-site) |
| `not_checked[]` | Sites without a usable WordPress advisory check. |
| `composer_not_checked[]` | Sites without a usable Composer advisory check. |
| `exploited_not_checked[]` | Sites scanned without the list of known exploited vulnerabilities. |
| `composer_listed_not_checked[]` | Sites with packages listed but no vulnerability check for them. |
| `attribution[]` | Source notices to keep with the results. |
| `accepted_findings[]` | Accepted findings that pass the same filter. [Finding on a site](#finding-on-a-site) |
| `findings_left_out` | Open findings omitted by the filters, once per component and site. |
| `findings_repeated` | Extra entry files excluded from the count of rated open findings on each site. |
| `partly_checked[]` | Sites where a check may have missed something. [Partial check](#partial-check) |
| `missing_software[]` | Sites with plugins or themes found only in the lockfile. [Missing software](#missing-software) |

### Fields of findings by site

| CSV column | Meaning |
| --- | --- |
| `severity` | Severity rating, or unknown for an informational notice. |
| `site` | Site name. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `installed_version` | Installed version of the component. |
| `fixed_version` | Lowest listed fix above the installed version, if any. |
| `cve` | CVE number, if assigned. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `cvss` | CVSS base score when available. |
| `title` | Advisory title or, on a core file row, a summary of the paths. |
| `confidence` | Low for a plugin with its own update source. |
| `source` | Source of the advisory. |
| `reference` | Advisory link, or an empty string. |
| `fixed_version_branch_dependent` | Whether the listed fix is specific to one release branch. |
| `acceptance` | Accepted, expired, suspended or blank. |
| `acceptance_expires` | Last day the acceptance counts, in UTC. |
| `acceptance_reason` | Reason given for the acceptance, if available. |
| `composer_group` | Runtime or development for a Composer package. |
| `malicious` | Whether the package itself is malicious. |
| `other_cves` | Further CVE numbers for this vulnerability. |
| `also_reported` | Other WordPress or Composer reports of the same vulnerability. |
| `known_exploited` | Whether a CVE matched the list. Blank without a list or CVE. |
| `exploited_cve` | CVE that matched the list of known exploited vulnerabilities. |
| `exploited_date_added` | Day the publisher added that CVE to the list. |
| `exploited_ransomware` | Whether the list reports use in ransomware campaigns. |
| `update_to` | Highest listed fix for the component when the scan could confirm it. |
| `severity_source` | Other dataset that supplied the higher rating. |
| `accept_exploited` | Whether the acceptance explicitly covers known exploitation. |
| `site_severity` | Highest severity among the site's open findings shown. |
| `site_exploited` | Whether any open finding shown on the site is known to be exploited. |
| `update` | Update advice including qualifications. Empty without a target. |
| `attribution` | Source notices to keep with the results. |

### Fields of diff for two files

| CSV column | Meaning |
| --- | --- |
| `change` | Kind of change on this row. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `old_version` | Previous version. On finding rows, the affected version. |
| `new_version` | Version in the later inventory. |
| `direction` | Upgrade or downgrade where the versions have an order. |
| `severity` | Severity rating, or unknown for an informational notice. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `cve` | CVE number, if assigned. |
| `title` | Advisory title or, on a core file row, a summary of the paths. |
| `acceptance_expires` | Last day the acceptance counts, in UTC. |
| `acceptance_reason` | Reason given for the acceptance, if available. |
| `known_exploited` | Whether a CVE matched the list. Blank without a list or CVE. |
| `exploited_cve` | CVE that matched the list of known exploited vulnerabilities. |
| `exploited_date_added` | Day the publisher added that CVE to the list. |
| `exploited_ransomware` | Whether the list reports use in ransomware campaigns. |
| `update_to` | Highest listed fix for the component when the scan could confirm it. |
| `severity_source` | Other dataset that supplied the higher rating. |
| `accept_exploited` | Whether the acceptance explicitly covers known exploitation. |
| `attribution` | Source notices to keep with the results. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| `core_files[]` | Groups of core file differences. [Core file change](#core-file-change) |
| `site` | Site name. |
| `before_collected_at` | Collection time of the earlier inventory. |
| `after_collected_at` | Collection time of the later inventory. |
| `core` | Change of WordPress version, if any. [Component change](#component-change) |
| `added[]` | Components confirmed added. [Component change](#component-change) |
| `removed[]` | Components confirmed removed. [Component change](#component-change) |
| `updated[]` | Components whose versions changed. [Component change](#component-change) |
| `spellings[]` | Changes of spelling alone. [Component change](#component-change) |
| `not_seen_now[]` | Components missing from a later list that may be incomplete. [Component change](#component-change) |
| `not_known_before[]` | Components missing from an earlier list that may be incomplete. [Component change](#component-change) |
| `findings_compared` | Whether findings could be compared. |
| `same_collection` | Whether the reports compare the same collection after a rematch. |
| `findings_no_longer_in_data[]` | Findings missing from the new data with no proof of a fix. [Finding details](#finding-details) |
| `findings_resolved[]` | Findings confirmed gone. [Finding details](#finding-details) |
| `findings_new[]` | Findings appearing for the first time in this comparison. [Finding details](#finding-details) |
| `notes[]` | Limits of the comparison and differences between scans. |
| `warnings[]` | Warnings about reversed dates or differing labels, also on stderr. |
| `attribution[]` | Source notices to keep with the results. |
| `findings_accepted[]` | Previously open findings now accepted. [Finding details](#finding-details) |
| `acceptances_expired[]` | Findings whose acceptance expired between comparisons. [Finding details](#finding-details) |
| `acceptances_withdrawn[]` | Findings whose previous acceptance was removed. [Finding details](#finding-details) |
| `findings_now_exploited[]` | Findings newly marked as exploited, apart from suspended acceptances. [Finding details](#finding-details) |
| `acceptances_suspended[]` | Findings whose acceptance stopped counting because of known exploitation. [Finding details](#finding-details) |
| `findings_unconfirmed[]` | Earlier findings that could not be checked again. [Finding details](#finding-details) |

### Fields of diff for two directories

| CSV column | Meaning |
| --- | --- |
| `site` | Site name. |
| `change` | Kind of change on this row. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `old_version` | Previous version. On finding rows, the affected version. |
| `new_version` | Version in the later inventory. |
| `direction` | Upgrade or downgrade where the versions have an order. |
| `severity` | Severity rating, or unknown for an informational notice. |
| `previous_severity` | Rating before the increase. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `cve` | CVE number, if assigned. |
| `title` | Advisory title or, on a core file row, a summary of the paths. |
| `acceptance_expires` | Last day the acceptance counts, in UTC. |
| `acceptance_reason` | Reason given for the acceptance, if available. |
| `known_exploited` | Whether a CVE matched the list. Blank without a list or CVE. |
| `exploited_cve` | CVE that matched the list of known exploited vulnerabilities. |
| `exploited_date_added` | Day the publisher added that CVE to the list. |
| `exploited_ransomware` | Whether the list reports use in ransomware campaigns. |
| `problem` | Problem code or name of a file that could not be loaded. |
| `findings_not_compared` | Open findings in the new scan without a comparable earlier check. |
| `update_to` | Highest listed fix for the component when the scan could confirm it. |
| `severity_source` | Other dataset that supplied the higher rating. |
| `accept_exploited` | Whether the acceptance explicitly covers known exploitation. |
| `attribution` | Source notices to keep with the results. |

| JSON field | Meaning |
| --- | --- |
| All fields of [Saved activation lists](#saved-activation-lists) | In this same object |
| `min_severity` | Filter applied to findings. |
| `new_only` | Whether the view was limited to changes needing attention. |
| `totals` | Counts across the fleet before filtering. [Comparison totals](#comparison-totals) |
| `findings_left_out` | Open findings omitted by the severity or advisory filter, counting each entry file. |
| `sites[]` | Comparison results by site. [Changes on a site](#changes-on-a-site) |
| `files_not_loaded[]` | Files that could not be used. |
| `attribution[]` | Source notices to keep with the results. |

### Saved activation lists

| JSON field | Meaning |
| --- | --- |
| `activation_lists[]` | Only for sites with a saved list. Site, export date, age at the scan and names without a match, as a count. A stale list is marked. |

### Release coverage

| JSON field | Meaning |
| --- | --- |
| `total` | All installed entries across the fleet, including core on each site. |
| `known` | Installed entries with a known public release, across the fleet. |
| `not_checked_source` | Entries outside the public comparison or with uncertain identity. |
| `not_listed` | Entries missing from the release file. |
| `no_data` | Entries from scans without release data. |
| `version_unknown` | Entries with an unknown installed version. |
| `not_comparable` | Entries whose versions cannot be ordered. |
| `updates` | Installed entries with a newer release. |
| `core_behind` | Sites behind on their installed WordPress branch. |
| `core_newer_major` | Sites current on their branch with a newer major available. |
| `stale_sites` | Sites whose release file was stale at collection. |

### Site summary

| JSON field | Meaning |
| --- | --- |
| `advisory_dates[]` | Only with several WordPress datasets. One entry per advisory dataset. [Advisory date](#advisory-date) |
| `updates` | Installed entries with a newer release. |
| `core_differences` | Listed core files that differed or were missing on this site. |
| `name` | Site name as shown in the fleet. |
| `file` | Inventory file. An absolute path is shortened to the file name. |
| `wordpress` | Installed WordPress version. |
| `plugins` | Plugin entries, including must-use plugins. |
| `themes` | Theme entries. |
| `findings` | Open findings by severity. [Counts by severity](#counts-by-severity) |
| `undetermined` | Components the advisory check could not compare. |
| `status` | Inventory status, complete or partial. |
| `findings_without_fix` | Open rated findings without a listed fix above the installed version. |
| `incomplete_checks[]` | Checks that were partial or failed. |
| `collected_at` | When the scanner read the site. |
| `rematched` | Whether saved versions were checked again. |
| `matched_at` | When the rematch ran. |
| `dataset_fetched_at` | When the oldest WordPress dataset was fetched. |
| `dataset_stale` | Whether either advisory dataset was stale at comparison time. |
| `accepted_findings` | Accepted findings by severity, counted separately. [Counts by severity](#counts-by-severity) |
| `expired_acceptances` | Findings open again because acceptance expired. |
| `composer_dataset_fetched_at` | When the Composer advisory data was fetched. |
| `composer_listed_not_checked` | Whether packages were listed without a check for vulnerabilities. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `suspended_acceptances` | Findings open because the acceptance does not cover known exploitation. |
| `exploited_list_fetched_at` | When the list of known exploited vulnerabilities was fetched. |
| `exploited_list_stale` | Whether that list was stale at comparison time. |
| `missing_software` | Plugins and themes found only in the lockfile. |

### Summary totals

| JSON field | Meaning |
| --- | --- |
| `sites_with_core_differences` | Sites with at least one different or missing core file. |
| `sites` | Inventories loaded. |
| `partial` | Sites with partial inventories. |
| `no_dataset` | Sites without an advisory dataset. |
| `sites_with_findings` | Sites with an open rated finding. |
| `plugins` | Plugin entries, including must-use plugins. |
| `themes` | Theme entries. |
| `findings` | Open findings by severity. [Counts by severity](#counts-by-severity) |
| `findings_without_fix` | Open rated findings without a listed fix above the installed version. |
| `accepted_findings` | Accepted findings by severity, counted separately. [Counts by severity](#counts-by-severity) |
| `expired_acceptances` | Findings open again because acceptance expired. |
| `composer_checked` | Sites with a list of packages and Composer advisory data. |
| `composer_only` | Sites checked only for Composer vulnerabilities. |
| `exploited_checked` | Sites checked against the list of known exploited vulnerabilities. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `suspended_acceptances` | Findings open because the acceptance does not cover known exploitation. |
| `sites_with_critical_or_high` | Sites with an open critical or high finding. |
| `findings_repeated` | Extra entry files excluded from the count of rated open findings on each site. |

### Vulnerable component

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `sites[]` | Site names for this entry. |
| `findings` | Open rated findings on the listed sites. |
| `worst_severity` | Highest severity among open findings. |
| `fixed_in` | Highest fix listed by the matched advisories. |
| `fixed_in_spellings[]` | All spellings of that fix when there are several. |
| `fixed_in_branch_dependent` | Whether the fix applies only to its own branch. |
| `some_unfixed` | Whether any matched advisory lacks a fix. |
| `malicious` | Whether the package itself is malicious. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `update_to` | Common update target across the listed sites, when known. |
| `update_to_spellings[]` | All spellings of the common target when there are several. |

### Installed release

| JSON field | Meaning |
| --- | --- |
| `version` | Spelling chosen for this release. |
| `spellings[]` | All spellings and their sites when a release has more than one spelling. [Version spelling](#version-spelling) |
| `count` | Number of distinct sites with this release. |
| `sites[]` | Site names for this entry. |

### Expiring acceptance

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `cve` | CVE number, if assigned. |
| `expires` | Last day the acceptance counts, in UTC. |
| `sites[]` | Site names for this entry. |

### Activation filter

| JSON field | Meaning |
| --- | --- |
| `active` | Only with an activation filter. True for --active, false for --inactive. Both leave out unknown entries. |

### Release comparison

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `latest` | Newest release in the supplied file. |
| `branch_latest` | Newest listed WordPress release on the installed branch. |
| `branch_status` | For a core update, behind on this branch or newer_major when current on it. |
| `note` | Warning when several entries could be the main plugin file. |
| `coverage` | Compared, a reason comparison was unavailable, or no_data. |
| `versions[]` | Installed releases with their sites. [Installed release](#installed-release) |
| `sites_behind[]` | Sites with an older installed version than latest. |

### Search terms

| JSON field | Meaning |
| --- | --- |
| All fields of [Activation filter](#activation-filter) | In this same object |
| `type` | Requested component type or any. |
| `slug` | Slug or pattern to match. |
| `constraint` | Version filter. [Version comparison](#version-comparison) |

### Search result

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `version` | Installed version. |
| `kind` | Plugin kind or Composer group, otherwise empty. |
| `findings` | Open finding count, null if unchecked. |
| `worst_severity` | Highest severity among open findings. |
| `undetermined` | Whether the advisory check could not compare this entry. |
| `version_unknown` | Whether the version filter could not be applied. |
| `accepted_findings` | Accepted finding count, null if unchecked. |
| `known_exploited` | Open findings on the list of known exploited vulnerabilities. |
| `checked_by_hand` | Whether a Composer branch was checked by hand. The automatic comparison remains undetermined. |

### Missing list

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `list` | Which list of components was affected. |

### Incomplete list

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `list` | Which list of components was affected. |
| `cause` | Check and reason for the gap. |

### Component in use

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `sites` | Distinct sites with the component, across all versions. |
| `versions[]` | Installed releases with their sites. [Installed release](#installed-release) |

### Slug without advisory data

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `site` | Site name. |
| `directory` | With release data, not_listed for a slug missing from the directory and not_confirmed otherwise. Without release data, not_checked. |

### Work on a site

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `severity` | Highest severity among the open findings shown. |
| `known_exploited` | Whether any open finding shown is known to be exploited. |
| `components[]` | Work for the rated open findings shown on this site. [Work on a component](#work-on-a-component) |

### Core file change

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `change` | Different, missing or resolved. |
| `count` | Full number of paths in this group. |
| `paths[]` | Sample of up to 20 paths. |

### Finding on a site

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| All fields of [Finding details](#finding-details) | In this same object |

### Partial check

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `cause` | Check and reason for the gap. |

### Missing software

| JSON field | Meaning |
| --- | --- |
| `site` | Site name. |
| `count` | Number of plugins and themes found only in the lockfile. |

### Component change

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `old_version` | Version in the earlier inventory. |
| `new_version` | Version in the later inventory. |
| `direction` | Upgrade or downgrade where the versions have an order. |
| `not_comparable` | Whether a version lacked an order. |

### Finding details

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Plugin file relative to its plugin directory. |
| `installed_version` | Installed version of the component. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `title` | Advisory title. |
| `cve` | CVE number, if assigned. |
| `other_cves[]` | Further CVE numbers for this vulnerability. |
| `severity` | Severity rating, or unknown for an informational notice. |
| `cvss` | CVSS base score when available. |
| `severity_source` | Other dataset that supplied the higher rating. |
| `fixed_version` | Lowest listed fix above the installed version, if any. |
| `fixed_version_branch_dependent` | Whether the listed fix is specific to one release branch. |
| `update_to` | Highest listed fix for the component when the scan could confirm it. |
| `update_advice` | Advice from inventory 1.2, including later targets than the listed fixes. [Update advice](#update-advice) |
| `source` | Source of the advisory. |
| `reference` | Advisory link, or an empty string. |
| `confidence` | Low for a plugin with its own update source. |
| `composer_group` | Runtime or development for a Composer package. |
| `malicious` | Whether the package itself is malicious. |
| `installed_as` | Plugin or theme also installed under the package name. [Related component](#related-component) |
| `also_reported[]` | Other WordPress or Composer reports of the same vulnerability. [Related advisory](#related-advisory) |
| `known_exploited` | Matching list entry, null when no match was established. [Exploited vulnerability](#exploited-vulnerability) |
| `accepted` | Acceptance that still counts. [Acceptance details](#acceptance-details) |
| `expired_acceptance` | Acceptance whose last day has passed. [Acceptance details](#acceptance-details) |
| `suspended_acceptance` | Acceptance set aside because of known exploitation. [Acceptance details](#acceptance-details) |

### Comparison totals

| JSON field | Meaning |
| --- | --- |
| `compared` | Sites compared. |
| `not_compared` | Sites that could not be compared. |
| `not_scanned_now` | Sites only in the earlier directory. |
| `new_sites` | Sites only in the later directory. |
| `sites_with_problems` | Sites with at least one comparison problem. |
| `sites_checked_less` | Sites missing now, with new gaps or with findings no longer checked. |
| `findings_new` | New open findings across the fleet. |
| `findings_new_accepted` | New findings already accepted. |
| `findings_now_exploited` | Findings newly marked as exploited, including suspended acceptances. |
| `severity_raised` | Open findings rated higher now. |
| `no_longer_accepted` | Acceptances that expired or were withdrawn. |
| `findings_accepted` | Previously open findings now accepted. |
| `findings_no_longer_in_data` | Findings missing from the new data with no proof of a fix. |
| `findings_resolved` | Findings confirmed gone. |
| `component_changes` | Confirmed changes, excluding changes of spelling alone. |
| `components_not_seen_now` | Components that may have been removed. |
| `components_not_known_before` | Components that may have been added. |
| `findings_not_compared` | Open findings in the new scan without a comparable earlier check. |
| `findings_not_checked_now` | Number of earlier findings that could not be checked again. |

### Changes on a site

| JSON field | Meaning |
| --- | --- |
| `core_files[]` | Groups of core file differences. [Core file change](#core-file-change) |
| `site` | Site name. |
| `state` | Whether compared, not compared, new or missing now. |
| `problems[]` | Codes for gaps in this comparison. |
| `problems_new[]` | Problems absent from the earlier scan. |
| `partial_cause` | What the later partial scan could not check. |
| `partial_cause_new` | Parts of that gap the earlier scan could check. |
| `before_collected_at` | Collection time of the earlier inventory. |
| `after_collected_at` | Collection time of the later inventory. |
| `dataset_stale` | Whether the later scan had stale advisory data or a stale exploited list. |
| `different_advisory_data` | Whether the recorded details of the advisory data differed. |
| `core` | Change of WordPress version, if any. [Component change](#component-change) |
| `added[]` | Components confirmed added. [Component change](#component-change) |
| `removed[]` | Components confirmed removed. [Component change](#component-change) |
| `updated[]` | Components whose versions changed. [Component change](#component-change) |
| `spellings[]` | Changes of spelling alone. [Component change](#component-change) |
| `not_seen_now[]` | Components missing from a later list that may be incomplete. [Component change](#component-change) |
| `not_known_before[]` | Components missing from an earlier list that may be incomplete. [Component change](#component-change) |
| `findings_new[]` | Findings appearing for the first time in this comparison. [Finding details](#finding-details) |
| `findings_now_exploited[]` | Findings newly marked as exploited, apart from suspended acceptances. [Finding details](#finding-details) |
| `acceptances_suspended[]` | Findings whose acceptance stopped counting because of known exploitation. [Finding details](#finding-details) |
| `severity_raised[]` | Open findings rated higher now. [Raised severity](#raised-severity) |
| `acceptances_expired[]` | Findings whose acceptance expired between comparisons. [Finding details](#finding-details) |
| `acceptances_withdrawn[]` | Findings whose previous acceptance was removed. [Finding details](#finding-details) |
| `findings_accepted[]` | Previously open findings now accepted. [Finding details](#finding-details) |
| `same_collection` | Whether the reports compare the same collection after a rematch. |
| `findings_no_longer_in_data[]` | Findings missing from the new data with no proof of a fix. [Finding details](#finding-details) |
| `findings_resolved[]` | Findings confirmed gone. [Finding details](#finding-details) |
| `findings_unconfirmed[]` | Earlier findings that could not be checked again. [Finding details](#finding-details) |
| `findings_not_compared` | Open findings in the new scan without a comparable earlier check. |
| `findings_not_checked_now` | Number of earlier findings that could not be checked again. |
| `exploited_not_compared` | Whether the older scan lacked the list needed to compare exploitation marks. |

### Advisory date

| JSON field | Meaning |
| --- | --- |
| `source` | Source of the advisory. |
| `fetched_at` | When this dataset was fetched. |
| `stale` | Whether the dataset was stale when compared. |

### Counts by severity

| JSON field | Meaning |
| --- | --- |
| `critical` | Critical findings. |
| `high` | High findings. |
| `medium` | Medium findings. |
| `low` | Low findings. |
| `unknown` | Informational notices. |

### Version spelling

| JSON field | Meaning |
| --- | --- |
| `version` | Installed version. |
| `sites[]` | Site names for this entry. |

### Version comparison

| JSON field | Meaning |
| --- | --- |
| `op` | Comparison operator, empty without a filter. |
| `version` | Version to compare against. |
| `and` | Next comparison that must also hold, or null. [Version comparison](#version-comparison) |

### Work on a component

| JSON field | Meaning |
| --- | --- |
| `component_type` | Core, plugin, theme or Composer package. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `component` | Component name as shown in the work list. |
| `installed_version` | Installed version or multiple versions. |
| `action` | Update, Review or Remove. |
| `update` | Update advice including qualifications. Empty without a target. |
| `severity` | Severity rating, or unknown for an informational notice. |
| `known_exploited` | Whether any of them is known to be exploited. |
| `advisories` | Distinct open advisories shown for the component. |

### Update advice

| JSON field | Meaning |
| --- | --- |
| `version` | Suggested target, or the insufficient highest fix for none_known. |
| `instead_of` | Highest listed fix passed over for a later version. |
| `state` | How well the data supports the target (clean, unfixed, uncertain or none_known). |

### Related component

| JSON field | Meaning |
| --- | --- |
| `component_type` | Plugin or theme. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `entry_id` | Always null for this link to a plugin or theme. |

### Related advisory

| JSON field | Meaning |
| --- | --- |
| `component_type` | Composer package or the same WordPress component. |
| `slug` | Component slug, wordpress for core or vendor/package for Composer. |
| `composer_group` | Runtime or development for a Composer package. |
| `installed_version` | Installed version of the component. |
| `advisory_id` | Identifier assigned by the advisory source. |
| `severity` | Severity rating, or unknown for an informational notice. |
| `cvss` | CVSS base score when available. |
| `fixed_version` | Lowest listed fix above the installed version, if any. |
| `source` | Source of the advisory. |
| `reference` | Advisory link, or an empty string. |

### Exploited vulnerability

| JSON field | Meaning |
| --- | --- |
| `cve` | CVE number, if assigned. |
| `date_added` | Day the publisher added this CVE to the list. |
| `ransomware` | Whether the list reports use in ransomware campaigns. |

### Acceptance details

| JSON field | Meaning |
| --- | --- |
| `reason` | Why the finding was accepted, if supplied. |
| `expires` | Last day the acceptance counts, in UTC. |
| `accept_exploited` | Whether the acceptance explicitly covers known exploitation. |

### Raised severity

| JSON field | Meaning |
| --- | --- |
| `previous_severity` | Rating before the increase. |
| All fields of [Finding details](#finding-details) | In this same object |

<!-- END GENERATED -->
