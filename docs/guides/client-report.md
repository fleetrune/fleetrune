---
title: "Client maintenance report"
description: "Compare the site before and after the updates, and send the client a list of what changed and which vulnerabilities went away."
weight: 90
---

# Client maintenance report

## One directory for all clients

[Give sites a client ID](scan-many-sites.md#group-sites-by-client)
in `sites.txt` or `hosting.txt`. For a single scan use `--client`.
Keep the inventories together. Try it with two clients and three site labels.
Use the long age limit only for these fixed sample dates.

```sh
work=$(mktemp -d)
mkdir -m 700 "$work/scans"
fleetrune scan testdata/sites/bedrock --label=shop --client=north --format=json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d > "$work/scans/shop.json"
fleetrune scan testdata/sites/standard --label=news --client=north --format=json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d > "$work/scans/news.json"
fleetrune scan testdata/sites/standard --label=gallery --client=south --format=json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d > "$work/scans/gallery.json"
fleetrune report "$work/scans" --audience=client --client=north --client-name="North team"
```

Only `shop` and `news` appear. Look for `acme-premium` under `news`.
The two scans of `standard` exit 1 because one plugin has no version.
`--client` matches the stored client ID exactly. `--client-name` sets
the display name in the heading only.

When a scan fails, include the [list used for the run](scan-many-sites.md#if-a-site-has-no-inventory).
For example, add a site for a client with no inventory.

```sh
printf 'rose\tmissing\t--client=florist --copy-failed\n' > "$work/sites.txt"
```

<!-- docs-check: exit 1 (the site was not scanned) -->
```sh
fleetrune report "$work/scans" --sites="$work/sites.txt" --audience=client --client=florist
```

The report says “rose: not scanned”. The hint for checking the list
goes to stderr. With `--out-dir` this client gets a file too. For a
monthly comparison give the later list.

To save one file per client ID on Linux or macOS, use `--out-dir`
in place of `--client` and `--client-name`.

```sh
fleetrune report "$work/scans" --audience=client --out-dir="$work/reports"
ls "$work/reports"
```

This writes `0001-north.md` and `0002-south.md`. Numbers follow the
client IDs in byte order and can change when the list changes. Check the
heading and every site before sending a file. Anyone who can edit an
inventory can change its client ID.

To put a display name in each heading, use `--client-names=FILE` with
`--out-dir`. Give one `id<TAB>Display Name` per line. Use a real tab and
the exact client ID from the inventory. Try it with the same scans.

```sh
printf 'north\tNorth team\nsouth\tSouth team\n' > "$work/names.tsv"
fleetrune report "$work/scans" --audience=client --out-dir="$work/named" \
  --client-names="$work/names.tsv"
grep -Fx '# Website maintenance report for North team' "$work/named/0001-north.md"
grep -Fx '# Website maintenance report for South team' "$work/named/0002-south.md"
```

The IDs still select the sites and supply the file names. An ID missing
from the file stays in the heading. The same option works with
`fleet diff` and `fleet updates` for clients.

Use a private UTF-8 file outside the sites, up to 1 MiB and 5,000 lines.
Give each ID once and use 1 to 100 printable characters for the display name.
Spaces instead of a tab on line 2 give
`--client-names: line 2: expected a client ID, a tab and a display name`.
A bad line stops the command before it writes any reports (exit 2).

Give a new or empty directory outside all sites. Keep its parent private.
Each file is written separately. If the run fails, check for missing
reports and try again with a new directory. Sites without a client ID are
skipped with a warning. A run with no IDs fails. With neither option
the command refuses mixed groups, including a named group mixed with
unnamed sites. A directory of untagged sites still works as one group.

## One monthly report

Compare two saved scans with `--audience=client`. You get one
Markdown report with a section for each site. Try the sample files.

```sh
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json \
  --audience=client --client-name="Gallery" --agency-name="Web team" > "$HOME/gallery.md"
```

The report shows which versions changed, one fixed finding and all three
open findings. It gives the dates of both scans and their vulnerability
lists. The lists changed too. A finding that disappears from a list on
unchanged software is no proof of a fix. Neither is a finding the later
scan could not check. Both stay apart from fixes.

Give each site the same unique label both times. With client IDs,
select one or save all the reports. Each month is split by client
before the sites are paired. If a site changes hands, neither client
gets the other client's scan.

<!-- docs-check: skip (two monthly fleet directories) -->
```sh
fleetrune fleet diff november december --audience=client --client=north > north.md
fleetrune fleet diff november december --audience=client --out-dir=monthly
```

Without client IDs in the inventories, keep just that client's sites
in the two directories.

<!-- docs-check: skip (two monthly directories for one client) -->
```sh
fleetrune fleet diff november december --audience=client --client-name="Gallery" > monthly.md
```

`--client-name` sets the display name. `--agency-name` adds your agency
to the heading. Both are optional. Neither selects sites. Check the
directories before sharing the file. The report names sites with only
one scan. It cannot say what changed there.

Use [release data](find-updates.md) in the later scan to include available
updates. Use [an accepted file](accept-findings.md) to include decisions,
reasons and last days. The monthly report shows what was accepted at the
time of the later check. To see the accepted findings for one site as of
today, use the saved inventory alone.

```sh
fleetrune report testdata/inventories/gallery-after.json --audience=client
```

Read the summary first. It gives the status, counts and oldest date
of the current data. A monthly comparison counts confirmed fixes and
upgrades. A single scan cannot show either. Open findings exclude
accepted findings and informational notices. Without a release list the
number of available updates is unknown.

With [saved coverage](premium-and-custom-plugins.md), the report counts
plugins and themes with no record in the vulnerability list. It leaves
out their names. The client report leaves out the WP-CLI list date,
age and warnings. Review those in the ordinary report before relying
on an activation state.

The report gives dates for the vulnerability data. Only the required
attribution names the sources. A finding title links to the original
notice when an address is available. If it contains a source ID, the
Markdown puts the link definition under “Sources and licences”.
Keep that section when copying a finding.
Use the ordinary report for source names and advisory IDs. When the report says the
match is uncertain, check the installed software and its publisher
before recommending a fix.

Items to check by hand get a count. Items already checked by hand
get a separate count for each last day, with undated reviews together.
A component report names the plugin or theme scope. It leaves out core
and site updates and says when the name used for matching was a guess.
Only the team with
access to the site can compare the installed version with those
advisories. Use the ordinary report for the IDs and version ranges.
Each file ends with one copy of each required
[source notice](vulnerability-data.md#licence-and-attribution).
An old vulnerability list carries a warning. If you checked a saved scan
again with new data, the report gives both dates. That comparison alone
cannot show a fix on the site.

## Separate reports

Without `--audience=client`, make a report of the site and a list of changes
as two Markdown files.

You need a saved [inventory](../reference/glossary.md#inventory) from before the updates and one from
after them. If you [scan your sites](scan-many-sites.md) regularly, you have both already: pick two
dates. Here for one month:

<!-- docs-check: skip (your own results) -->
```sh
cd "$HOME/fleetrune"
mkdir -p -m 700 reports
before=inventories/2026-11-30/example.com.json
after=inventories/2026-12-31/example.com.json

fleetrune report "$after" --format=markdown > reports/example.com-report.md
fleetrune fleet diff "$before" "$after" --format=markdown > reports/example.com-changes.md
```

[`fleetrune report`](../reference/cli/report.md) shows a saved result as the report that the scan would have printed. It does not
scan again, so it says what was true on that day.

Without saved results, scan the site yourself before and after the update window, with the same
`--label` both times and current [data](vulnerability-data.md). `diff` needs the label to know that it
is the same site:

<!-- docs-check: skip (real site path and data) -->
```sh
fleetrune scan /var/www/example.com --label=example.com --format=json \
  --advisories="$HOME/fleetrune/data/wordfence.json" > "$HOME/fleetrune/before.json"
```

With the sample inventories (a month apart, so the advisory data differs
too, and the diff says so):

```console
$ fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json --format=markdown
## Maintenance changes: gallery

Compared scans from 2026-11-15 10:00 UTC and 2026-12-15 10:00 UTC.

> The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.

### Updated

| Component | From | To |
| --- | --- | --- |
| WordPress core | 6.6.2 | 6.7.1 |
| akismet (plugin) | 5.2 | 5.3 |
| contact-form-7 (plugin) | 5.3.1 | 5.3.2 |
| storefront (theme) | 4.1.0 | 4.0.0 (downgrade) |

### Added

| Component | To |
| --- | --- |
| redirection (plugin) | 5.4.2 |

### Removed

| Component | From |
| --- | --- |
| old-slider (plugin) | 1.4.0 |

### Vulnerabilities

1 resolved, 1 new.

| Change | Severity | Component | Advisory | Title |
| --- | --- | --- | --- | --- |
| Resolved | Critical | contact-form-7 (plugin) | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| New | Low | redirection (plugin) | [wf-redir-0001](<https://example.test/advisories/wf-redir-0001>) | Redirection \<= 5.4.2 - Missing Authorization |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
```

`diff` warns on stderr when the "before" inventory is newer than the
"after" one (arguments swapped) and when the two have different labels
(probably two different sites).

For all sites at once, give `diff` two directories:
[see what is new](scan-many-sites.md#see-what-is-new).

## Before sending a report

Check these points for each client.

- The Markdown scan report ends with the advisory source's attribution
  paragraph, and so do the text and Markdown `fleet` views that show
  findings. Keep it, and the links, also when you paste single findings into
  a ticket or email: the licence of the data allows copies only with its
  notice ([licence and attribution](vulnerability-data.md#licence-and-attribution)). JSON fleet
  output has an `attribution` field, and the CSV of `fleet findings` and
  `fleet diff` an `attribution` column.
- If you scan with [`--accepted`](accept-findings.md), the Markdown report has a
  section "Accepted findings" with the reason for each finding, word for
  word. Clients read it, so write the reasons for them: what protects the site, and
  nothing internal. Give both scans the same accepted file. Then `diff` also
  lists what was accepted since the last scan, and which acceptances expired.
- With [`--exploited`](known-exploited.md) the report marks findings that attackers are known to
  use. Tell the client that a finding without the mark can be dangerous too.
- Read it once for anything you would not show the client (internal plugin
  names, Composer packages); see [what to check first](../security/data-collection.md#reviewing-a-report-before-sharing-it).

FleetRune makes no PDF. Markdown is plain text: any Markdown editor or converter
can turn the report into a PDF or a web page. Check that the attribution
paragraph and the links are still there.

## Still to update

If the later scan used [release data](find-updates.md), list the updates
still available. `fleet updates --audience=client` takes the same
`--client` and `--out-dir` options. For one file, give just that site.

<!-- docs-check: skip (uses the saved report and directory above) -->
```sh
fleetrune fleet updates "$after" --format=markdown --audience=client > reports/example.com-updates.md
```

Add `--all` for every entry. Check with the publisher when a version is
missing from the public directory or the scan could not compare it.
The list uses the releases known at scan time.

## Next

- [Work with an AI assistant](ai-assistant.md): a first draft in words for the client, checked against the data.
- [How to read a report](../start/read-a-report.md), for clients who want to know what it means.
- [Export data](export-data.md) for a spreadsheet or your own template.
