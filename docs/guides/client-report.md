---
title: "Client maintenance report"
description: "Scan before and after the update window and send the client a list of what changed and which vulnerabilities went away."
weight: 30
---

# Client maintenance report

You get two Markdown files per client and month: a report of the site as it is
now, and a list of what was updated and which findings went away.

Scan before and after the update window, then diff. Both scans must use the
same label so `diff` can tell they are the same site, and both should use a
current dataset.

<!-- docs-check: skip (real site path and dataset) -->
```sh
site=/var/www/example.com
reports="$HOME/fleetrune/reports/example.com"; mkdir -p -m 700 "$HOME/fleetrune" "$reports"
ds="$HOME/fleetrune/advisories.json"

fleetrune scan "$site" --label=example.com --advisories="$ds" --format=json > "$reports/$(date +%F)-before.json"
# ... update plugins, themes and core ...
fleetrune scan "$site" --label=example.com --advisories="$ds" --format=json > "$reports/$(date +%F)-after.json"
fleetrune scan "$site" --label=example.com --advisories="$ds" --format=markdown > "$reports/$(date +%F)-report.md"
fleetrune fleet diff "$reports/$(date +%F)-before.json" "$reports/$(date +%F)-after.json" --format=markdown > "$reports/$(date +%F)-changes.md"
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
| plugin akismet | 5.2 | 5.3 |
| plugin contact-form-7 | 5.3.1 | 5.3.2 |
| theme storefront | 4.1.0 | 4.0.0 (downgrade) |

### Added

| Component | To |
| --- | --- |
| plugin redirection | 5.4.2 |

### Removed

| Component | From |
| --- | --- |
| plugin old-slider | 1.4.0 |

### Vulnerabilities

1 resolved, 1 new.

| Change | Severity | Component | Advisory | Title |
| --- | --- | --- | --- | --- |
| Resolved | Critical | plugin contact-form-7 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| New | Low | plugin redirection | [wf-redir-0001](<https://example.test/advisories/wf-redir-0001>) | Redirection \<= 5.4.2 - Missing Authorization |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
```

`diff` warns on stderr when the "before" inventory is newer than the
"after" one (arguments swapped) and when the two have different labels
(probably two different sites).

`diff` compares one site. For all sites at once, see
[compare two dates](scan-many-sites.md#compare-two-dates).

Before sending either file to a client:

- The Markdown scan report ends with the advisory source's attribution
  paragraph, and so do the text and Markdown `fleet` views that show
  findings. Keep it, and the links, also when you paste single findings into
  a ticket or email: the licence of the data allows copies only with its
  notice ([licence and attribution](vulnerability-data.md#licence-and-attribution)). JSON fleet
  output has an `attribution` field, and the CSV of `fleet findings` and
  `fleet diff` an `attribution` column.
- If you scan with [`--accepted`](accept-findings.md), the Markdown report has a
  section "Accepted vulnerabilities" with the reason for each finding, word for
  word. Clients read it, so write the reasons for them: what protects the site, and
  nothing internal. Give all three scans the same accepted file. Then `diff` also
  lists what was accepted since the last scan, and which acceptances expired.
- With [`--exploited`](known-exploited.md) the report marks findings that attackers are known to
  use. Tell the client that a finding without the mark can be dangerous too.
- Read it once for anything you would not show the client (internal plugin
  names, Composer packages); see [what to check first](../security/data-collection.md#reviewing-a-report-before-sharing-it).

FleetRune makes no PDF. Markdown is plain text: any Markdown editor or converter
can turn the two files into a PDF or a web page. Check that the attribution
paragraph and the links are still there.

Clients who want to know what the report means can read
[how to read a report](../start/read-a-report.md).
