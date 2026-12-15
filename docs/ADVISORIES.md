# Advisory data and vulnerability matching

How FleetRune gets vulnerability data, what it does with it, and where the
answers can be wrong.

- [Overview](#overview)
- [The dataset format](#the-dataset-format)
- [Fetching from Wordfence Intelligence](#fetching-from-wordfence-intelligence)
- [What is verified and what is assumed](#what-is-verified-and-what-is-assumed)
- [Licence and attribution](#licence-and-attribution)
- [Matching rules](#matching-rules)
- [Severity, confidence and undetermined](#severity-confidence-and-undetermined)
- [Staleness](#staleness)
- [False positives and false negatives](#false-positives-and-false-negatives)
- [Air-gapped use](#air-gapped-use)
- [Adding another source](#adding-another-source)

## Overview

```text
Wordfence feed ──fleetrune-advisories fetch──> advisories.json ──fleetrune scan --advisories──> findings
 (network, API key)                             (FleetRune format)        (offline)
```

- `fleetrune-advisories` is the only FleetRune program with network code.
  It downloads one feed and writes a normalized **dataset** file.
- `fleetrune scan --advisories=FILE` reads that file offline and matches it
  against the inventory. Without `--advisories`, no vulnerability check is
  done (`findings` is `null`, the advisories check is `skipped`).
- The dataset is plain JSON with a published schema
  (`fleetrune schema advisories`), so you can produce it from another source.

## The dataset format

Format `fleetrune-advisories`, version `1.0`. One JSON object; the reader
streams it and refuses files over 256 MiB or 500,000 records. Unknown
fields anywhere make it invalid.

An annotated record from `testdata/advisories/sample-advisories.json` (JSON
has no comments; the `//` lines are explanation):

```text
{
  "format": "fleetrune-advisories",      // constant
  "version": "1.0",                      // readers accept 1.x
  "source": "wordfence",                 // [a-z][a-z0-9_-]{0,63}; shown in reports
  "feed_updated_at": "2026-12-14T06:00:00Z",  // newest record change in the feed, or null
  "fetched_at": "2026-12-15T00:00:00Z",  // when it was downloaded; staleness uses both times
  "attribution": "Vulnerability data: Wordfence Intelligence. Copyright 2012-2026 Defiant Inc. ...",
                                         // up to 8,192 characters; copied into every report
  "records": [
    {
      "id": "00000000-0000-4000-8000-000000000001",  // source's advisory ID, printable ASCII, <= 200
      "type": "plugin",                  // core | plugin | theme
      "slug": "acme-forms",              // plugin/theme folder name; "wordpress" for core
      "title": "Acme Forms <= 2.3.1 - Unauthenticated Stored Cross-Site Scripting via form label",
                                         // <= 300 characters, no control characters
      "cve": "CVE-2026-90001",           // or null
      "cvss": 6.1,                       // 0-10 or null
      "severity": "medium",              // unknown (informational notice) | low | medium | high | critical
      "affected": [                      // 1 to 1,024 ranges; matched if the version is in any
        {"from": "", "from_inclusive": false,       // "" = open bound (any version)
         "to": "2.3.1", "to_inclusive": true}
      ],
      "fixed_versions": ["2.3.2"],       // every patched version, ascending, at most 1,024; [] if none
                                         // not used for matching; see "fixed in" below
      "reference": "https://www.wordfence.com/threat-intel/vulnerabilities/id/...?source=api-prod"
                                         // https URL or ""; the only link reports print
    }
  ]
}
```

Every record field is required (use `null` where allowed). Versions follow
the inventory version grammar: 1 to 64 characters of `[A-Za-z0-9.+_~-]` with
at least one digit. A range with both bounds empty covers every version.

Check a file with:

```console
$ fleetrune-advisories inspect testdata/advisories/sample-advisories.json
File:          sample-advisories.json
Format:        fleetrune-advisories 1.0
Source:        wordfence
Feed updated:  2026-12-14T06:00:00Z
Fetched:       2026-12-15T00:00:00Z (age 7h 16m)
Status:        current (fetched and feed updated within 7 days)
Records:       15 (10 with CVE, 14 with a fixed version)
By type:
  core           3
  plugin         9
  theme          3
By severity:
  critical       3
  high           3
  medium         6
  low            1
  informational  2 (no severity rating)
Attribution:
  Vulnerability data: Wordfence Intelligence. Copyright 2012-2026 Defiant Inc.
[...]
Valid:         yes
```

(The age and status lines depend on when you run it. `inspect` exits 0 for a
valid dataset, 2 when it cannot read the file and 5 when the file is invalid
or over limits. The `Status:` line applies the same rule as `scan` (see
[Staleness](#staleness)) and says which part triggered: fetched too long
ago, feed not updated for too long, both, or a date more than 24 hours in
the future. `--max-age=AGE` changes the threshold, default `7d`.)

A dataset written by an earlier 0.1 pre-release build (with `fixed_version`
instead of `fixed_versions`) is refused as invalid; recreate it with `fetch`
or `convert`.

## Fetching from Wordfence Intelligence

Wordfence Intelligence offers its vulnerability data feed free of charge
with an API key. To get one: sign in at wordfence.com, open your account's
**Integrations** section and create a **Vulnerability Data Feed** API key.
It is shown once.

<!-- docs-check: skip (needs a real Wordfence API key and network) -->
```sh
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste, Enter; not echoed, not in history
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/advisories.json"
unset WORDFENCE_API_KEY
```

Do not write the key into the command (`WORDFENCE_API_KEY=... command`): it
ends up in the shell history. For cron and systemd, keep it in an environment
file that only the fetch user can read (mode 0600); see
[RECIPES.md](RECIPES.md#nightly-scans-with-cron-or-a-systemd-timer).

To keep dated datasets, point a link at the current one: `--advisories` and
`inspect` follow a symbolic link (at most 8 in a chain), and the file it
leads to must be outside the scan directory. `fetch` and `convert` do not
write through a link, so write the dated file and then move the link:

<!-- docs-check: skip (needs a real Wordfence API key and network) -->
```sh
cd "$HOME/fleetrune"
fleetrune-advisories fetch --source=wordfence --out="advisories-$(date +%F).json" &&
  ln -sfn "advisories-$(date +%F).json" advisories.json
```

- It downloads the v3 **production** feed
  (`https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production`)
  with `Authorization: Bearer <key>`, `Accept` and `User-Agent` headers and
  nothing else: no site names, no inventory.
- HTTPS only, TLS 1.2 or newer, system certificate roots. Redirects to
  another host are refused. `HTTPS_PROXY`/`NO_PROXY` are honoured.
- Default overall timeout 5 minutes (`--timeout`, 1s to 1h); 30 s to
  connect, 2 minutes to the first response byte.
- The download is streamed and converted on the fly; at most 1 GiB is
  accepted. The output is written to a temporary file next to `--out` with
  mode 0600, validated, then renamed into place, so a failed fetch leaves
  the previous dataset intact.
- The key comes only from `WORDFENCE_API_KEY`. A `--key` flag is rejected,
  and the key never appears in errors, output or the dataset.

Exit codes: 0 written, 2 usage or `--out` problem, 3 key missing or
rejected, 4 network, timeout, rate limit or server error, 5 feed content
invalid or over limits. Messages for each: [TROUBLESHOOTING.md](TROUBLESHOOTING.md#fleetrune-advisories).

### Tested against the live feed

The fetcher is developed against a local stand-in server with fixtures in the
documented format, and the live API is never called by the test suite. On
15 December 2026 the project's owner fetched the real feed once, and the
result was checked:

- The dataset has 49,954 records (46,096 for plugins, 3,423 for themes, 435
  for WordPress core) and is 24 MB. 12,117 records list no fixed version.
- Six sites assembled from real WordPress, plugin and theme releases, and one
  generated site with 3,000 plugins and 500 themes, were scanned with it. An
  independent matcher written in PHP, using PHP's own `version_compare()`,
  agreed on all 11,044 findings.
- The scan of the generated site took about 0.65 s and 95 MiB of memory on an Apple M-series
  laptop.
- It showed three mistakes that are fixed now: a limit of 64 fixed versions
  per record cut three Jetpack records (they have up to 102 affected
  ranges), so an old Jetpack could be told a later fix than its own
  branch's; HTML entities such as `&amp;` were left in 32 titles; and the
  text report of a neglected site was unusably long.

What this does not show: it was one fetch of one day's feed, and the sites
were built from real releases, not taken from clients. Agreement between two
matchers says nothing about advisories that are missing or wrong in the feed.
If the feed's types or structure change, `fetch` fails with exit 5 ("the feed
content is not valid Wordfence feed JSON") rather than writing a wrong
dataset; a change in meaning (for example another slug convention) would not
be detected.

How often to fetch: daily is enough for most agencies. Wordfence may
limit how often you fetch ([terms](#licence-and-attribution)). FleetRune does not throttle repeated
fetches, so do not run it in a tight loop (the API answers HTTP 429).

## What is verified and what is assumed

From Wordfence's documentation "V3: Accessing and Consuming the Vulnerability
Data Feed" (read through the Internet Archive copy of 9 December 2026,
because wordfence.com answers scripted requests with a JavaScript
challenge) and the v2 page (archive copy of 13 July 2026), whose record
format is identical:

| Verified from documentation | |
| --- | --- |
| Endpoint | `GET .../api/intelligence/v3/vulnerabilities/production`, no parameters, complete feed per request |
| Authentication | `Authorization: Bearer <API key>` |
| Rate limiting | HTTP 429; no other status codes documented |
| Body | one JSON object keyed by advisory UUID; each value has `id`, `title`, `software[]`, `informational`, `description`, `references[]`, `cwe`, `cvss {vector, score, rating}` or null, `cve` or null, `cve_link`, `researchers[]`, `published`, `updated`, `copyrights` or null |
| `software[]` | `type` (core, plugin, theme), `name`, `slug`, `affected_versions` (object of ranges with `from_version`, `from_inclusive`, `to_version`, `to_inclusive`), `patched`, `patched_versions[]`, `remediation` |
| `"*"` bound | means any version (open bound); `"1.*"` is literal |
| Attribution | the notice in each record asks for a hyperlink to the record and Defiant's copyright and licence in any copy; MITRE's notice for CVE data |

| Not documented | What FleetRune does |
| --- | --- |
| Core slug | forced to `wordpress` for type `core` |
| Feed timestamp | none documented; `feed_updated_at` = newest `updated` (else `published`) of any record |
| Compression | gzip may be used; Go's HTTP client negotiates and decompresses |
| `Retry-After` on 429 | shown if present and sane |
| Size | over 100 MB uncompressed expected, the raw size was not recorded; capped at 1 GiB. The dataset made from it is 24 MB |
| Reference URL | the first reference on `www.wordfence.com` under `/threat-intel/vulnerabilities/`, `http` upgraded to `https`; others ignored |
| New fields | unknown fields are ignored; a documented field with a different JSON type makes the feed invalid |

Conversion rules (from `internal/feed/wordfence.go`):

- One dataset record per (advisory, software type, slug). The same software
  listed twice in one advisory is merged.
- A software entry is **skipped** (counted in the "software entries skipped"
  message) when its type is not core/plugin/theme, its slug is outside the
  identifier grammar, any version bound is outside the version grammar (one
  bad range drops the whole entry rather than under-reporting), it has no
  ranges, or the advisory ID is not printable ASCII.
- `fixed_versions` keeps **every** valid entry of `patched_versions` when
  `patched` is true, sorted with PHP's ordering, duplicates removed
  (software with several maintained branches, such as WordPress core and
  Jetpack, lists one fix per branch). The limit is 1,024 per record, ten
  times the most seen in the real feed. Should a record exceed it, the lowest
  are left out and `fetch` and `convert` say so on stderr.
- HTML entities in titles are decoded once (`&amp;` becomes `&`), then
  control and formatting characters are removed and the title is cut to 300
  characters.
- Severity: from `cvss.rating`; without a usable rating, from the CVSS v3
  score (9.0+ critical, 7.0+ high, 4.0+ medium, above 0 low); otherwise
  `unknown`. Rating `None` gives `unknown`.
- Advisories marked `informational` are **kept**, not filtered. In the
  sample feed one appears as severity `unknown` with CVSS 0. Reports call
  these "informational notices": they are listed last and are not counted
  as vulnerabilities.

## Licence and attribution

This section is a summary in our own words, not legal advice. What counts is
the text of the
[Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/)
(last updated 26 January 2026 when this was written; read through the
Internet Archive copy of 1 December 2026) and the general
[Wordfence Terms of Service](https://www.wordfence.com/terms-of-service/)
they are part of. Read both. Your obligations under them are yours, not
FleetRune's. FleetRune is not affiliated with Defiant or Wordfence.

FleetRune's own licence, Apache-2.0, covers the program. It does not cover
the vulnerability data, which FleetRune does not contain.

**What you may do with the data.** It is provided free of charge. Defiant
grants a perpetual, worldwide, irrevocable, non-exclusive licence to
reproduce it, make derivative works, display it publicly, sublicense it and
distribute it. The Wordfence Intelligence terms contain no ban on commercial
use, such as a report you charge a client for.

**What every copy must keep.** A copy is allowed only if it carries:

- Defiant's copyright designation and the licence text;
- the licence of any licensor Defiant discloses: for CVE data, MITRE.

The notice in the feed itself also asks for a hyperlink to the vulnerability
record. So when you paste findings into a ticket, an email or a client
report, paste the attribution paragraph and the links with them.

FleetRune takes the notice from the feed's `copyrights` fields (Defiant
first, then others), stores it in the dataset's `attribution` field and puts
it in everything that shows advisory content:

| Output | Attribution | Advisory links |
| --- | --- | --- |
| `scan`, text and Markdown | paragraph at the end, whenever a dataset was used | per finding |
| `scan --format=json` | `advisories.attribution` | `findings[].reference` |
| `fleet findings`, `diff`, `summary`, `find`, text and Markdown | paragraph at the end when findings are shown or counted, each distinct text once | Markdown: `findings` and `diff` |
| the same, `--format=json` | `attribution` array | `reference` of each finding |
| `fleet findings` and `diff`, `--format=csv` | last column, `attribution`: the full text on the first row it covers, empty on the others; also on stderr | `findings`: `reference` column |
| `fleet summary` and `find`, `--format=csv` | stderr only: these files hold counts, no advisory titles, CVE numbers or links | none |

If you sort, filter or split a findings CSV, make sure the row with the
attribution, or its text, stays with each copy. `fleet components` shows no
advisory data. For anything you build yourself from the JSON:

```console
$ jq -r .advisories.attribution testdata/inventories/acme-shop.json
Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).
```

(The sample inventories carry a placeholder; a real dataset carries the full
Defiant and MITRE text. A text too long for the format, 8,192
characters, makes the dataset invalid; it is never shortened.)

**The API key is yours alone.** It belongs to one wordfence.com account. You
agree to keep it confidential, not to share, transfer, sell or sublicense
it, to answer for everything done with it, and to tell Wordfence immediately
if you think it was compromised. The licence to pass on copies is for the
data, not for the key. A setup that respects this:

- Fetch once, on one machine your agency controls, and copy the **dataset**
  to the machines that scan. Scanning never needs the key.
- Never put the key on a client's server, in a container image, or in a
  repository or CI system that a client or another company administers.
- Do not give clients your key and do not ask them for theirs. A client who
  wants to fetch the feed gets a free key of their own.

**It can change.** Wordfence may revoke a key at any time and for any
reason, set rate limits or quotas, and change the terms; using the service
after notice of a change counts as accepting it. If your key stops working,
`fetch` exits 3 and the existing dataset stays as it was. Scans with it keep
working offline, but they know nothing newer: after 7 days
(`--max-advisory-age`) every scan warns that the dataset is stale, the report
says so, and `advisories.stale` is `true` ([Staleness](#staleness)).

## Matching rules

For each record, every installed component with the same **type** and
**slug** is checked:

| Component | Slug used |
| --- | --- |
| WordPress core | `wordpress` |
| Plugin in a folder | the folder name (`woocommerce` for `plugins/woocommerce/woocommerce.php`) |
| Single-file plugin | file name without `.php` (`hello` for `plugins/hello.php`). One alias is built in: `plugins/hello.php` is also matched against `hello-dolly`, the name WordPress.org and the feed use for it |
| Must-use plugin | file name without `.php`; matched like any plugin |
| Must-use plugin in a subfolder (`mu-plugins/folder/file.php`, with a `Plugin Name` header) | the folder name |
| Theme | the folder name |
| Grouped theme (`themes/group/theme/style.css`) | the theme's own folder name (`theme`), as WordPress registers it; findings keep the slug `group/theme` |

A plugin folder with several entry files (several files with a
`Plugin Name` header) is matched once per entry file.

Slugs are compared without regard to ASCII letter case: a folder named
`Akismet` matches advisories for `akismet`, and the finding keeps the
installed name.

The installed version is compared with each range using a port of PHP's
`version_compare()`, the function WordPress itself uses, verified against a
table generated with PHP 8.4 (`TestCompareVersionsPHPTable`). A version is
affected if it is in **any** range:

- `from` empty means no lower bound; `to` empty means no upper bound.
- `from_inclusive`/`to_inclusive` decide `>=`/`>` and `<=`/`<`.

PHP's rules, which can surprise:

| Comparison | Result |
| --- | --- |
| `5.2` vs `5.10` | `5.2` is older (numeric, not string) |
| `6.7` vs `6.7.1` | `6.7` is older |
| `1.0` vs `1.0.0` | `1.0` is **older** |
| `1.0-beta` vs `1.0` | `1.0-beta` is older (dev < alpha < beta < RC < release < pl) |
| `1.0.0-rc.1` vs `1.0.0` | `1.0.0-rc.1` is older |

`fixed_versions` is never used to decide whether something is affected.
A finding's `fixed_version` ("fixed in" in reports) is the **lowest** entry
of `fixed_versions` that is above the installed version: WordPress 5.8 with
fixes listed for 4.7.22, 5.8.3 and 5.9 shows "fixed in 5.8.3", the update on
its own branch. When no listed fix is above the installed version (the
ranges and the fix list disagree), it is `null`.

Some records give one wide affected range and a fix for each branch: affected
up to 6.4.1, fixed in 6.3.3 and 6.4.2. Then 6.3.3 lies inside the affected
range itself, and the record does not say which version starts a new branch.
FleetRune still shows the lowest fix above the installed version, but marks
it: `fixed in 6.3.3 (branch fix; newer branches have their own, see the
advisory)` in text and Markdown, `fixed_version_branch_dependent: true` in
JSON. The mark means: 6.3.3 fixes the 6.3 branch only; if you move to 6.4,
read the advisory for that branch's fix.

## Severity, confidence and undetermined

**Severity** comes from the record (see conversion above). Findings with
severity `unknown` are **informational notices**: shown last, labelled as
such, left out of the vulnerability counts and headline, and never counted
for `--fail-on`; `fleet findings --min-severity` shows them only at
`informational`.

**Confidence** per finding:

| Value | When | Meaning |
| --- | --- | --- |
| `slug_and_version` | default | slug and type equal, version in range |
| `low` | plugin whose `Update URI` header points away from WordPress.org (`origin_hint: custom_update_source`) | probably a premium or custom plugin that may only share the slug with the one in the advisory |

**Undetermined.** A component that has advisories but whose version is
unknown (`null`) cannot be ruled in or out. It is listed in
`advisories.undetermined` and the advisories check is `partial
undetermined` (exit 1). Core is always listed when its version is unknown,
advisories or not. When the plugin or theme list is `null` (directory
unreadable), the check is also `partial undetermined`, with nothing to list.

```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --format=json 2>/dev/null | jq -c '.advisories.undetermined'
[{"component_type":"plugin","slug":"cache-control","entry_id":"cache-control.php"}]
```

Unknown is never treated as "not affected".

## What to update: the action table

Text and Markdown reports start the vulnerability section with one row per
component, the worst first: installed version, findings by severity, how many
of them have no fix, and "Update to". That version is the highest
`fixed_version` among the component's findings (PHP ordering), so it clears
every finding that has a fix. While matching, FleetRune checks that it lies
outside the affected ranges of all those findings. When it does not, or the
check would need too much memory, the table says "at least": a later version
may be needed. This happens with WordPress core, where each branch has its own fixes:
a site on 5.8 can have one finding fixed only in 6.8 and others that still
cover 6.8.0. Update to the newest release of a branch and scan again.

The table is made for the report and is not in the JSON, which holds
`fixed_version` for every finding.

## Findings without a fix

About a quarter of the records in the feed list no fixed version. The
headline counts them: "283 possible known vulnerabilities in 11 components:
[...] (2 without a fix)". `fleet summary` does the same for the fleet
(`findings_without_fix` in JSON and CSV).

One of them concerns every site. **CVE-2017-14990** (medium, "Cleartext
Storage of wp_signups.activation_key") covers all known WordPress versions
and has no fix, so with Wordfence data:

- no site is ever without findings, also a fully updated one;
- `--fail-on=medium` and `--fail-on=low` always exit 5. Use
  `--fail-on=high` as a gate.

FleetRune does not hide such findings and has no ignore list. A file of
accepted vulnerabilities is planned; see [ROADMAP.md](ROADMAP.md#planned).

## Staleness

`--max-advisory-age` (default `7d`; whole days like `7d`, or a Go duration
like `36h` or `90m`; at most 3,650 days) is compared with two ages at scan
time. The dataset is stale when **either** is older:

- `fetched_at`: you have not fetched for too long;
- `feed_updated_at`: the newest change in the feed is too old, although you
  fetched recently (the source may have stopped updating, or a stale mirror
  was used). A `null` `feed_updated_at` only uses `fetched_at`.

Then:

- findings are still produced;
- the advisories check is `stale stale_dataset`, `advisories.stale` is
  `true`, and stderr and the report warn, naming which age triggered;
- the inventory status stays `complete` if nothing else is wrong (stale is
  not partial), and the exit code is 0 or 5 as usual.

If the check is also partial (undetermined), the check becomes `partial
multiple`, but the staleness is not lost: `advisories.stale` stays `true`
and the warning is still printed.

**Dates in the future.** When `fetched_at` or `feed_updated_at` is more than
24 hours after the scan, the dataset counts as stale too: its real age cannot
be known, and a dataset dated 2030 would otherwise never be flagged. Check
the clock of both machines, or recreate the dataset. Up to 24 hours is
treated as a clock difference: the report says "after this scan's time:
check the clocks" and the dataset is not stale.

The bundled sample dataset has a fixed `fetched_at` of 2026-12-15 00:00 UTC,
so it is stale from late December 2026 on; `--max-advisory-age=3650d` accepts
it.

New advisories reach saved inventories only by re-scanning with a fresh
dataset: `fleet findings` reads the findings stored at scan time.

## False positives and false negatives

FleetRune reports **possible** known vulnerabilities: name and version
match an advisory. That is useful and also wrong in predictable ways.

False positives (reported, not actually vulnerable):

- **Premium or custom plugin sharing a slug.** A paid plugin installed as
  `plugins/forms/` matches advisories for the WordPress.org plugin `forms`.
  If its header has an `Update URI` pointing elsewhere, confidence is `low`;
  if not, nothing distinguishes them.
- **Backported fixes.** A host or vendor patches 5.3.1 in place without
  changing the version header. FleetRune reads the header.
- **Edited version headers** in forks.
- **Inactive plugins.** Activation is in the database, which is never read.
  An inactive vulnerable plugin is still reported (and is still a risk if
  its files are reachable over the web).
- **Branch fixes** are handled: with fixes in 1.2.4 and 2.0.1, an
  installed 2.0.0 shows "fixed in 2.0.1" and 1.2.0 shows 1.2.4.

False negatives (vulnerable, not reported):

- **Renamed plugin folder.** `plugins/woocommerce-old/` is not
  `woocommerce`. Every report says so under "Not covered by this report".
- **Plugins deeper than the scan patterns**, symlinked plugins, unreadable
  or oddly named entries: not in the inventory; the check is `partial` so
  you can tell something is missing.
- **Not in the feed.** Many premium plugins and most custom code have no
  advisories anywhere.
- **Published after the fetch**, or the dataset is old.
- **Skipped feed entries** (version bounds outside the grammar); the fetch
  message counts them.
- **Lying metadata.** A header that claims a fixed version.
- **Composer packages** are listed but not checked in 0.1.
- **Informational notices** (unknown severity) do not trigger `--fail-on`.

## Air-gapped use

Download the feed on a machine of yours with network access, carry the file
(never the key) over, convert it offline:

<!-- docs-check: skip (needs a real Wordfence API key and network) -->
```sh
read -rs WORDFENCE_API_KEY   # paste the key, press Enter
printf 'header = "Authorization: Bearer %s"\n' "$WORDFENCE_API_KEY" |
  curl --fail --silent --show-error --config - \
  -o wordfence-feed.json https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production
unset WORDFENCE_API_KEY
```

(`--config -` passes the key on standard input; in a `-H` argument it would
be visible in the process list.)

Then, on the offline machine (here with the sample feed):

```console
$ fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-converted.json"
Wrote fleetrune-converted.json: 15 records from 15 advisories (3 software entries skipped: unsupported type, slug or version)
Source: wordfence, feed updated 2026-12-14T06:00:00Z, fetched 2026-12-15T00:50:42Z
Reports produced from this dataset carry the attribution stored in it.
```

`fetched_at` is taken from the feed file's modification time, so keep it
when copying (`cp -p`, `rsync -t`) or staleness will be measured from the
copy. The `curl` line above was not run by the authors; the live test used
`fetch`.

## Adding another source

Two options:

1. **Produce the dataset format yourself.** Any program that writes JSON
   matching `fleetrune schema advisories` works; `fleetrune-advisories
   inspect` validates it and `fleetrune scan --advisories` uses it. Put your
   source's name in `source` and its licence text in `attribution`. Keep
   `fetched_at` honest; staleness depends on it.
2. **Add a converter to `fleetrune-advisories`** (contributions welcome):
   a new file in `internal/feed/` that streams the source into
   `model.AdvisoryDataset`, a `--source` value in
   `cmd/fleetrune-advisories`, fixtures and fuzz tests like
   `FuzzConvertWordfence`, and a verified/assumed section like the one
   above. Network code stays in the fetcher; the scanner must not change.
   See [ARCHITECTURE.md](ARCHITECTURE.md) and [CONTRIBUTING.md](../CONTRIBUTING.md).

Composer advisories via OSV are planned ([ROADMAP.md](ROADMAP.md)).
