---
title: "fleetrune-advisories"
description: "Fetch and inspect vulnerability and release data. See what the program sends."
weight: 50
---

# fleetrune-advisories

Downloads vulnerability and [release data](#release-data). It writes the
files that `fleetrune scan` reads offline with `--advisories`, `--exploited`
and `--releases`. It never reads a site. How to get the API key and what to do first:
[get vulnerability data](../../guides/vulnerability-data.md). The sources
[`osv-packagist`](../../guides/check-composer-packages.md) and
[`cisa-kev`](../../guides/known-exploited.md) each work without a key. So does
[`releases`](../../guides/find-updates.md).

<!-- BEGIN GENERATED: advisories-help -->

```text {class=flow}
fleetrune-advisories downloads public vulnerability and release data and writes it as files
that "fleetrune scan" reads offline.

It is the only FleetRune program that uses the network. It never reads
website files and sends a source only the request and, to Wordfence, the API
key.

Usage:
  fleetrune-advisories fetch   --source=NAME --out=FILE [--timeout=DURATION]
  fleetrune-advisories fetch   --source=NAME,NAME|all --out-dir=DIR
  fleetrune-advisories convert --source=NAME --in=FILE --out=FILE [--fetched-at=RFC3339]
  fleetrune-advisories inspect FILE [--max-age=7d] [--fail-if-stale]
  fleetrune-advisories --version | --help

Sources:
  wordfence      WordPress core, plugins and themes, from Wordfence
                 Intelligence. Needs a free API key.
  osv-packagist  Composer packages, from the GitHub Advisory Database and the
                 OpenSSF list of malicious packages, as exported by OSV. No key.
  cisa-kev       Which vulnerabilities are known to be exploited, from the
                 catalogue that CISA, a US government agency, publishes. No
                 key. Not a dataset of its own: scan --exploited marks findings
                 with it.

  releases       All public WordPress.org plugins and themes and core offers.
                 No key or site data. Fetch separately from all. No convert.
                 Schedule at most once a day. Allow several minutes. Progress
                 goes to stderr every 25 pages. Each directory needs at least
                 99% of its reported entries. After both downloads the fetcher
                 checks up to ten plugin pages and the first theme page again.

Commands:
  fetch     Download one or more sources and write a dataset for each. With
            --out-dir the files are DIR/wordfence.json and so on. When one
            source fails, its existing file stays as it was, the others are
            still written, and the exit code is that of the first failure.
            The Wordfence API key is read from the WORDFENCE_API_KEY
            environment variable only; it is never accepted as a flag, never
            printed, never written to a dataset and never sent to another
            source.
  convert   Make a dataset from a file you downloaded yourself, for air-gapped
            use: the Wordfence production feed (JSON), OSV's all.zip for
            Packagist, or CISA's known_exploited_vulnerabilities.json.
            Without --fetched-at, convert uses the file date (modification
            time, at most now). Copy with scp -p or rsync -t to keep it.
            The dataset stores the time only, so inspect cannot tell how
            it was set.
  inspect   Validate a dataset and print its source, timestamps, record counts
            by type and severity, and attribution. It is stale, as in
            "fleetrune scan", when it was fetched OR the feed was last updated
            more than --max-age ago (default 7d), or when either date is more
            than 24 hours in the future; inspect says which. A stale dataset
            is still valid: the exit code is 0, or 1 with --fail-if-stale.
            FILE may be a symbolic link to the dataset. A list from cisa-kev
            is stale when it was fetched more than --max-age ago or released
            more than 30 days ago. For releases, fetch and inspect show
            unique slugs, totals, coverage, duplicates and invalid rows.
            inspect also shows up to five reasons per directory for skipping
            rows. Age is from generated_at. A release file dated before
            2003-01-01 or more than 24 hours ahead is invalid.

Flags:
  --source=NAME        Source to use; for fetch also several, separated by
                       commas, or "all" (the three vulnerability sources).
  --out=FILE           Dataset to write. Written atomically with mode 0600;
                       an existing directory, symlink or device is refused.
  --out-dir=DIR        Directory for one dataset per source (fetch only). It
                       must exist.
  --in=FILE            File to convert (convert only). Must be a regular
                       file; a FIFO, device or symlink is refused.
  --fetched-at=RFC3339 Download time for convert, for example 2026-12-14T06:00:00Z.
                       Include the time zone. A future time is refused.
  --timeout=DURATION   Time per source, up to 1h. Default 30m for releases
                       across all pages, 5m for each other source. A value
                       you give applies to each source separately.
  --max-age=AGE        Staleness threshold for inspect (default 7d; e.g. 36h).
  --fail-if-stale      inspect ends with exit code 1 when the file is valid but
                       stale, so that a script need not read the Status line.

A download is limited in size: 1 GiB after decompression for wordfence, 64 MiB
for osv-packagist, which may unpack to 512 MiB, and 32 MiB for cisa-kev.
For releases the limit is 4 MiB per page and 512 MiB in total. The fetcher
waits 200 ms between pages. Over 10% invalid rows on one page stops the fetch.
Ctrl-C (or SIGTERM) stops cleanly. No partial dataset or temporary file is left behind.

Getting a Wordfence API key (free):
  Sign in at wordfence.com, open your account's Integrations section and
  create a Vulnerability Data Feed API key. The key is shown once. Use of the
  feed is subject to the Wordfence Intelligence Terms and Conditions; reports
  must carry the attribution stored in the dataset.

Examples: the first line (bash, zsh) waits for the key. Paste it and press
Enter. It is not shown and not in the shell history.
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
  mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
  fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
  unset WORDFENCE_API_KEY
  cd "$HOME/fleetrune"
  fleetrune-advisories inspect data/wordfence.json
  fleetrune scan /path/to/site --advisories=data/wordfence.json

A site managed with Composer, such as Bedrock, with both datasets:
  fleetrune scan /path/to/bedrock --include-composer \
    --advisories=data/wordfence.json --advisories=data/osv-packagist.json \
    --exploited=data/cisa-kev.json

One source, in a file of your choice:
  fleetrune-advisories fetch --source=wordfence --out=advisories.json

Air-gapped: download the feed on another machine, then:
  fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json

Exit codes:
  0  success, also when inspect says STALE
  1  inspect --fail-if-stale: the file is valid, but STALE
  2  invalid usage (also: no command), or an input/output path that cannot be used
  3  API key missing, malformed or rejected
  4  network or feed server error (including rate limiting), reading --in
     failed, writing to stdout failed, or interrupted
  5  invalid or oversized feed or dataset
  6  writing the dataset failed (full disk, I/O error); the previous one is kept
```

<!-- END GENERATED -->

## fetch

<!-- docs-check: skip (needs a real Wordfence API key and network access) -->
```sh
# Paste your key and press Enter. It is not shown and not in the history
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/data/wordfence.json" --timeout=15m
unset WORDFENCE_API_KEY
```

Several sources in one run, each into its own file in an existing directory:

<!-- docs-check: skip (needs a real Wordfence API key and network access) -->
```sh
fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
fleetrune-advisories fetch --source=osv-packagist,cisa-kev --out-dir="$HOME/fleetrune/data"
```

The files are `wordfence.json`, `osv-packagist.json` and `cisa-kev.json`. Every source is tried,
also after one has failed; a failed one keeps its old file. The exit code is then that of a
failure, and stderr names the source.

### Release data

`fetch --source=releases --out-dir=DIR` writes `DIR/releases.json`.
It is separate from `all`. There is no single upstream file for `convert`.
[Find updates](../../guides/find-updates.md) shows the workflow.

The file has format `fleetrune-releases`, version `1.0`, a UTC `generated_at`
and a `sources` array with `name`, `complete` and `records` for core, plugins
and themes. Fields can be in any order. Both `inspect` and the scanner
refuse `generated_at` before 2003-01-01 UTC or more than 24 hours ahead.
`core.latest` is the newest numbered offer. Two offers of
the same version count as one release. `core.branches` maps each reported major.minor to its
highest release. The `plugins` and `themes` objects use lower-case slugs as
keys. Their values have `latest`, `requires_wp`, `requires_php`, `tested`
and `last_updated`. A false requirement or tested version becomes null.
Both queries ask for the update time. Only dates like `2026-12-08 2:29pm GMT`
are kept, in UTC as `2026-12-08T14:29:00Z`. Missing or invalid dates become null.

Requests ask for 250 entries per page and set `request[browse]=updated`
to use the same order on every page. New updates can still move entries
to the front. After reading both directories the fetcher starts at page
one again in each. It stops at the first page without a usable update time
later than the start of the fetch, at the last page or after ten pages.
Theme rows lack `last_updated`, so the second pass reads only page one
for themes. It merges all valid rows from those pages, keeping the higher release.
Duplicate and invalid counts describe the first pass. The same row checks,
byte limits and timeout apply to both passes.

Each plugin and theme source records the following counts.
Older complete files may lack the `directory` object.

| Field | Meaning |
| --- | --- |
| `records` | Distinct lower-case slugs saved |
| `directory.results` | Largest `info.results` seen while following the reported page count |
| `directory.duplicates` | Repeated valid slugs. Keep the whole row with the higher [release](../matching.md#two-spellings-of-one-release), the first on a tie |
| `directory.invalid` | Rows skipped for an invalid slug or version |
| `invalid_reasons` | Optional list of up to five different reasons for skipping rows, in the order first seen. Only fixed descriptions of the row, slug or version are saved |
| `complete` | True when the saved and reported counts agree |

A malformed page, more than 10% invalid rows on any page or a count
outside 99% to 100% of either directory's reported total stops the fetch.
The previous file stays in place. For a smaller gap the file is written
with `complete` false for that directory. `fetch` and `inspect` show these
counts and the share saved, for example `83,409 of 83,524 (99.9%)`.
Only the exact counts decide acceptance. A gap that would round to 100%
reads `over 99.9%`. `inspect` gives the reasons when present.
`inspect --fail-if-stale` checks the generation time alone.

Schedule at most one fetch a day. Allow several minutes for hundreds of
pages. Every 25 pages the fetcher writes a line such as
`plugins: page 50 of 334` to stderr, also when redirected.
The fetcher waits 200 ms before each directory
request. The limits are 1,000 pages per directory, 4 MiB per reply,
512 MiB in total after decompression and 60 seconds per attempt. A temporary
failure gets at most two retries after one and two seconds. A longer
`Retry-After` on HTTP 429 or a server error takes precedence, in seconds
or as an HTTP date. Above one minute the fetch stops. The overall
`--timeout` covers core, both directories, waits, retries and the write.
The default for releases is 30 minutes.

### Network requests

| Source | Downloads | Sends |
| --- | --- | --- |
| `wordfence` | `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production` | your key |
| `osv-packagist` | `https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip` | no key |
| `releases` | Public core version check 1.7 and the plugin and theme query APIs 1.2 at WordPress.org | directory fields and paging only, no key |
| `cisa-kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, and when that fails CISA's copy on `raw.githubusercontent.com` | no key |

- For Wordfence it downloads the v3 **production** feed
  (`https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production`)
  with `Authorization: Bearer <key>`, `Accept` and `User-Agent` headers and
  nothing else: no site names, no inventory. The other sources get no
  `Authorization`. Release requests use
  `FleetRune-advisories/VERSION (+https://fleetrune.com)` as the user agent.
- HTTPS only, TLS 1.2 or newer, system certificate roots. Redirects to
  another host are refused. `HTTPS_PROXY`/`NO_PROXY` are honoured, and on
  Linux `SSL_CERT_FILE`/`SSL_CERT_DIR`
  ([environment variables](_index.md#environment-variables)).
- Each source gets its own timeout. The default is 30 minutes for
  `releases` and 5 minutes for each other source. An explicit `--timeout`
  (1s to 1h) applies afresh to each source in a comma-separated list or
  `--source=all`. The latter excludes releases. Allow 30 seconds to connect
  and up to 2 minutes for the response headers, within the attempt limit.

What it does with the answer:

- The Wordfence feed is streamed and converted on the fly; at most 1 GiB is
  accepted. OSV and CISA are read into memory, at most 64 MiB (512 MiB unpacked) and 32 MiB. The output is written to a temporary file next to `--out` with
  mode 0600, validated, then renamed into place, so a failed fetch leaves
  the previous dataset intact.
- The key comes only from `WORDFENCE_API_KEY`. A `--key` flag is rejected,
  and the key never appears in errors, output or the dataset.

There is deliberately no flag for the API key and no flag or variable to
change a source's URL (a configurable endpoint would be a way to send your key
elsewhere).

## convert

For a feed file you downloaded yourself, for example for
[air-gapped use](../../guides/vulnerability-data.md#air-gapped-use):

```sh
fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-advisories.json"
```

`--in` is the file as the source publishes it: the Wordfence v3 production feed, OSV's
`all.zip` (do not unpack it) or CISA's JSON catalogue, with `--source` to match. Use `--fetched-at=2026-12-15T00:50:42Z` to give the download time.
Use RFC 3339 with a time zone. A future time is refused. Otherwise
`convert` takes the modification time, at most now, and prints "(file date)".
The file keeps only `fetched_at`. `inspect` and scan reports explain the
default for every dataset because they cannot tell how the time was set.

## inspect

Use the long age limit only for the fixed sample dates.

```console
$ fleetrune-advisories inspect testdata/advisories/sample-advisories.json --max-age=3650d
File:          sample-advisories.json
Format:        fleetrune-advisories 1.0
Source:        wordfence
Feed updated:  2026-12-14T06:00:00Z
Fetched:       2026-12-15T00:00:00Z (age [...])
               convert without --fetched-at uses the modification time (file date).
Status:        current (fetched and feed updated within 3650 days)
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

For a Composer dataset it also says what is covered, and the list of known exploited
vulnerabilities has its own summary.

The age and status lines depend on when you run it. The `Status:` line applies
the same rule as `scan` ([staleness](../../guides/vulnerability-data.md#staleness)) and says
which part triggered: fetched too long ago, feed not updated for too long,
both, or a date more than 24 hours in the future. `--max-age` may come before
or after the file.

A stale dataset is still a valid one, so `inspect` prints `STALE` and exits 0. A
script that must stop on old data adds `--fail-if-stale`: then a valid but stale file ends with
exit code 1, and every other code means what it means without the flag.

```console
$ fleetrune-advisories inspect testdata/advisories/sample-advisories.json --max-age=1h --fail-if-stale > /dev/null; echo $?
1
```

A saved inventory says the same about the data that scan used: `advisories.stale`,
`composer_advisories.stale` and `known_exploited.stale` are `true` when that file was stale at
scan time ([inventory schema](../inventory-schema.md#fields)).

## Output and interrupts

`fetch` and `convert` print what they wrote to stdout
(`Wrote FILE: N records from M advisories ...`); progress and errors go to
stderr as `fleetrune-advisories: error: MESSAGE` with indented hints. Without
arguments the program prints its usage to stderr and exits 2.

Ctrl-C or SIGTERM during `fetch` or `convert` stops cleanly ("interrupted;
nothing was written", exit 4): the temporary file is removed and an existing
dataset is left as it was.

Exit codes: [fleetrune-advisories](../exit-codes.md#fleetrune-advisories). Every error message:
[troubleshooting](../../troubleshooting.md#fleetrune-advisories).
