---
title: "fleetrune-advisories"
description: "Fetch, convert and inspect advisory datasets: every flag, how the program connects, and what it sends."
weight: 50
---

# fleetrune-advisories

Downloads vulnerability data, which needs the network; the scanner has no network
code. It writes the dataset file that `fleetrune scan --advisories` reads, and never
reads a site. How to get the API key and what to do first:
[get vulnerability data](../../guides/vulnerability-data.md).

<!-- BEGIN GENERATED: advisories-help -->

```text
fleetrune-advisories downloads a vulnerability feed and writes a FleetRune
advisory dataset for offline matching with "fleetrune scan --advisories".

It uses the network; the scanner, fleetrune, cannot. It never reads
website files and sends the feed provider only the API key and the request.

Usage:
  fleetrune-advisories fetch   --source=wordfence --out=FILE [--timeout=5m]
  fleetrune-advisories convert --source=wordfence --in=FEED.json --out=FILE
  fleetrune-advisories inspect FILE [--max-age=7d]
  fleetrune-advisories --version | --help

Commands:
  fetch     Download the Wordfence Intelligence production feed and write the
            dataset. The API key is read from the WORDFENCE_API_KEY environment
            variable only; it is never accepted as a flag, never printed and
            never written to the dataset.
  convert   Normalize a Wordfence feed file you downloaded yourself, for
            air-gapped use. fetched_at is taken from the file's modification
            time, so staleness reflects when it was downloaded.
  inspect   Validate a dataset and print its source, timestamps, record counts
            by type and severity, and attribution. It is stale, as in
            "fleetrune scan", when it was fetched OR the feed was last updated
            more than --max-age ago (default 7d), or when either date is more
            than 24 hours in the future; inspect says which. A stale dataset
            is still valid: the exit code is 0. FILE may be a symbolic link to
            the dataset.

Flags:
  --source=wordfence   Feed to use (only "wordfence" in this version).
  --out=FILE           Dataset to write. Written atomically with mode 0600;
                       an existing directory, symlink or device is refused.
  --in=FILE            Feed file to convert (convert only). Must be a regular
                       file; a FIFO, device or symlink is refused.
  --timeout=DURATION   Overall download limit (fetch only; default 5m, max 1h).
  --max-age=AGE        Staleness threshold for inspect (default 7d; e.g. 36h).

The download is limited to 1 GiB after decompression. Ctrl-C (or SIGTERM)
stops cleanly: no partial dataset or temporary file is left behind.

Getting a Wordfence API key (free):
  Sign in at wordfence.com, open your account's Integrations section and
  create a Vulnerability Data Feed API key. The key is shown once. Use of the
  feed is subject to the Wordfence Intelligence Terms and Conditions; reports
  must carry the attribution stored in the dataset.

Examples:
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste the key, press Enter:
                          # not shown, not in the shell history
  fleetrune-advisories fetch --source=wordfence --out=advisories.json
  unset WORDFENCE_API_KEY
  fleetrune-advisories inspect advisories.json
  fleetrune scan ./wordpress --advisories=advisories.json

  # Air-gapped: download the feed on another machine, then
  fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json

Exit codes:
  0  success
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
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste the key, press Enter; not shown, not in history
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/advisories.json" --timeout=15m
unset WORDFENCE_API_KEY
```

What it does on the network:

- It downloads the v3 **production** feed
  (`https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production`)
  with `Authorization: Bearer <key>`, `Accept` and `User-Agent` headers and
  nothing else: no site names, no inventory.
- HTTPS only, TLS 1.2 or newer, system certificate roots. Redirects to
  another host are refused. `HTTPS_PROXY`/`NO_PROXY` are honoured, and on
  Linux `SSL_CERT_FILE`/`SSL_CERT_DIR`
  ([environment variables](_index.md#environment-variables)).
- Default overall timeout 5 minutes (`--timeout`, 1s to 1h); 30 s to
  connect, 2 minutes to the first response byte.

What it does with the answer:

- The download is streamed and converted on the fly; at most 1 GiB is
  accepted. The output is written to a temporary file next to `--out` with
  mode 0600, validated, then renamed into place, so a failed fetch leaves
  the previous dataset intact.
- The key comes only from `WORDFENCE_API_KEY`. A `--key` flag is rejected,
  and the key never appears in errors, output or the dataset.

There is deliberately no flag for the API key and no flag or variable to
change the feed URL (a configurable endpoint would be a way to send your key
elsewhere).

## convert

For a feed file you downloaded yourself, for example for
[air-gapped use](../../guides/vulnerability-data.md#air-gapped-use):

```sh
fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-advisories.json"
```

`--in` is a Wordfence v3 production feed file. Its modification time becomes
the dataset's `fetched_at`, never later than now.

## inspect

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

The age and status lines depend on when you run it. The `Status:` line applies
the same rule as `scan` ([staleness](../../guides/vulnerability-data.md#staleness)) and says
which part triggered: fetched too long ago, feed not updated for too long,
both, or a date more than 24 hours in the future. `--max-age` may come before
or after the file.

A stale dataset is still a valid one, so `inspect` prints `STALE` and exits 0. A
script that must stop on old data has to read the `Status:` line.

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
