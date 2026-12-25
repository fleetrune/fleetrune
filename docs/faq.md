---
title: "FAQ"
description: "Short answers about what FleetRune does, how to read its results, how to run it, and where your data goes."
weight: 50
---

# FAQ

Short answers, with links to the details.

## What it is

### Is this a replacement for Wordfence, WPScan or a web application firewall?

No. FleetRune is an offline inventory tool with a version check against
known advisories, for many sites at once.

| | FleetRune | Wordfence plugin | WPScan CLI | WAF |
| --- | --- | --- | --- | --- |
| Runs inside WordPress | no | yes | no | in front of it |
| Blocks attacks | no | yes | no | yes |
| Malware / file-change scanning | no | yes | no | no |
| Probes the site over HTTP | no | no | yes | no |
| Needs network at scan time | no | yes | yes | yes |
| Reads files offline, read-only, many sites | yes | no | no | no |
| Output for scripts (JSON, CSV), fleet views | yes | no | JSON | no |

Use it to answer "what is installed where, and which of it has known
advisories", alongside whatever protects the sites themselves. It uses
Wordfence Intelligence's data but is not affiliated with Wordfence.

### How does it compare with Patchstack or an agency dashboard?

They are another kind of tool. Each of them normally works through a plugin on every site, which connects the
site to a dashboard:

- **Patchstack** is an online security service with a vulnerability database of its own. Its plugin
  on the site reports what is installed, and it can add protection rules against some known
  vulnerabilities.
- **ManageWP** and **WP Umbrella** are online services for looking after many sites: the dashboard is
  on the provider's servers, a plugin on each site connects to it, and they are used for updates,
  backups and monitoring.
- **MainWP** is a dashboard that you host yourself: a plugin on a WordPress site of your own, and a
  child plugin on each site that it manages.

Several of them can also warn about plugins with known vulnerabilities; what each checks, and with
which data, is in its own documentation.

FleetRune installs nothing on a site and connects to nothing. It reads the files of a site, or of a
copy, without a network, and writes its results to files that stay with you. It cannot update, back
up or protect a site. So it is not a replacement for any of them. It can be a check that does not
depend on a plugin running inside the site, or the check for sites where you cannot or do not want to
install one.

### Does it phone home?

No. The scanner `fleetrune` contains no network code at all: no
telemetry, no update check, no DNS lookups. This is checked by tests and
`make guard`, and you can verify it with `go list -deps`, `go tool nm`,
`strace` or a container with `--network=none`
([how](security/isolation.md#checking-it-yourself)). The second program,
`fleetrune-advisories fetch`, connects to
Wordfence, sending the API key, and to the public files of OSV and CISA if you ask for
those sources. It sends nothing about your sites. A third program on `next`, for
[FleetRune Cloud](#is-there-a-hosted-version-or-dashboard), sends only what you have approved.

### Does it work without the advisory dataset?

Yes. Without `--advisories` you get the full inventory (core, plugins,
must-use plugins, themes, optionally Composer) and no vulnerability check:
`findings` is `null` and the advisories check is `skipped no_dataset`.
`fleet find` still works on versions, which is often enough to answer "who
runs plugin X below version Y".

### Does it tell me which plugins need updating?

Yes. With `--releases`, a scan compares installed versions with a local
copy of the public directory. `fleet updates` lists the sites behind,
even for plugins with no known vulnerabilities. FleetRune installs
nothing. See [Find updates](guides/find-updates.md).

### Does it need WordPress, PHP, WP-CLI or database access?

No. It reads a handful of files as bytes. It never runs PHP, never loads
WordPress and never connects to the database. A snapshot on your laptop
is enough. You can pass a [saved WP-CLI list](guides/scan-a-snapshot.md#plugin-and-theme-activation)
with `--wp-cli=FILE` for plugin and theme activation. Run WP-CLI separately
on a trusted site.

### Can it break my site?

It never writes to a site, never executes anything, and opens only a
fixed set of small files read-only ([Data collection](security/data-collection.md)).
`scan-all` writes its inventories only into `--out`, which must be outside
every site. On live servers it adds read I/O for a few hundred small files and may update file
access times. If you need a guarantee rather than a design property,
scan a snapshot or use a read-only mount ([Permissions](security/permissions.md)).

### What does it cost? Do I need a Wordfence subscription?

FleetRune is free and Apache-2.0 licensed. The Wordfence Intelligence
vulnerability data feed is also free of charge, and needs an API key from
your own wordfence.com account
([how to fetch](guides/vulnerability-data.md#fetch-the-data)). The
data has its own terms, separate from FleetRune's licence. In short: you may
reuse and redistribute it, also in paid work, if every copy keeps the
attribution, and you may not share the key. The summary is in
[licence and attribution](guides/vulnerability-data.md#licence-and-attribution); Wordfence's text is
what counts.

### Can I put the API key on a client's server?

No. The key is personal to your account and Wordfence's terms forbid sharing
it. Scanning does not need it: fetch on a machine of yours and copy the
dataset file to the server, or scan a snapshot at home
([Run it on a server](guides/run-on-a-server.md)).

## Results

### Why doesn't it say which plugins are active?

Activation is stored in the database (`active_plugins` in `wp_options`,
and per-site in multisite), and FleetRune never reads the database or
`wp-config.php`. Without a [saved WP-CLI list](guides/scan-a-snapshot.md#plugin-and-theme-activation),
`active` stays `null`. Inactive plugins are still checked. Their files
are on the server and some vulnerable code is reachable without
activation.

### Why is my scan "partial"?

At least one check could not see everything: a symlinked plugin, an
unreadable file, an odd file name, a malformed header, an unknown version
with advisories, a limit. The inventory is still valid; partial tells you
not to read "not listed" as "not there". Each warning names the check and
reason; the table in
[Reason codes](reference/output.md#partial-results-and-reason-codes) says
what to do. Partial is exit code 1, so treat 1 as a warning in scripts.

### Why wasn't a plugin I know is vulnerable flagged?

The usual causes, in rough order:

1. **Your dataset predates the advisory**, or the inventory was scanned
   with an older dataset. Fetch, then rescan or [rematch](reference/cli/rematch.md).
   `fleet findings` shows the findings saved in the inventory.
2. **No dataset was used** (`findings: null`). Check for `--advisories`.
3. **The folder name differs from the advisory slug** (renamed or premium
   copy, `plugin-name-pro`). Check the installed folder name. For
   [one repository](reference/cli/scan.md#component-repositories), check
   `Text Domain` or set `--slug`.
4. **The version header says it is fixed** (edited or backported).
5. **The version is unknown**: check `undetermined` in `advisories` and in
   each entry of `additional_advisories`.
6. **The advisory is not in the feed**, or its version ranges could not be
   converted (the fetch message counts skipped entries).
7. **The plugin is not in the inventory**: symlinked, deeper than
   `plugins/*/*.php`, or skipped as unsafe; the plugins check is partial.

[false positives and false negatives](reference/matching.md#false-positives-and-false-negatives) lists
these with examples.

### Does it check paid plugins?

Yes, when the dataset has a record for the installed slug and the
version can be compared. `scan --plugin-coverage` counts slugs
missing from the WordPress dataset. Check the publisher's notices too.
[Premium and custom plugins](guides/premium-and-custom-plugins.md) shows
how to check a local notice in the same scan or in a separate scan.

### Why is a plugin flagged that isn't vulnerable?

A premium or custom plugin with the same folder name as a WordPress.org
plugin, a fix backported without a version change, or an inactive plugin
(still reported, see above). Findings for plugins with an `Update URI`
pointing away from WordPress.org have confidence `low`. FleetRune reports
"possible known vulnerabilities", not proven ones.

If such a finding blocks your pipeline, accept it with a reason and an end date:
[accept findings you cannot fix](guides/accept-findings.md).

### Can I hide a finding I have already reviewed?

No, but you can accept it. Name it in a file for `--accepted`, with a reason and
an end date of at most 12 months ahead. It then has its own section in the
report, is not counted as open and does not trigger `--fail-on`. After the end date
it counts again. There is no way to leave a finding out of a report, and no rule
such as "accept all medium ones": somebody who reads the report should see every
decision that was made ([how](guides/accept-findings.md)).

### Are drop-ins such as `object-cache.php` scanned?

No. Files directly in `wp-content/`, such as `object-cache.php`,
`advanced-cache.php` and `db.php`, are neither read nor listed, and the report
does not mention them. The plugin that installed the file is scanned if it is in
`plugins/`. Check drop-ins by hand.

### It says "no known vulnerabilities". Is the site secure?

No. It means no installed version matched any advisory in your dataset.
(With the real Wordfence dataset you will hardly see it: one advisory without
a fix [covers every WordPress version](reference/matching.md#findings-without-a-fix).)
Custom code, premium plugins outside the feed, misconfiguration, weak
passwords, compromised accounts and malware are all invisible to it. The
reports say so.

The whole report explained for people who did not run the scan:
[How to read a report](start/read-a-report.md).

### What does "undetermined" mean?

A component that has advisories, but whose installed version is unknown
or cannot be compared, so FleetRune cannot say whether it is affected.
It is never treated as "not affected". Check those by hand.

### Are Composer packages checked?

Yes, from 0.2 on, with a second dataset that needs no key and `--include-composer`
([how](guides/check-composer-packages.md)). Without that dataset the packages are only
listed, and the report says so. WordPress plugins installed via
`wpackagist-plugin/*` are checked as plugins with the Wordfence data.

### Which findings do attackers really use?

`--exploited` marks those in CISA's catalogue of known exploited vulnerabilities and puts
them first ([how](guides/known-exploited.md)). Few WordPress vulnerabilities are in it. No
mark does not mean that a vulnerability is not exploited.

## Running it

### Why does my CI job fail with exit code 1?

Exit 1 means the scan is partial, not that something is vulnerable. CI
treats every non-zero exit as failure. Handle it explicitly:

<!-- docs-check: skip (CI fragment) -->
```sh
code=0
fleetrune scan . --advisories=/tmp/data/wordfence.json --exploited=/tmp/data/cisa-kev.json --fail-on=high,exploited || code=$?
# 5: findings that count for --fail-on
case "$code" in 0|1) ;; *) exit "$code" ;; esac
# Data older than 7 days: newer vulnerabilities were not checked
if ! fleetrune-advisories inspect /tmp/data/wordfence.json --max-age=7d --fail-if-stale > /dev/null; then
  echo "The vulnerability data is old or wrongly dated" >&2
  exit 1
fi
```

Common causes in CI: a symlinked plugin, or a version FleetRune could not compare with the
advisory data. By default old data gives a warning. With
[`--fail-on=incomplete`](reference/exit-codes.md#incomplete-coverage)
it gives 6 unless another threshold gives 5. The last lines fail the job for it. The complete templates in [Run it in CI](guides/ci.md)
do all of this already.

### Can I scan a zip file or a backup?

Not directly: FleetRune reads directories, never archives. Extract the
backup to a directory and scan that. Extract only what is needed if the
backup contains the database or uploads:

<!-- docs-check: skip (needs a real backup archive) -->
```sh
mkdir -p -m 700 "$HOME/site-copy" && unzip -q backup.zip 'wp-includes/version.php' 'wp-content/plugins/*' 'wp-content/mu-plugins/*' 'wp-content/themes/*' -d "$HOME/site-copy"
fleetrune scan "$HOME/site-copy"
```

Tested with a zip of the standard fixture: 22 files extracted, the scan
matched a scan of the original. The patterns depend on how the backup is
laid out (some put the site in a subfolder); check with `unzip -l`. Delete
the extracted copy afterwards.

### Does it work on shared hosting?

Yes. Copy the few files the scan needs to your own computer, over SSH or SFTP or
from a backup, and scan them there: [Sites on shared hosting](guides/shared-hosting.md).

If the host lets you run programs (SSH access, Linux), you can also
[run FleetRune there](guides/run-on-a-server.md) as your own account, with the
output outside the web root. Check the host's terms first. If the site is in
your home directory root, see
[Troubleshooting](troubleshooting.md#scanning-a-site-that-is-your-home-directory).

### What about multisite?

A multisite network shares one set of core, plugin and theme files, so
FleetRune reports them like a single site. What it cannot tell you is which
sub-site uses what or which plugins are network-activated (that is in the
database). Each sub-site does not need its own scan.

### Can it find all WordPress sites on a server?

No, on purpose. It scans exactly the directory you give and never searches
below it. Discovery tends to find backups, staging copies and old releases
and scan them as if they were live. Keep an explicit list of sites
and pass it to `fleetrune scan-all --sites-file`
([Scan many sites](guides/scan-many-sites.md)).

### My sites are on many servers. How do I scan them all?

List them in a file. One script copies the few files a scan needs from each site to your
machine and scans the copies ([sites on many servers](guides/scan-many-sites.md#sites-on-many-servers)).
Or scan on each server and
[bring the results back](guides/schedule.md#bring-results-back-from-client-servers).

### Can I compare all sites between two dates?

Yes: `fleetrune fleet diff OLDDIR NEWDIR` compares two directories of saved results, site by
site ([see what is new](guides/scan-many-sites.md#see-what-is-new)).

### Can it alert me when something new is found?

Not by itself: FleetRune sends nothing. The script `nightly.sh` checks all sites, compares the
result with the last one, and prints only what is new and high, critical or known to be
exploited, and what could not be checked that was checked before. Cron or systemd sends that as a mail
([schedule nightly scans](guides/schedule.md)). You can also
[post a short alert](guides/schedule.md#without-mail) with `nightly.sh --notify`
and curl. Only the script contacts the receiver.

### Why does it refuse my home directory?

To stop `fleetrune scan ~` or `fleetrune scan /` from walking into
everything you own. It refuses `/`, `$HOME` and any directory above it,
and, whatever `HOME` says, `/root`, `/home`, `/Users` and your own
directory below them. Pass the site directory itself. It is a guard against mistakes,
not a security boundary.

### Does it run on Windows?

Yes. [Build from `v0.6.0`](start/install.md#windows) with
`go build -trimpath -o bin/ ./cmd/...`. Run `scan` once per site on local NTFS. Give
the path without links or junctions. There is no Windows download
or `scan-all`. Use WSL or a Linux container for the released
programs. See [Windows limits](reference/limits-and-platforms.md#windows).

### Why doesn't it follow symlinks?

A site could otherwise point a "plugin" at `/etc`, another client's site
or your SSH keys and make the scanner read it. Symlinked entries are
reported as `symlink_skipped` so you know something is missing. On Linux and macOS the scan
directory itself may be a symlink (a deploy's `current`), which is
resolved once at the start.

### How fast is it? How many sites can it handle?

With the real dataset of 49,954 records a scan takes about 0.3 seconds and
15 MiB of memory, for a site with 9 plugins or 1,000, measured on an Apple
M4 Pro and in a Linux container on it. Most of that is reading the 24 MB
dataset; without one a normal site takes less than 0.01 seconds. `scan-all`
scans one site after the other: 100 sites took 30 seconds. `fleet summary`
of 1,000 saved inventories took 0.7 seconds; fleet views load up to 5,000.
Agencies with 50 to 300 sites are the intended scale. Slow or network disks and shared hosts add the time to read the site's files and were not
measured. All numbers and how they were taken: [Performance](reference/performance.md).

### Where are the binaries, the Homebrew tap, the Docker image?

On the [releases page](https://github.com/fleetrune/fleetrune/releases), in the
tap `fleetrune/tap` and on GHCR. [Install](start/install.md) has the command for
each, and [verify a release](security/verify-a-release.md) shows how to check a
download before you run it.

## Data and trust

### What data leaves my machine?

None from the scanner. You decide where inventories go. The fetcher sends
your API key only to Wordfence. Three sources need no key. OSV and CISA
serve public files. For releases, the fetcher asks `api.wordpress.org` for
core offers and pages of the public plugin and theme directories. It sends
no site name, installed versions or list of components. Inventories themselves
can be sensitive (they list what is vulnerable where); see
[what can still be sensitive](security/data-collection.md#what-can-still-be-sensitive).

### Does it use AI? Can I use it with an AI assistant?

There is no AI in FleetRune, it needs none, and it logs in to no AI service. If you want an
assistant to sort the findings, `fleetrune fleet brief` writes them into a file without the names of
your sites, which you can give to one, and `fleetrune fleet check-answer` checks whether the answer is complete and
invents nothing. Do not give an assistant inventories or reports: they have names in them.
[Work with an AI assistant](guides/ai-assistant.md) shows what is in the file and what is not.

### Can I send the report to my client?

Yes. Use `fleetrune report NAME.json --audience=client`
for a [maintenance report](guides/client-report.md) in Markdown.
For several clients, check the sites in each file before sending it.
Use `--format=markdown` for the full technical report. Keep the attribution
paragraph at the end and the links. The licence of the data allows copies
only with its notice. `fleet` output carries it too (in CSV, the last column
of `findings` and `diff`). Review the component list for anything internal
([what to check first](security/data-collection.md#reviewing-a-report-before-sharing-it)).

### Can I get the client report as a PDF?

FleetRune makes no PDF. Write the report with `--format=markdown` and convert it
with any Markdown tool you like. Keep the attribution paragraph and the links
([client maintenance report](guides/client-report.md)).

### Has it been audited?

Not externally. An internal adversarial test pass found no critical or high
issues, one medium (terminal escape injection through `fleet diff` with
hostile inventory file names) and seven low ones. All are fixed, and the
test suite is in [tests/security](../tests/security/README.md). The threat
model and the checks you can run yourself are in
[Threat model](security/threat-model.md) and [Isolation](security/isolation.md); a
summary for a security reviewer is in
[Security overview](security/_index.md).
Reports of security problems: [SECURITY.md](../SECURITY.md).

### Is there a hosted version or dashboard?

FleetRune Cloud is not publicly available yet. During the pilot, accounts are by
invitation: [FleetRune Cloud](cloud/_index.md). The [uploader](guides/upload-to-cloud.md)
is only on `next`. No release includes it yet. It sends nothing until you tell
it to. Everything else works without it, and the scanner stays offline.
