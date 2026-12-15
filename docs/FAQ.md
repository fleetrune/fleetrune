# FAQ

Short answers, with links to the details.

**What it is**

- [Is this a replacement for Wordfence, WPScan or a web application firewall?](#is-this-a-replacement-for-wordfence-wpscan-or-a-web-application-firewall)
- [Does it phone home?](#does-it-phone-home)
- [Does it work without the advisory dataset?](#does-it-work-without-the-advisory-dataset)
- [Does it need WordPress, PHP, WP-CLI or database access?](#does-it-need-wordpress-php-wp-cli-or-database-access)
- [Can it break my site?](#can-it-break-my-site)
- [What does it cost? Do I need a Wordfence subscription?](#what-does-it-cost-do-i-need-a-wordfence-subscription)
- [Can I put the API key on a client's server?](#can-i-put-the-api-key-on-a-clients-server)

**Results**

- [Why doesn't it say which plugins are active?](#why-doesnt-it-say-which-plugins-are-active)
- [Why is my scan "partial"?](#why-is-my-scan-partial)
- [Why wasn't a plugin I know is vulnerable flagged?](#why-wasnt-a-plugin-i-know-is-vulnerable-flagged)
- [Why is a plugin flagged that isn't vulnerable?](#why-is-a-plugin-flagged-that-isnt-vulnerable)
- [It says "no known vulnerabilities". Is the site secure?](#it-says-no-known-vulnerabilities-is-the-site-secure)
- [What does "undetermined" mean?](#what-does-undetermined-mean)
- [Why are Composer packages not checked?](#why-are-composer-packages-not-checked)

**Running it**

- [Why does my CI job fail with exit code 1?](#why-does-my-ci-job-fail-with-exit-code-1)
- [Can I scan a zip file or a backup?](#can-i-scan-a-zip-file-or-a-backup)
- [Does it work on shared hosting?](#does-it-work-on-shared-hosting)
- [What about multisite?](#what-about-multisite)
- [Can it find all WordPress sites on a server?](#can-it-find-all-wordpress-sites-on-a-server)
- [Why does it refuse my home directory?](#why-does-it-refuse-my-home-directory)
- [Does it run on Windows?](#does-it-run-on-windows)
- [Why doesn't it follow symlinks?](#why-doesnt-it-follow-symlinks)
- [How fast is it? How many sites can it handle?](#how-fast-is-it-how-many-sites-can-it-handle)
- [Where are the binaries, the Homebrew tap, the Docker image?](#where-are-the-binaries-the-homebrew-tap-the-docker-image)

**Data and trust**

- [What data leaves my machine?](#what-data-leaves-my-machine)
- [Can I send the report to my client?](#can-i-send-the-report-to-my-client)
- [Has it been audited?](#has-it-been-audited)
- [Is there a hosted version or dashboard?](#is-there-a-hosted-version-or-dashboard)

## Is this a replacement for Wordfence, WPScan or a web application firewall?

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

## Does it phone home?

No. The scanner `fleetrune` contains no network code at all: no
telemetry, no update check, no DNS lookups. This is checked by tests and
`make guard`, and you can verify it with `go list -deps`, `go tool nm`,
`strace` or a container with `--network=none`
([ISOLATION.md](ISOLATION.md#checking-it-yourself)). Only
`fleetrune-advisories fetch` connects anywhere: to Wordfence, sending the
API key and nothing about your sites.

## Does it work without the advisory dataset?

Yes. Without `--advisories` you get the full inventory (core, plugins,
must-use plugins, themes, optionally Composer) and no vulnerability check:
`findings` is `null` and the advisories check is `skipped no_dataset`.
`fleet find` still works on versions, which is often enough to answer "who
runs plugin X below version Y".

## Does it need WordPress, PHP, WP-CLI or database access?

No. It reads a handful of files as bytes. It never runs PHP, never loads
WordPress, never connects to the database. The site does not even have to
work: a snapshot copy on your laptop scans the same.

## Can it break my site?

It never writes to a site, never executes anything, and opens only a
fixed set of small files read-only (`scan-all` writes its inventories only
into `--out`, which must be outside every site) ([DATA-COLLECTION.md](DATA-COLLECTION.md)). On live
servers it adds read I/O for a few hundred small files and may update file
access times. If you need a guarantee rather than a design property,
scan a snapshot or use a read-only mount ([PERMISSIONS.md](PERMISSIONS.md)).

## What does it cost? Do I need a Wordfence subscription?

FleetRune is free and Apache-2.0 licensed. The Wordfence Intelligence
vulnerability data feed is also free of charge, and needs an API key from
your own wordfence.com account
([ADVISORIES.md](ADVISORIES.md#fetching-from-wordfence-intelligence)). The
data has its own terms, separate from FleetRune's licence. In short: you may
reuse and redistribute it, also in paid work, if every copy keeps the
attribution, and you may not share the key. The summary is in
[ADVISORIES.md](ADVISORIES.md#licence-and-attribution); Wordfence's text is
what counts.

## Can I put the API key on a client's server?

No. The key is personal to your account and Wordfence's terms forbid sharing
it. Scanning does not need it: fetch on a machine of yours and copy the
dataset file to the server, or scan a snapshot at home
([RECIPES.md](RECIPES.md#run-the-binary-on-the-server-as-the-sites-own-user)).

## Why doesn't it say which plugins are active?

Activation is stored in the database (`active_plugins` in `wp_options`,
and per-site in multisite), and FleetRune never reads the database or
`wp-config.php`. Guessing from files would be wrong in both directions, so
`active` is always `null`. Inactive plugins are still checked: their files
are on the server and some vulnerable code is reachable without
activation.

## Why is my scan "partial"?

At least one check could not see everything: a symlinked plugin, an
unreadable file, an odd file name, a malformed header, an unknown version
with advisories, a limit. The inventory is still valid; partial tells you
not to read "not listed" as "not there". Each warning names the check and
reason; the table in
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#partial-results-and-warnings) says
what to do. Partial is exit code 1, so treat 1 as a warning in scripts.

## Why wasn't a plugin I know is vulnerable flagged?

The usual causes, in rough order:

1. **Your dataset predates the advisory**, or the inventory was scanned
   with an older dataset. Fetch, then rescan. `fleet findings` shows
   findings stored at scan time.
2. **No dataset was used** (`findings: null`). Check for `--advisories`.
3. **The folder name differs from the advisory slug** (renamed or premium
   copy, `plugin-name-pro`). Matching is by folder name (slug).
4. **The version header says it is fixed** (edited or backported).
5. **The version is unknown**: then it is in `advisories.undetermined`,
   not in findings.
6. **The advisory is not in the feed**, or its version ranges could not be
   converted (the fetch message counts skipped entries).
7. **The plugin is not in the inventory**: symlinked, deeper than
   `plugins/*/*.php`, or skipped as unsafe; the plugins check is partial.

[ADVISORIES.md](ADVISORIES.md#false-positives-and-false-negatives) lists
these with examples.

## Why is a plugin flagged that isn't vulnerable?

A premium or custom plugin with the same folder name as a WordPress.org
plugin, a fix backported without a version change, or an inactive plugin
(still reported, see above). Findings for plugins with an `Update URI`
pointing away from WordPress.org have confidence `low`. FleetRune reports
"possible known vulnerabilities", not proven ones.

## It says "no known vulnerabilities". Is the site secure?

No. It means no installed version matched any advisory in your dataset.
(With the real Wordfence dataset you will hardly see it: one advisory without
a fix [covers every WordPress version](ADVISORIES.md#findings-without-a-fix).)
Custom code, premium plugins outside the feed, misconfiguration, weak
passwords, compromised accounts and malware are all invisible to it. The
reports say so.

The whole report explained for people who did not run the scan:
[READING-A-REPORT.md](READING-A-REPORT.md).

## What does "undetermined" mean?

A component that has advisories, but whose installed version is unknown
or cannot be compared, so FleetRune cannot say whether it is affected.
It is never treated as "not affected". Check those by hand.

## Why are Composer packages not checked?

In 0.1, `--include-composer` lists packages from `composer.lock` but does
not match them against advisories; Wordfence's feed covers WordPress
core, plugins and themes only. Matching Composer packages against OSV is
planned ([ROADMAP.md](ROADMAP.md)). WordPress plugins installed via
`wpackagist-plugin/*` are checked as plugins.

## Why does my CI job fail with exit code 1?

Exit 1 means the scan is partial, not that something is vulnerable. CI
treats every non-zero exit as failure. Handle it explicitly:

<!-- docs-check: skip (CI fragment) -->
```sh
code=0
fleetrune scan . --advisories=/tmp/advisories.json --fail-on=high --format=json > inventory.json || code=$?
case "$code" in 0|1) ;; *) exit "$code" ;; esac   # 5: findings at or above --fail-on
```

Common causes in CI: `--include-composer` without a `composer.lock`, a
symlinked plugin, or a version FleetRune could not compare with the
advisory data. The full templates are in
[RECIPES.md](RECIPES.md#ci-gate-with---fail-on).

## Can I scan a zip file or a backup?

Not directly: FleetRune reads directories, never archives. Extract the
backup to a directory and scan that. Extract only what is needed if the
backup contains the database or uploads:

<!-- docs-check: skip (needs a real backup archive) -->
```sh
mkdir -p "$HOME/site-copy" && unzip -q backup.zip 'wp-includes/version.php' 'wp-content/plugins/*' 'wp-content/mu-plugins/*' 'wp-content/themes/*' -d "$HOME/site-copy"
fleetrune scan "$HOME/site-copy"
```

Tested with a zip of the standard fixture: 22 files extracted, the scan
matched a scan of the original. The patterns depend on how the backup is
laid out (some put the site in a subfolder); check with `unzip -l`. Delete
the extracted copy afterwards.

## Does it work on shared hosting?

If you can run a binary there (SSH access, Linux), yes: copy the static
binary, run it as your account against the site directory, and write the
output outside the web root. Check your host's terms. If you cannot run
binaries, copy a snapshot with
[examples/snapshot-rsync.sh](../examples/snapshot-rsync.sh) (needs rsync
over SSH) or download the files by SFTP and scan them locally. If the site
is in your home directory root, see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#scanning-a-site-that-is-your-home-directory).

## What about multisite?

A multisite network shares one set of core, plugin and theme files, so
FleetRune reports them like a single site. What it cannot tell you is which
sub-site uses what or which plugins are network-activated (that is in the
database). Each sub-site does not need its own scan.

## Can it find all WordPress sites on a server?

No, on purpose. It scans exactly the directory you give and never searches
below it. Discovery tends to find backups, staging copies and old releases
and scan them as if they were live. Keep an explicit list of sites
and pass it to `fleetrune scan-all --sites-file`
([RECIPES.md](RECIPES.md#scan-a-list-of-sites)).

## Why does it refuse my home directory?

To stop `fleetrune scan ~` or `fleetrune scan /` from walking into
everything you own. It refuses `/`, `$HOME` and any directory above it,
and, whatever `HOME` says, `/root`, `/home`, `/Users` and your own
directory below them. Pass the site directory itself. It is a guard against mistakes,
not a security boundary.

## Does it run on Windows?

Not for scanning. FleetRune only scans where the operating system lets it
confine every read to the site directory and refuse symlinks (Linux and
macOS). On Windows `fleetrune scan` exits with code 4 instead of scanning
with weaker guarantees. `fleet`, `validate`, `schema` and the fetcher work.
Use WSL or a Linux container to scan. Windows support is on the roadmap.

## Why doesn't it follow symlinks?

A site could otherwise point a "plugin" at `/etc`, another client's site
or your SSH keys and make the scanner read it. Symlinked entries are
reported as `symlink_skipped` so you know something is missing. The scan
directory itself may be a symlink (a deploy's `current`), which is
resolved once at the start.

## How fast is it? How many sites can it handle?

With the real dataset of 49,954 records a scan takes about 0.3 seconds and
15 MiB of memory, for a site with 9 plugins or 1,000, measured on an Apple
M4 Pro and in a Linux container on it. Most of that is reading the 24 MB
dataset; without one a normal site takes less than 0.01 seconds. `scan-all`
scans one site after the other: 100 sites took 30 seconds. `fleet summary`
of 1,000 saved inventories took 0.7 seconds; fleet views load up to 5,000. Agencies with 50 to 300 sites are the intended scale. Slow or network
disks and shared hosts add the time to read the site's files and were not
measured. All numbers and how they were taken: [PERFORMANCE.md](PERFORMANCE.md).

## Where are the binaries, the Homebrew tap, the Docker image?

Not published yet. FleetRune 0.1.0 is pre-release; build from source
([README.md](../README.md#install)). Release tooling for signed binaries,
a Homebrew cask and container images exists in the repository but has not
produced a release.

## What data leaves my machine?

None from the scanner. You decide where inventories go. The fetcher sends
your API key to Wordfence and receives the feed. Inventories themselves
can be sensitive (they list what is vulnerable where); see
[DATA-COLLECTION.md](DATA-COLLECTION.md#what-can-still-be-sensitive).

## Can I send the report to my client?

Yes; that is what `--format=markdown` is for. Keep the attribution
paragraph at the end and the links: the licence of the data allows copies
only with its notice. `fleet` output carries it too (in CSV, the last column
of `findings` and `diff`). Review the component list for anything internal
([DATA-COLLECTION.md](DATA-COLLECTION.md#reviewing-a-report-before-sharing-it)).

## Has it been audited?

Not externally. An internal adversarial test pass found no critical or high
issues, one medium (terminal escape injection through `fleet diff` with
hostile inventory file names) and seven low ones. All are fixed, and the
test suite is in [tests/security](../tests/security/README.md). The threat
model and the checks you can run yourself are in
[THREAT-MODEL.md](THREAT-MODEL.md) and [ISOLATION.md](ISOLATION.md); a
one-page summary for a security reviewer is in
[SECURITY-OVERVIEW.md](SECURITY-OVERVIEW.md).
Reports of security problems: [SECURITY.md](../SECURITY.md).

## Is there a hosted version or dashboard?

No. An optional uploader to a hosted service is a possible future addition
and would be a separate program; the scanner would stay offline
([ROADMAP.md](ROADMAP.md)).
