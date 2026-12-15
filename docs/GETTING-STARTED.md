# Getting started

This tutorial takes you from nothing to:

1. a saved inventory and a vulnerability report for one site,
2. the same for a second site,
3. a fleet summary across both,
4. the same for a list of sites in one command (`fleetrune scan-all`).

Every step is shown twice where it matters: first with the synthetic
fixtures in this repository (so you can run it right now, without a key or a
server), then the command you will use on real sites. Allow 15 minutes,
most of it for getting the Wordfence key.

Output blocks below are copied from real runs of 0.1.0. Your timestamps
will differ, and from 21 December 2026 reports made with the sample dataset
also carry a stale-data warning, because its dates are fixed.

## 0. Build the two programs

FleetRune is two programs, deliberately separate:

- `fleetrune` scans and reports. It has no network code.
- `fleetrune-advisories` downloads vulnerability data. It never reads
  website files.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
go build -trimpath -o bin/fleetrune ./cmd/fleetrune
go build -trimpath -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
export PATH="$PWD/bin:$PATH"
```

```console
$ fleetrune --version
fleetrune 0.1.0-dev (go1.27.5 darwin/arm64)
```

`0.1.0-dev` is the version of a plain source build (both programs report
the same one); [BUILD.md](BUILD.md) shows how to stamp a version. Make a working directory for this tutorial outside the
repository and outside any site:

```sh
mkdir -p -m 700 "$HOME/fleetrune-tutorial" "$HOME/fleetrune-tutorial/inventories"
```

`-m 700` keeps it to yourself; `scan-all` (step 7) refuses to write below a
directory that others can change. On real machines use something like
`~/fleetrune`. The one rule is: **never
put datasets or reports inside a site directory.**

## 1. Look before you scan

FleetRune can tell you exactly what it would read in a directory without
opening anything in it:

```console
$ fleetrune scan testdata/sites/bedrock --dry-run
Dry run for: fleetrune scan testdata/sites/bedrock
Nothing was opened or read. This explains what a scan would do; it is not a guarantee that WordPress
will be found there.

Layout detection: exactly one of the two candidates below must contain wp-includes/version.php (its
type is checked; it is read only once chosen). If both or neither do, the scan stops with exit code
3 and says which --core-dir to use.

Standard layout: core ., content wp-content (used if wp-includes/version.php exists)
  wp-includes/version.php           first 64 KiB  core version (literal $wp_version)
  wp-content/plugins/               list          plugin files and folders
  [...]
Bedrock layout: core web/wp, content web/app (used if web/wp/wp-includes/version.php exists)
  web/wp/wp-includes/version.php    first 64 KiB  core version (literal $wp_version)
  [...]
Never read:
  - wp-config.php, .env, auth.json and any other configuration or credentials file
  [...]
```

`fleetrune scan --explain` gives the same policy in prose. Both are
explanations, not guarantees; [ISOLATION.md](ISOLATION.md) shows how to
enforce the boundary yourself.

## 2. First inventory

```console
$ fleetrune scan testdata/sites/bedrock
FleetRune report
WordPress 6.6.2 · bedrock layout · scanned 2026-12-15 01:30 UTC · FleetRune 0.1.0-dev
Status: complete

VULNERABILITIES
  Vulnerability check not run (no advisory dataset). See: fleetrune help advisories

PLUGINS (6)
  PLUGIN                    VERSION  REQUIRES              NOTES
  akismet                   5.3.5    PHP 5.6.20+, WP 5.8+
  query-monitor             3.17.0   PHP 7.4+, WP 6.1+
  wordpress-seo             23.9     PHP 7.2.5+, WP 6.5+
  bedrock-autoloader        1.0.4                          must-use
  disallow-indexing         2.0.0                          must-use
  register-theme-directory  unknown                        must-use

THEMES (1)
  THEME         VERSION  REQUIRES
  agency-theme  2.1.0    PHP 8.1+

COMPOSER
  Not requested. Add --include-composer to list Composer packages.

NOT COVERED BY THIS REPORT
  - Activation: whether each plugin or theme is active is not known. Inactive code can still be
    reachable.
  - Versions come from each component's own file headers and are not verified.
  - Renamed plugin folders: advisories are matched by folder name, so a plugin installed under
    another folder name is not matched.
  - No finding is not proof of security: custom code, premium plugins and recently disclosed issues
    may be missing from the advisory data.
```

Things to notice:

- The layout (Bedrock: core in `web/wp`, content in `web/app`) was detected
  from the presence of `web/wp/wp-includes/version.php`. Standard layouts
  are detected the same way. Anything else needs `--core-dir` and
  `--content-dir`; see [USAGE.md](USAGE.md#layouts).
- `register-theme-directory` is a must-use plugin without a version header.
  WordPress loads every PHP file in `mu-plugins`, so FleetRune lists it with
  version `unknown` rather than hiding it. Must-use plugins in subfolders
  (`mu-plugins/NAME/*.php`, loaded by Bedrock's autoloader) are listed too
  when they have a `Plugin Name` header.
- "Not covered" is printed on every report on purpose.

## 3. Get vulnerability data

### 3a. Practise with the sample feed

The repository contains a small synthetic file in the Wordfence feed format.
`convert` normalizes a feed file you already have, exactly as `fetch` does
after downloading:

```console
$ fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-tutorial/advisories.json"
Wrote advisories.json: 15 records from 15 advisories (3 software entries skipped: unsupported type, slug or version)
Source: wordfence, feed updated 2026-12-14T06:00:00Z, fetched 2026-12-15T00:50:42Z
Reports produced from this dataset carry the attribution stored in it.
```

The three skipped entries are deliberate bad records in the sample. For
`convert`, the fetch time is the input file's modification time (here, when
you cloned the repository), so staleness stays honest.

### 3b. The real thing: a free Wordfence Intelligence key

1. Create or sign in to an account at wordfence.com.
2. Open your account's **Integrations** section and create a
   **Vulnerability Data Feed API key**. The key is shown once; store it in
   your password manager.
3. Read the
   [Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/);
   they, not FleetRune, decide what you may do with the data. In short:
   copies are allowed if they keep the attribution, which FleetRune puts in
   its reports, and the key is for your account only, so never put it on a
   client's server ([summary](ADVISORIES.md#licence-and-attribution)). The
   API is rate-limited (HTTP 429).

The steps above are from Wordfence's documentation. The fetcher was run
against the live API once, on 15 December 2026: 49,954 records
([what was checked](ADVISORIES.md#tested-against-the-live-feed)).

Fetch. The key is read from the environment only; there is no flag for it,
and it is never printed or written to the dataset.

<!-- docs-check: skip (needs a real Wordfence API key and network access) -->
```sh
mkdir -p -m 700 ~/fleetrune
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # paste the key, press Enter
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/advisories.json"
unset WORDFENCE_API_KEY
```

`read -rs` keeps the key out of your shell history. The download is the
complete feed every time (the API has no incremental mode), expected to be
over 100 MB uncompressed; the dataset made from it is about 24 MB. The
default time limit is 5 minutes
(`--timeout=15m` for slow links, maximum 1h). Fetch at most once a day: the
feed is rate-limited.

### 3c. Inspect the dataset

```console
$ fleetrune-advisories inspect "$HOME/fleetrune-tutorial/advisories.json"
File:          advisories.json
Format:        fleetrune-advisories 1.0
Source:        wordfence
Feed updated:  2026-12-14T06:00:00Z
Fetched:       2026-12-15T00:50:42Z (age 0h 40m)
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

`inspect` validates the whole file with the same reader the scanner uses.
Run it whenever a scan complains about the dataset. "Informational" records
have no severity rating in the source; reports list them as informational
notices, apart from the vulnerabilities, and they never count towards
`--fail-on`.

### Staleness

A dataset is a snapshot of the feed at fetch time. Advisories published
later are missing, whatever you do. A dataset is stale when it was fetched
more than 7 days before the scan, **or** when the feed itself was last
updated more than 7 days before (a fresh download of a feed that stopped
updating is no better). Then the advisories check becomes `stale`, the
report shows a warning (also when the scan is partial for another reason,
and as `"stale": true` in the JSON), and the data is still used.
`--max-advisory-age=36h` (or `=14d`) changes the threshold for one scan;
`inspect --max-age` does the same for `inspect`. With the sample dataset
fetched 2026-11-20, a scan prints:

```text
  Advisory data: wordfence, 15 records, fetched 2026-11-20 09:00 UTC (24 days before this scan),
  feed updated 2026-12-14 06:00 UTC.
  ! The advisory data was older than the allowed age when this scan ran. Advisories published since
    it was fetched are missing. Refresh it with: fleetrune-advisories fetch
```

and `fleetrune-advisories inspect` says which rule applies:
`Status:        STALE: fetched more than 7 days ago; fetch a new dataset`. A daily fetch keeps you clear of this; [RECIPES.md](RECIPES.md#nightly-scans-with-cron-or-a-systemd-timer)
has a timer for it.

## 4. Site one: inventory and vulnerability report

```console
$ fleetrune scan testdata/sites/bedrock --advisories="$HOME/fleetrune-tutorial/advisories.json"
FleetRune report
WordPress 6.6.2 · bedrock layout · scanned 2026-12-15 01:30 UTC · FleetRune 0.1.0-dev
Status: complete

VULNERABILITIES
  1 possible known vulnerability in 1 component: 1 medium.

  COMPONENT       INSTALLED  CRIT  HIGH  MED  LOW  NO FIX  UPDATE TO
  WordPress core  6.6.2         0     0    1    0       0  6.7.2

  Next step: update each component to the version under "Update to", or later, and scan again. That
  clears every finding here that has a fix.

  medium        WordPress core 6.6.2 · fixed in 6.7.2
                Authenticated (Author+) Path Traversal in media handling
                CVE-2026-90009
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000009?source=api-prod

  Advisory data: wordfence, 15 records, fetched 2026-12-15 00:50 UTC (less than an hour before this
  scan), feed updated 2026-12-14 06:00 UTC.

PLUGINS (6)
  [...]
Attribution required by the advisory data source: Vulnerability data: Wordfence Intelligence.
  [...]
```

The table says what to do, one row per component. The details below it show at
most three findings per component; a line says how many more there are, and
`--all-findings` prints them all. With the real dataset expect at least one
finding on every site, also an updated one: CVE-2017-14990 covers all WordPress
versions and has no fix
([why](ADVISORIES.md#findings-without-a-fix)).

Save it. `--label` is the name fleet views show; it is stored in the
inventory as given and never derived from the site:

```sh
fleetrune scan testdata/sites/bedrock --label=bedrock-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=json > "$HOME/fleetrune-tutorial/inventories/bedrock-site.json"
fleetrune validate "$HOME/fleetrune-tutorial/inventories/bedrock-site.json"
```

```console
$ fleetrune validate "$HOME/fleetrune-tutorial/inventories/bedrock-site.json"
bedrock-site.json: valid FleetRune inventory (schema 1.0, complete, scanned 2026-12-15 01:30 UTC)
```

And a Markdown version for a ticket or the client:

```sh
fleetrune scan testdata/sites/bedrock --label=bedrock-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=markdown > "$HOME/fleetrune-tutorial/bedrock-site.md"
```

It starts like this:

```markdown
## WordPress maintenance report: bedrock-site (2026-12-15)

Scanned 2026-12-15 01:30 UTC with FleetRune 0.1.0-dev. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.6.2 (bedrock layout)
- **Plugins:** 6 (3 must-use)
- **Themes:** 1
- **Possible known vulnerabilities:** 1 in 1 component (1 medium)
- **Scan status:** complete
```

The real-site version (on the server as the site's user, or on a snapshot;
see [RECIPES.md](RECIPES.md)):

<!-- docs-check: skip (real site path) -->
```sh
fleetrune scan /var/www/example.com --label=example.com \
  --advisories="$HOME/fleetrune/advisories.json" \
  --format=json > "$HOME/fleetrune/inventories/example.com.json"
```

## 5. Site two, and what "partial" means

```console
$ fleetrune scan testdata/sites/standard --label=standard-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=json > "$HOME/fleetrune-tutorial/inventories/standard-site.json"
fleetrune: warning: standard-site: advisories check is partial (undetermined): some installed versions could not be compared with the advisory data.
```

Exit code 1, and a warning on stderr that names the site by its label (the
JSON on stdout is still complete and valid). The text report spells it out:

```text
! PARTIAL SCAN: 1 check is incomplete. Results below may be missing items; do not treat them as
  complete.
  - Vulnerability check (partial): Some installed versions could not be compared with the advisory
    data.
[...]
  Could not be checked: plugin cache-control. Its installed version is unknown or could not be
  compared, so it was not found safe; check it by hand.
```

The must-use plugin `cache-control` has no version header, and the dataset
has an advisory for that slug. FleetRune cannot say whether it is affected,
so it says exactly that. The fix here is a human one: open the file, find out
what it is, and check it against the advisory. Every reason code and what to
do about it is in [USAGE.md](USAGE.md#partial-results-and-reason-codes).

A third site, with WordPress in a subdirectory, needs the layout spelled out:

```sh
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content --label=subdir-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=json > "$HOME/fleetrune-tutorial/inventories/subdir-site.json"
```

## 6. Fleet summary

`fleetrune fleet` works on saved inventories only; it never touches sites.
A directory argument means the `*.json` files directly in it.

```console
$ fleetrune fleet summary "$HOME/fleetrune-tutorial/inventories"
FLEET SUMMARY
  3 sites: 3 with possible known vulnerabilities, 1 partial, 0 not checked for vulnerabilities. 8
  findings in all, 0 without a fix.

  SITE           WP     PLUGINS  THEMES  CRIT  HIGH  MED  LOW  STATUS    SCANNED          DATA
  standard-site  6.7.1        9       3     1     2    2    1  partial   2026-12-15 (0h)  0h
  bedrock-site   6.6.2        6       1     0     0    1    0  complete  2026-12-15 (0h)  0h
  subdir-site    6.5.5        2       1     0     0    1    0  complete  2026-12-15 (0h)  0h
  --------------------------------------------------------------------------------------------
  TOTAL                      17       5     1     2    4    1
[...]
```

Then ask questions across the fleet:

```sh
fleetrune fleet findings "$HOME/fleetrune-tutorial/inventories" --min-severity=high
fleetrune fleet find akismet "$HOME/fleetrune-tutorial/inventories"
fleetrune fleet components "$HOME/fleetrune-tutorial/inventories" --drift
```

`fleet find` looks for plugins unless the query has a `/` (then Composer
packages) or `--type` says otherwise. `--format=markdown`, `--format=csv`
and `--format=json` work on every fleet view.

## 7. Many sites in one command

Steps 4 to 6 by hand are fine for two sites. For a fleet, `scan-all` scans a
list of site directories in turn, writes one inventory per site into a
directory you name, and prints the fleet summary at the end. The output
directory must be outside every site; it is the only place FleetRune's
scanner ever writes.

```sh
fleetrune scan-all --out="$HOME/fleetrune-tutorial/nightly" \
  --advisories="$HOME/fleetrune-tutorial/advisories.json" \
  testdata/sites/standard testdata/sites/bedrock
```

It prints one line per site, then the summary:

```text
standard: partial, WordPress 6.7.1, 9 plugins, 3 themes, 6 possible known vulnerabilities -> standard.json
bedrock: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> bedrock.json

Wrote 2 inventories to the output directory.

FLEET SUMMARY
[...]
```

The exit code is 1 here (one scan was partial); a site that cannot be
scanned at all makes it 4, and the other sites are still scanned. With many
sites, list them in a file, one `LABEL DIRECTORY` per line, and pass
`--sites-file=FILE`; see [RECIPES.md](RECIPES.md#scan-a-list-of-sites).

On real servers:

<!-- docs-check: skip (real site paths) -->
```sh
fleetrune scan-all --out="$HOME/fleetrune/$(date +%F)" \
  --advisories="$HOME/fleetrune/advisories.json" --sites-file="$HOME/fleetrune/sites.txt"
```

## Where next

- Scan many sites from a list, nightly: [RECIPES.md](RECIPES.md)
- Scan without touching production: [RECIPES.md](RECIPES.md#scan-a-remote-site-from-a-safe-snapshot)
  and [ISOLATION.md](ISOLATION.md)
- Every flag: [USAGE.md](USAGE.md)
- What a finding does and does not mean: [ADVISORIES.md](ADVISORIES.md)
- Explaining a report to a client or colleague: [READING-A-REPORT.md](READING-A-REPORT.md)
- Replacing an older version, or removing FleetRune: [UPGRADE.md](UPGRADE.md)

Clean up the tutorial files with `rm -r "$HOME/fleetrune-tutorial"`.
