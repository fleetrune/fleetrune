---
title: "Tutorial"
description: "From nothing to a saved inventory, a vulnerability report and a fleet summary across several sites, in 15 minutes."
weight: 20
---

# Tutorial

In about 15 minutes you get:

1. a saved inventory and a vulnerability report for one site,
2. the same for a second site,
3. a fleet summary across both,
4. the same for a list of sites in one command (`fleetrune scan-all`).

You can do all of it now, without an API key or a server: the steps use made-up
sites from the repository. Where real sites need something else, the command
for them follows.

Use Git and Go 1.26 or newer on Linux or macOS. For the reports and
`--fail-on=incomplete` in step 5, [build from `next`](install.md#build-from-source).
If you already have that clone, start in its top directory.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch next https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

Build all three programs and put them on your path for this shell.

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
```

Make a working directory outside the repository and outside any site.

```sh
mkdir -p -m 700 "$HOME/fleetrune-tutorial" "$HOME/fleetrune-tutorial/inventories"
```

`-m 700` keeps it to yourself; `scan-all` (step 7) refuses to write below a
directory that others can change. On real machines use something like
`~/fleetrune`, with [these names](install.md#one-folder-for-everything). The one rule is: **never put datasets or reports inside a site
directory.**

The output below is copied from real runs. Your timestamps will
differ, and from 21 December 2026 reports made with the sample dataset also
carry a stale-data warning, because its dates are fixed.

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
3 and says which --core-dir to use. If neither exists, check types only for hints (core: content):
wp: app, content, wp-content, wp/wp-content. wordpress: content, wp-content, wordpress/wp-content.
public/wp: public/app, public/content, public/wp-content, public/wp/wp-content. public:
public/wp-content. web: web/wp-content. htdocs: htdocs/wp-content. public_html:
public_html/wp-content.

Standard layout: core ., content wp-content (used if wp-includes/version.php exists)
  wp-includes/version.php           first 64 KiB  core version (literal $wp_version)
  wp-content/plugins/               list          plugin files and folders
  [...]
Bedrock layout: core web/wp, content web/app (used if web/wp/wp-includes/version.php exists)
  web/wp/wp-includes/version.php    first 64 KiB  core version (literal $wp_version)
  [...]
Never read:
  - the site's wp-config.php, .env, auth.json and other credentials files
  [...]
```

`fleetrune scan --explain` gives the same policy in prose. Both are
explanations, not guarantees; [Isolation](../security/isolation.md) shows how to
enforce the boundary yourself.

## 2. First inventory

```console
$ fleetrune scan testdata/sites/bedrock
FleetRune report
WordPress 6.6.2 · bedrock layout · scanned 2026-12-15 01:30 UTC · FleetRune 0.3.1
Status: complete

COVERAGE
  Inventory: complete
  Versions: 7 of 8 known, unknown: register-theme-directory (must-use plugin). 1 must-use plugin has no version header.
  Vulnerability data: not used — core/plugins/themes: not used, Composer: not used.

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

- Read [COVERAGE](read-a-report.md#coverage) first. The inventory is
  complete, seven of eight versions are known and the scan used no
  vulnerability data. You still need the check in step 4.
- The layout (Bedrock: core in `web/wp`, content in `web/app`) was detected
  from the presence of `web/wp/wp-includes/version.php`. Standard layouts
  are detected the same way. Anything else needs `--core-dir` and
  `--content-dir`; see [Layouts](../reference/layouts.md).
- `register-theme-directory` is a must-use plugin without a version header.
  WordPress loads every PHP file in `mu-plugins`, so FleetRune lists it with
  version `unknown` rather than hiding it. Must-use plugins in subfolders
  (`mu-plugins/NAME/*.php`, loaded by Bedrock's autoloader) are listed too
  when they have a `Plugin Name` header.
- "Not covered" is printed on every report on purpose.

## 3. Get vulnerability data

FleetRune ships no vulnerability data. You make a dataset file first, and scans
read it offline. The dataset is a list of *advisories*: published notes that
certain versions of a plugin, theme or WordPress itself have a vulnerability.
An advisory names a plugin or theme by its *slug*, which is its folder name
(`akismet`, `wordpress-seo`).

### With the sample feed

The repository contains a small synthetic file in the Wordfence feed format.
`convert` normalizes a feed file you already have, exactly as `fetch` does
after downloading:

```console
$ fleetrune-advisories convert --source=wordfence --in=testdata/advisories/wordfence-sample-feed.json --out="$HOME/fleetrune-tutorial/advisories.json"
Wrote advisories.json: 15 records from 15 advisories (3 software entries skipped: unsupported type, slug or version)
Source: wordfence, feed updated 2026-12-14T06:00:00Z, fetched 2026-12-15T00:50:42Z (file date)
Reports produced from this dataset carry the attribution stored in it.
```

The three skipped entries are deliberate bad records in the sample. Here
`convert` uses the file date, the time you cloned the repository.
When you know the download time, set it with `--fetched-at=RFC3339`. The sample feed itself
is dated 14 December 2026. Scans run more than seven days after that also warn that the
dataset is old; that is expected here, and `--max-advisory-age=3650d`
turns it off for this tutorial.

### With real data

You need a free Wordfence Intelligence API key.
[Vulnerability data](../guides/vulnerability-data.md) shows how to get one, how to fetch
without leaving the key in your shell history, and what the licence of the data
asks of you. The rest of this tutorial works with the sample.

### Inspect the dataset

```console
$ fleetrune-advisories inspect "$HOME/fleetrune-tutorial/advisories.json"
File:          advisories.json
Format:        fleetrune-advisories 1.0
Source:        wordfence
Feed updated:  2026-12-14T06:00:00Z
Fetched:       2026-12-15T00:50:42Z (age 0h 40m)
               convert without --fetched-at uses the modification time (file date).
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

A dataset is a snapshot: advisories published after the fetch are missing. When
it is older than 7 days, FleetRune still uses it but calls it stale and says so
in every report ([staleness](../guides/vulnerability-data.md#staleness)).

## 4. Site one: inventory and vulnerability report

```console
$ fleetrune scan testdata/sites/bedrock --advisories="$HOME/fleetrune-tutorial/advisories.json"
FleetRune report
WordPress 6.6.2 · bedrock layout · scanned 2026-12-15 01:30 UTC · FleetRune 0.3.1
Status: complete

COVERAGE
  Inventory: complete
  Versions: 7 of 8 known, unknown: register-theme-directory (must-use plugin). 1 must-use plugin has no version header.
  Vulnerability data: used — core/plugins/themes: used [...] Composer: not used.

VULNERABILITIES
  1 possible known vulnerability in 1 component: 1 medium.

  Work list
  - Update WordPress core 6.6.2 → 6.7.2: 1 advisory, highest medium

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
  For data converted without --fetched-at, the fetch time is the modification time (file date).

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
([why](../reference/matching.md#findings-without-a-fix)). You can
[accept it](../guides/accept-findings.md) with a reason and an end date.

Save it. `--label` is the name fleet views show; it is stored in the
inventory as given and never derived from the site:

```sh
fleetrune scan testdata/sites/bedrock --label=bedrock-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=json > "$HOME/fleetrune-tutorial/inventories/bedrock-site.json"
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

```console
$ head -n 11 "$HOME/fleetrune-tutorial/bedrock-site.md"
## WordPress maintenance report: bedrock-site (2026-12-15)

Scanned 2026-12-15 01:30 UTC with FleetRune 0.3.1. The scan reads files only; it does not log in to the site or run its code.

**Summary**

- **WordPress:** 6.6.2 (bedrock layout)
- **Plugins:** 6 (3 must-use)
- **Themes:** 1
- **Possible known vulnerabilities:** 1 in 1 component (1 medium)
- **Scan status:** complete
```

The same for a real site, with [real data](../guides/vulnerability-data.md), all of it, in
`~/fleetrune/data`:

<!-- docs-check: skip (real site path) -->
```sh
fleetrune scan /var/www/example.com --label=example.com --include-composer \
  --advisories="$HOME/fleetrune/data/wordfence.json" \
  --advisories="$HOME/fleetrune/data/osv-packagist.json" \
  --exploited="$HOME/fleetrune/data/cisa-kev.json"
```

Run it [on the server](../guides/run-on-a-server.md) as the site's user, or on
[a copy](../guides/scan-a-snapshot.md) on your own machine.

## 5. Site two, and what "partial" means

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan testdata/sites/standard --label=standard-site --advisories="$HOME/fleetrune-tutorial/advisories.json" --format=json > "$HOME/fleetrune-tutorial/inventories/standard-site.json"
fleetrune: warning: standard-site: advisories check is partial (undetermined): some installed versions could not be compared with the advisory data: cache-control (must-use plugin) has no usable version.
```

Exit code 1, and a warning on stderr that names the site by its label (the
JSON on stdout is still complete and valid). The text report spells it out:

```console
$ fleetrune report "$HOME/fleetrune-tutorial/inventories/standard-site.json"
[...]
! PARTIAL SCAN: 1 check is partial. Results below may be missing items; do not treat them as
  complete.
  - Vulnerability check (partial): Some installed versions could not be compared with the advisory
    data.
[...]
  Could not be checked: cache-control (must-use plugin). Its installed version is unknown or could not be
  compared, so it was not found safe; check it by hand.
```

The must-use plugin `cache-control` has no version header, and the dataset
has an advisory for that slug. FleetRune cannot say whether it is affected,
so it says exactly that. The fix here is a human one: open the file, find out
what it is, and check it against the advisory. Every reason code and what to
do about it is in [Reason codes](../reference/output.md#partial-results-and-reason-codes).

With `--fail-on=incomplete` this gap gives exit 6. To stop a job for
either gaps or high and critical findings, use `--fail-on=high,incomplete`.
Here the critical finding gives exit 5, which takes precedence.
[Which gaps count](../reference/exit-codes.md#incomplete-coverage).

<!-- docs-check: exit 6 (the advisory check is partial) -->
```sh
fleetrune fleet findings "$HOME/fleetrune-tutorial/inventories" --fail-on=incomplete
```

<!-- docs-check: exit 5 (there are also serious findings) -->
```sh
fleetrune fleet findings "$HOME/fleetrune-tutorial/inventories" --fail-on=high,incomplete
```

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
  3 sites: 1 critical and 2 high findings on 1 site. 8 possible known vulnerabilities in all on 3
  sites, 0 without a fix. 1 of them is a repeat: a plugin with several main files has each finding
  once per file. Partial scans: 1. Sites not checked for vulnerabilities: 0.
  Coverage: 3 of 3 inventories complete, 23 of 25 versions known, vulnerability data used on 3
    sites, stale on 0, 1 site with gaps.

TOP VULNERABLE COMPONENTS
  COMPONENT            SITES  WORST     FINDINGS  UPDATE TO
  plugin acme-premium      1  critical         1  3.2.0
  plugin agency-tools      1  high             2  2.0.1
  WordPress core           3  medium           4  at least 6.7.2
  theme agency-base        1  low              1  4.2.1
  "At least" means that a later version can be needed: the one named may still have a known
  vulnerability, one of the findings or another.

SITES
  SITE           WP     PLUGINS  THEMES  CRIT  HIGH  MED  LOW  STATUS    SCANNED          DATA
  standard-site  6.7.1        9       3     1     2    2    1  partial   2026-12-15 (0h)  0h
  bedrock-site   6.6.2        6       1     0     0    1    0  complete  2026-12-15 (0h)  0h
  subdir-site    6.5.5        2       1     0     0    1    0  complete  2026-12-15 (0h)  0h
  --------------------------------------------------------------------------------------------
  TOTAL                      17       5     1     2    4    1
[...]
```

`scan` prints one version without "at least" when it has checked that this one clears the findings that have a fix
and brings no other known vulnerability. A saved result has that answer when the scan used the data for Composer packages,
the list of known exploited vulnerabilities or an accepted file, or when it saved
advisories to check by hand
([why](../reference/cli/fleet.md#which-version-to-update-to)). A vulnerability without any fix, such as the one
from step 4, stays after every update and is counted under NO FIX. When the fix of a finding is a vulnerable version itself, `scan` names the
next one: "6.7.2, not 6.7.1" ([all answers](../reference/matching.md#what-to-update-the-action-table)).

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
directory must be outside every site. `scan-all` writes only there.

It prints one line per site, then the summary.

<!-- docs-check: exit 1 -->
```console
$ fleetrune scan-all --out="$HOME/fleetrune-tutorial/nightly" \
  --advisories="$HOME/fleetrune-tutorial/advisories.json" \
  testdata/sites/standard testdata/sites/bedrock
[...]
standard: partial, WordPress 6.7.1, 9 plugins, 3 themes, 6 possible known vulnerabilities -> standard.json
bedrock: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> bedrock.json

Wrote 2 inventories to the output directory.

FLEET SUMMARY
[...]
```

The exit code is 1 here (one scan was partial); a site that cannot be
scanned at all makes it 4, and the other sites are still scanned. With many
sites, list them in a file, one `LABEL DIRECTORY` per line, and pass
`--sites-file=FILE`.

For real sites there is a script that does this with the folder `~/fleetrune`, also for
sites on other servers: [scan many sites](../guides/scan-many-sites.md).

## Next

- [Vulnerability data](../guides/vulnerability-data.md): get a key and fetch the real data.
- [First night](first-night.md) with two local sites.
- [Scan many sites](../guides/scan-many-sites.md), also on other servers, and
  [schedule it](../guides/schedule.md).
- [Find updates](../guides/find-updates.md) even without an advisory.
- [Stop a CI job](../guides/ci.md) on findings or gaps.
- [Rematch the saved inventories](../guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
  when an advisory arrives.
- [Glossary](../reference/glossary.md): slug, dataset, inventory and the other words.
- [How matching works](../reference/matching.md): what a finding does and does not mean.
- [How to read a report](read-a-report.md), for a client or colleague.

Clean up the tutorial files with `rm -r "$HOME/fleetrune-tutorial"`.
