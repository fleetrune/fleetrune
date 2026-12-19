# FleetRune Scanner

FleetRune is a command-line tool that lists what is installed in a WordPress
site (core version, plugins, must-use plugins, themes and, if you ask,
Composer packages) by reading a small, fixed set of files, and matches that
list against a vulnerability dataset you downloaded beforehand. It runs
offline, executes nothing, never writes to the site and has no network code.
Only `scan-all --out` and `rematch --out-dir` write files. Both save inventories
in a directory you name outside every site.
It is built for agencies that maintain tens to hundreds of WordPress sites
and want one inventory format for all of them.

FleetRune [finds updates](docs/guides/find-updates.md) but does not apply them.
It can [compare core files](docs/guides/core-checksums.md) with local checksums.
Separate tools can [collect copies with a restricted key](docs/guides/collect.md)
and [upload approved reports to FleetRune Cloud](docs/guides/upload-to-cloud.md)
(the service is not publicly available yet).

It is not a malware scanner, a firewall or proof that a site is secure.
It cannot tell whether a plugin is active. That is in the database, which
it never reads. It only knows about vulnerabilities in the dataset you give it.

**Status:** early software (0.3). It has had no
external security audit. An internal adversarial test pass found one medium
and seven low-severity issues; all are fixed, and its test suite is in
[tests/security](tests/security/README.md).
Residual risks are listed in the [threat model](docs/security/threat-model.md);
read that before running it on production servers.

**Deciding whether it may run on client servers?** Start with the
[security overview](docs/security/_index.md): what it reads and writes, how
that is tested, residual risks and a 15-minute trial.
**Received a report?** See [how to read it](docs/start/read-a-report.md).
**Everything else:** [documentation](#documentation).

## Install

On a Mac with Homebrew:

<!-- docs-check: skip (installs software) -->
```sh
brew install fleetrune/tap/fleetrune
```

Programs for Linux and macOS (amd64 and arm64) are on the
[releases page](https://github.com/fleetrune/fleetrune/releases), with
checksums, signatures and build provenance; container images are on GHCR.
[Install](docs/start/install.md) has the steps for each, and for building from source.
[Verify a release](docs/security/verify-a-release.md) shows how to check what
you downloaded, and what to do when macOS blocks it.

Then [scan a real site](#scan-a-real-site), or try it first with the sample sites.

## Try it with sample sites

Build from `next` for the examples below. The 0.3.1 release lacks `--releases`,
`--core-checksums`, `--fail-on=incomplete` and `rematch`.

The made-up sites and data are in the repository, so you need a clone. This builds the
programs from source with Go 1.26 or newer. If you have installed them, leave out the three
lines with `go build` and `export`.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch next https://github.com/fleetrune/fleetrune.git
cd fleetrune
```

```sh
go build -o bin/fleetrune ./cmd/fleetrune
go build -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
export PATH="$PWD/bin:$PATH"
```

Inventory one site:

```sh
fleetrune scan testdata/sites/bedrock
```

Inventory it and check it against the bundled sample advisory dataset
(15 made-up advisories in the real dataset format):

```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json
```

Save an inventory as JSON for later comparison:

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan testdata/sites/bedrock --label=bedrock-demo --format=json > "$HOME/fleetrune-demo/bedrock-demo.json"
fleetrune validate "$HOME/fleetrune-demo/bedrock-demo.json"
```

Also check the Composer packages, and mark what attackers are known to use:

<!-- docs-check: exit 1 (a package is locked to a branch) -->
```sh
fleetrune scan testdata/sites/bedrock --include-composer \
  --advisories=testdata/advisories/sample-advisories.json \
  --advisories=testdata/advisories/sample-composer-advisories.json \
  --exploited=testdata/advisories/sample-exploited.json
```

To [find updates](docs/guides/find-updates.md) without an advisory, compare
against a local release file. Only `fleetrune-advisories fetch --source=releases`
downloads the public directories. It sends no installed plugin list.
Allow several minutes. The fetcher shows progress every 25 pages and
allows 30 minutes by default. The report shows the age and coverage of
the file. For core it also gives the newest release on the installed
branch when the file lists it.

```sh
fleetrune scan testdata/sites/standard --releases=testdata/advisories/sample-releases.json
```

To [compare core files](docs/guides/core-checksums.md), supply a local file for the installed release and locale, or a directory of files for a fleet.
Add `--fail-on=checksums` for exit 5 when a listed core file differs or is missing. A requested comparison with no matching file gives a partial scan (exit 1).
A different `version.php` also makes the scan partial. Exit 5 wins over 1.
Try the small example with the standard fixture.

```sh
fleetrune scan testdata/sites/standard --core-checksums=testdata/checksums/checksums-6.7.1-en_US.json
```

## Scan a real site

<!-- docs-check: skip (needs a real Wordfence API key and a real site directory) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
# In bash or zsh: paste your key and press Enter. It is not shown and not in the history
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
unset WORDFENCE_API_KEY
fleetrune-advisories fetch --source=releases --out-dir="$HOME/fleetrune/data"
fleetrune scan /var/www/example.com --include-composer \
  --releases="$HOME/fleetrune/data/releases.json" \
  --advisories="$HOME/fleetrune/data/wordfence.json" \
  --advisories="$HOME/fleetrune/data/osv-packagist.json" \
  --exploited="$HOME/fleetrune/data/cisa-kev.json"
```

The three files from `--source=all` are the vulnerabilities of WordPress, plugins and themes, those of
[Composer packages](docs/guides/check-composer-packages.md), and the list of vulnerabilities that
attackers are [known to use](docs/guides/known-exploited.md). Only the first needs the key.
The separate release fetch can take several minutes. Leave out that fetch
and `--releases` if you only want the vulnerability check.

How to get the key and what the data may be used for:
[get vulnerability data](docs/guides/vulnerability-data.md). Keep the dataset and
any saved reports outside the site directory; the scanner refuses a dataset
inside the directory it scans. Running directly on a production server is
supported, but the safer default is to [scan a copy](docs/guides/scan-a-snapshot.md).

More than one site? [Scan many sites](docs/guides/scan-many-sites.md), also on other servers,
and [every night](docs/guides/schedule.md), with a mail only when something is new.
With `FAIL_ON_INCOMPLETE=1`, the nightly job also reports gaps that appear or go away.
It checks Composer where there is a lockfile. Use `--include-composer` on a
site that should always have one.
For scheduled copies, [collect with a restricted key](docs/guides/collect.md).

## What a report looks like

`fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json`
(plugin and theme tables and the full attribution text trimmed):

```text
FleetRune report
WordPress 6.7.1 · standard layout · scanned 2026-12-15 07:39 UTC · FleetRune 0.3.1

! PARTIAL SCAN: 1 check is partial. Results below may be missing items; do not treat them as
  complete.
  - Vulnerability check (partial): Some installed versions could not be compared with the advisory
    data.

COVERAGE
  Inventory: complete
  Versions: 12 of 13 known, unknown: cache-control (must-use plugin). 1 must-use plugin has no version header.
  Vulnerability data: used (partial check) — core/plugins/themes: used [...]

VULNERABILITIES
  6 possible known vulnerabilities in 4 components: 1 critical, 2 high, 2 medium, 1 low.

  Work list
  - Update acme-premium (plugin) 3.1.0 → 3.2.0: 1 advisory, highest critical — check the plugin's
    origin first (its Update URI points elsewhere, so the name may match another plugin)
  - Update agency-tools (plugin) 2.0.0 → 2.0.1: 1 advisory, highest high
  - Update WordPress core 6.7.1 → 6.7.2: 2 advisories, highest medium
  - Update agency-base (theme) 4.2.0 → 4.2.1: 1 advisory, highest low

  COMPONENT                                       INSTALLED  CRIT  HIGH  MED  LOW  NO FIX  UPDATE TO
  acme-premium (plugin)                           3.1.0         1     0    0    0       0  3.2.0
  agency-tools (plugin,                           2.0.0         0     1    0    0       0  2.0.1
  agency-tools/agency-tools-cli.php)
  [...]
  WordPress core                                  6.7.1         0     0    2    0       0  6.7.2
  agency-base (theme)                             4.2.0         0     0    0    1       0  4.2.1

  Next step: update each component to the version under "Update to", or later, and scan again. That
  clears every finding here that has a fix.

  critical*     acme-premium (plugin) 3.1.0 · fixed in 3.2.0
                Unauthenticated Remote Code Execution
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000011?source=api-prod

  high          agency-tools (plugin, agency-tools/agency-tools-cli.php) 2.0.0 · fixed in 2.0.1
                Missing Authorization to Unauthenticated Settings Update
                CVE-2026-90010
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000010?source=api-prod
  [... three more findings ...]
  low           agency-base (theme) 4.2.0 · fixed in 4.2.1
                Authenticated (Contributor+) Stored Cross-Site Scripting via shortcode
                CVE-2026-90012
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000012?source=api-prod

  * Low confidence: the plugin declares its own update source (Update URI), so it may be a premium
    or forked plugin that only shares its slug with the one the advisory covers.

  Could not be checked: cache-control (must-use plugin). Its installed version is unknown or could not be
  compared, so it was not found safe; check it by hand.

  Advisory data: wordfence, 15 records, fetched 2026-12-15 00:00 UTC (7 hours before this scan),
  feed updated 2026-12-14 06:00 UTC.

PLUGINS (9)
  PLUGIN                             VERSION  REQUIRES              NOTES
  acme-premium                       3.1.0                          1 advisory (critical); custom
                                                                    update source
  agency-tools/agency-tools-cli.php  2.0.0    PHP 8.1+              1 advisory (high)
  [...]
  agency-loader                      1.0.0                          must-use
  cache-control                      unknown                        must-use

NOT COVERED BY THIS REPORT
  - Activation: whether each plugin or theme is active is not known. Inactive code can still be
    reachable.
  [...]

Attribution required by the advisory data source: Vulnerability data: Wordfence Intelligence.
  Copyright 2012-2026 Defiant Inc. [...]
```

The scan is "partial" (exit code 1) because the must-use plugin
`cache-control` has no version header and the dataset has an advisory for
it: FleetRune says it could not check it instead of calling it safe. The
second WordPress core finding is an advisory fixed on several release
branches; the report gives the lowest fixed version above the installed one
(6.7.2 for 6.7.1), not the oldest branch's fix. `agency-loader` is a
must-use plugin in a subfolder of `mu-plugins/`, as Bedrock's autoloader
loads them. The sample dataset has fixed dates (feed updated 06:00 UTC on
14 December 2026), so from 21 December 2026 it is older than the default
7-day limit and reports made with it say so.

What each part of a report means, for someone who did not run the scan:
[how to read a report](docs/start/read-a-report.md).

The same scan is available as `--format=json` (one schema-validated document
on stdout, for automation) and `--format=markdown` (for tickets and client
maintenance reports).

## What it reads and never reads

| Reads (only these, read-only) | Limit |
| --- | --- |
| `wp-includes/version.php` in the core directory | first 64 KiB; literal `$wp_version` and package locale (`$wp_local_package`) |
| `plugins/*.php` and `plugins/*/*.php` in the content directory | first 8 KiB of each, plugin headers only. Any PHP file directly in a plugin folder counts, also a plugin's own `config.php` |
| `mu-plugins/*.php` and `mu-plugins/*/*.php` | first 8 KiB of each; subfolder files are listed only with a `Plugin Name` header |
| `themes/*/style.css` (and `themes/*/*/style.css` where the first level has none) | first 8 KiB of each |
| `composer.lock` at the scan root, only with `--include-composer` | whole file, refused above 16 MiB |
| the `--advisories` dataset files, at most two, which must be outside the site | each refused above 256 MiB or 500,000 records |
| the `--releases` file outside every site | 32 MiB and 150,000 plugins and themes together |
| the `--exploited` list, which must be outside the site | refused above 8 MiB or 50,000 entries |
| the `--accepted` file, which must be outside the site | refused above 1 MiB or 5,000 entries |
| `--core-checksums` file or directory outside every site | 1,024 directory entries, 256 files and 32 MiB per run, each file up to 2 MiB and 10,000 entries |
| listed core files only with that flag, excluding `wp-content/` and `vendor/` | whole files, 16 MiB each (64 KiB for `version.php`), 128 MiB total |
| directory listings for plugins and themes | 10,000 entries per scan |

| Never reads |
| --- |
| the site's `wp-config.php`, `.env`, `auth.json`, `composer.json`, `vendor/`, `node_modules/` |
| the database, uploads, logs, caches, Git data |
| any other PHP file, or anything deeper than the patterns above |
| anything outside the scan directory (except the files named with `--releases`, `--advisories`, `--exploited`, `--accepted` and `--core-checksums`) |
| anything reached through a symbolic link below the scan directory; FIFOs, sockets and devices |

From plugin and theme headers only `Version`, `Requires PHP`,
`Requires at least`, `Template` and whether `Update URI` points away from
WordPress.org are kept. Names, descriptions, authors, URLs and licence keys
are read past and never output. The full policy, with every output field, is
in [data collection](docs/security/data-collection.md).
`fleetrune scan DIR --dry-run` prints the exact paths for a directory without
opening anything in it.

## The vulnerability check in six lines

1. FleetRune ships no vulnerability data. A separate program,
   `fleetrune-advisories`, downloads the Wordfence Intelligence feed with
   **your own free API key** (read from `WORDFENCE_API_KEY` only). Fetch on
   one machine you control and copy the dataset, never the key, to others.
2. It writes one normalized dataset file; it never reads website files.
3. `fleetrune scan --advisories=FILE` matches slugs and versions against that
   file offline, using PHP `version_compare` rules.
4. Findings are *possible* known vulnerabilities by version, with a
   confidence label; components it cannot compare are listed as "could not be
   checked", never as safe.
5. Reports carry the attribution the data's licence requires in every copy;
   keep it when you pass findings on. Licence summary, limits and
   false-positive cases: [vulnerability data](docs/guides/vulnerability-data.md)
   and [how matching works](docs/reference/matching.md).
6. Three sources need no key. OSV provides Composer advisories from the
   GitHub Advisory Database and OpenSSF. CISA lists vulnerabilities known
   to be exploited. An unmarked finding can still be exploited.
   Fetch [public releases](docs/guides/find-updates.md) separately with
   `--source=releases`.

## Fleet workflow in six lines

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/inventories" \
  --releases=testdata/advisories/sample-releases.json \
  --advisories=testdata/advisories/sample-advisories.json \
  testdata/sites/standard testdata/sites/bedrock testdata/sites/hostile
fleetrune fleet findings "$HOME/fleetrune-demo/inventories" --min-severity=high
fleetrune fleet updates "$HOME/fleetrune-demo/inventories"
fleetrune fleet find akismet "$HOME/fleetrune-demo/inventories" --version='<5.4'
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json
```

`scan-all` scans each directory in turn, writes one JSON inventory per site
into `--out` (`standard.json`, `bedrock.json`, ...), prints one status line
per site and then the fleet summary. Replace the fixture paths with your
site directories, or list them in a file with `--sites-file=FILE`
([examples/sites-fixtures.txt](examples/sites-fixtures.txt)). FleetRune never
searches for installations: only the directories you name are scanned.

When a new advisory arrives, [check the saved inventories](docs/guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
with `fleetrune rematch`. You need the new data and the
inventories. You do not need the sites. The reports keep the collection dates.
A rematch cannot confirm a fix. Use the original scans for upload.

Want an AI assistant to sort the findings? `fleetrune fleet brief` writes them without the names of
your sites, and `fleetrune fleet check-answer` checks what comes back. FleetRune itself has no AI in it and
sends nothing: [work with an AI assistant](docs/guides/ai-assistant.md).

## Exit codes, platforms and limits

- **Exit codes of `scan`:** 0 complete, 1 partial, 2 invalid usage,
  or a release file, dataset, exploited list, checksums or accepted file that cannot be used, 3 no WordPress layout found, 4 cannot scan, 5 a finding or core file meets your threshold,
  6 incomplete coverage with `--fail-on=incomplete`.
  Use `--fail-on=high,incomplete` to [stop a job on either](docs/guides/ci.md#require-complete-coverage).
  Findings alone do not change the code. Other commands differ: `validate` ends with 4 for an
  invalid file, also an accepted file. [All commands and scripts](docs/reference/exit-codes.md).
- **Findings without a fix** can be
  [accepted](docs/guides/accept-findings.md) with a reason and an end date: they stay
  in every report but do not trigger `--fail-on`, unless they are known to be exploited.
- **Platforms:** Linux and macOS, amd64 and arm64. On [Windows](docs/start/install.md#windows)
  build from `next` with `go build ./cmd/fleetrune`. Use
  `scan` on local NTFS. There is no Windows download or `scan-all`.
  [What was tested](docs/reference/limits-and-platforms.md#supported-platforms).
- **Limits** are fixed when the program is built. When one is hit the result
  says so; nothing is silently cut. [The list](docs/reference/limits-and-platforms.md#limits).
- **Speed:** with the full Wordfence dataset a scan takes about 0.3 seconds and
  15 MiB of memory on an Apple M4 Pro, for a site with 10 plugins or 1,000
  ([measurements](docs/reference/performance.md#measurements)).

## Security model in short

- One confined reader opens every file relative to a handle on the scan
  directory and refuses symbolic links anywhere below it, FIFOs, sockets and
  devices. Files are opened read-only.
- The scanner binary contains no network or subprocess code; a test fails the
  build if `net`, `os/exec`, the feed client or the uploader become dependencies, or if a
  raw socket or exec system call becomes reachable in the linked program.
- It never writes to a site. `scan-all` writes only into its `--out`
  directory, checked against each site by device and inode. For `rematch`,
  keep the new or empty `--out-dir` outside all sites. The command has no
  site paths to check. A link-graph test proves no other code can create,
  rename or remove files.
- File names, headers and dataset text are treated as hostile: bounded
  grammars, control characters removed, nothing raw in errors.
- It still runs with the permissions of the account that starts it. For an
  enforced read-only, no-network run, scan a sanitized snapshot in a
  container: [isolation](docs/security/isolation.md).

Residual risks (hard links, nested mounts, concurrent changes, account
permissions) are listed in the [threat model](docs/security/threat-model.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Documentation

The full index is [docs/README.md](docs/README.md).

| Section | What is in it |
| --- | --- |
| Start | [Install](docs/start/install.md), [tutorial](docs/start/tutorial.md), [read a report](docs/start/read-a-report.md), [upgrade](docs/start/upgrade.md) |
| [Guides](docs/README.md#guides) | Vulnerability data, many sites, [find updates](docs/guides/find-updates.md), [compare core files](docs/guides/core-checksums.md), affected sites, shared hosting, schedules, Composer packages, known exploited vulnerabilities, accepted findings, client reports, [AI assistants](docs/guides/ai-assistant.md), export, CI, [restricted collection](docs/guides/collect.md), snapshots, servers, [Cloud upload](docs/guides/upload-to-cloud.md) |
| [Reference](docs/README.md#reference) | [Cheat sheet](docs/reference/cheat-sheet.md), [commands](docs/reference/cli/_index.md), layouts, output, [exit codes](docs/reference/exit-codes.md), limits, formats, matching, [glossary](docs/reference/glossary.md) |
| [Security](docs/security/_index.md) | What is read and written, permissions, isolation, threat model |
| Help | [FAQ](docs/faq.md), [troubleshooting](docs/troubleshooting.md) |
| [Contributing](CONTRIBUTING.md) | [Architecture](docs/contributing/architecture.md), [building and testing](docs/contributing/build.md), [roadmap](docs/contributing/roadmap.md), [test layout](tests/README.md) |
| Project | [Examples](examples/), [jq cheat sheet](examples/jq-cheatsheet.md), [changelog](CHANGELOG.md), [security policy](SECURITY.md), [code of conduct](CODE_OF_CONDUCT.md) |

The binary documents itself too: `fleetrune help`, `fleetrune help
<scan|scan-all|rematch|report|fleet|validate|schema|advisories|accepted|exploited|brief|exit-codes|security|snapshots|ci>`,
`fleetrune scan --explain`, `--list-checks` and `--list-data-fields`.

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The only
third-party dependency is `golang.org/x/sys` (BSD-3-Clause), used by the
confined file reader and the output writer for `scan-all` and `rematch`. This
licence covers the code only: vulnerability data you download is licensed by its
provider; see [licence and attribution](docs/guides/vulnerability-data.md#licence-and-attribution).
