# FleetRune Scanner

FleetRune is a command-line tool that lists what is installed in a WordPress
site (core version, plugins, must-use plugins, themes and, if you ask,
Composer packages) by reading a small, fixed set of files, and matches that
list against a vulnerability dataset you downloaded beforehand. It runs
offline, executes nothing, never writes to the site and has no network code.
The only files it ever writes are the inventories `fleetrune scan-all`
saves into the output directory you name, which must be outside every site.
It is built for agencies that maintain tens to hundreds of WordPress sites
and want one inventory format for all of them.

It is not a malware scanner, a firewall, an update tool or a proof that a
site is secure. It cannot tell whether a plugin is active (that is in the
database, which it never reads), and it only knows about vulnerabilities that
are in the dataset you give it.

**Status:** pre-release software (0.1.0, unreleased). It has had no
external security audit. An internal adversarial test pass found one medium
and seven low-severity issues; all are fixed, and its test suite is in
[tests/security](tests/security/README.md).
Residual risks are listed in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md);
read that before running it on production servers.

**Deciding whether it may run on client servers?** Start with the one-page
[security overview](docs/SECURITY-OVERVIEW.md): what it reads and writes, how
that is tested, residual risks and a 15-minute trial.
**Received a report?** See [how to read it](docs/READING-A-REPORT.md).

## Quick start (60 seconds, from a clone)

You need Go 1.25 or newer (development uses Go 1.27.5). All files used below
are synthetic fixtures in this repository.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone https://github.com/fleetrune/fleetrune.git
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

### On a real site

<!-- docs-check: skip (needs a real Wordfence API key and a real site directory) -->
```sh
read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY   # free key (docs/ADVISORIES.md); paste it, press Enter
mkdir -p -m 700 ~/fleetrune
fleetrune-advisories fetch --source=wordfence --out="$HOME/fleetrune/advisories.json"
unset WORDFENCE_API_KEY
fleetrune scan /var/www/example.com --advisories="$HOME/fleetrune/advisories.json"
```

Keep the dataset and any saved reports outside the site directory. The
scanner refuses a dataset inside the directory it scans. Running directly on
a production server is supported, but the safer default is to scan a copy;
see [docs/RECIPES.md](docs/RECIPES.md#scan-a-remote-site-from-a-safe-snapshot).

## What a report looks like

`fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json`
(plugin and theme tables and the full attribution text trimmed):

```text
FleetRune report
WordPress 6.7.1 · standard layout · scanned 2026-12-15 07:39 UTC · FleetRune 0.1.0-dev

! PARTIAL SCAN: 1 check is incomplete. Results below may be missing items; do not treat them as
  complete.
  - Vulnerability check (partial): Some installed versions could not be compared with the advisory
    data.

VULNERABILITIES
  6 possible known vulnerabilities in 4 components: 1 critical, 2 high, 2 medium, 1 low.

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

  Could not be checked: plugin cache-control. Its installed version is unknown or could not be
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
[docs/READING-A-REPORT.md](docs/READING-A-REPORT.md).

The same scan is available as `--format=json` (one schema-validated document
on stdout, for automation) and `--format=markdown` (for tickets and client
maintenance reports).

## What it reads and never reads

| Reads (only these, read-only) | Limit |
| --- | --- |
| `wp-includes/version.php` in the core directory | first 64 KiB; only a literal `$wp_version = '...';` is used |
| `plugins/*.php` and `plugins/*/*.php` in the content directory | first 8 KiB of each, plugin headers only |
| `mu-plugins/*.php` and `mu-plugins/*/*.php` | first 8 KiB of each; subfolder files are listed only with a `Plugin Name` header |
| `themes/*/style.css` (and `themes/*/*/style.css` where the first level has none) | first 8 KiB of each |
| `composer.lock` at the scan root, only with `--include-composer` | whole file, refused above 16 MiB |
| the `--advisories` dataset file, which must be outside the site | refused above 256 MiB or 500,000 records |
| directory listings of the directories above | 10,000 entries per scan |

| Never reads |
| --- |
| `wp-config.php`, `.env`, `auth.json`, `composer.json`, `vendor/`, `node_modules/` |
| the database, uploads, logs, caches, Git data |
| any other PHP file, or anything deeper than the patterns above |
| anything outside the scan directory (except the dataset) |
| anything reached through a symbolic link below the scan directory; FIFOs, sockets and devices |

From plugin and theme headers only `Version`, `Requires PHP`,
`Requires at least`, `Template` and whether `Update URI` points away from
WordPress.org are kept. Names, descriptions, authors, URLs and licence keys
are read past and never output. The full policy, with every output field, is
in [docs/DATA-COLLECTION.md](docs/DATA-COLLECTION.md).
`fleetrune scan DIR --dry-run` prints the exact paths for a directory without
opening anything in it.

## Install

There is no published release yet. Build from source:

```sh
go build -trimpath -o bin/fleetrune ./cmd/fleetrune
go build -trimpath -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
```

Each command produces one static binary; copy it anywhere on your `PATH`.
With `make`, `make build` does the same with version stamping. A container
image can be built locally with `docker build -t fleetrune:dev .`
([docs/ISOLATION.md](docs/ISOLATION.md)). Cross-compiling and
reproducibility checks are in [docs/BUILD.md](docs/BUILD.md); replacing an
older version and removing FleetRune are in [docs/UPGRADE.md](docs/UPGRADE.md).

Planned for the first release and **not available yet**: prebuilt binaries
with checksums, signatures and provenance on GitHub Releases, container
images on GHCR, and a Homebrew cask. Until they exist, any download
claiming to be one of them is not from this project.

**macOS, once released:** the binaries are not signed with an Apple Developer
ID or notarized. The Homebrew cask therefore removes the quarantine mark from
FleetRune's two binaries after Homebrew has checked the archive's SHA-256,
which means macOS Gatekeeper does not check them. If you do not want that,
verify and install the archive by hand with `scripts/verify-release.sh`, or
build from source. Why, and the plan to replace it:
[docs/RELEASING.md](docs/RELEASING.md#homebrew-and-macos-quarantine).

## The vulnerability check in five lines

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
   false-positive cases: [docs/ADVISORIES.md](docs/ADVISORIES.md).

## Fleet workflow in six lines

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/inventories" \
  --advisories=testdata/advisories/sample-advisories.json \
  testdata/sites/standard testdata/sites/bedrock testdata/sites/hostile
fleetrune fleet findings "$HOME/fleetrune-demo/inventories" --min-severity=high
fleetrune fleet find akismet "$HOME/fleetrune-demo/inventories" --version='<5.4'
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json
```

`scan-all` scans each directory in turn, writes one JSON inventory per site
into `--out` (`standard.json`, `bedrock.json`, ...), prints one status line
per site and then the fleet summary. Replace the fixture paths with your
site directories, or list them in a file with `--sites-file=FILE`
([examples/sites-fixtures.txt](examples/sites-fixtures.txt)). FleetRune never
searches for installations: only the directories you name are scanned.

## Exit codes

| Code | `fleetrune scan` |
| --- | --- |
| 0 | Complete for every selected check. Findings do not change this unless `--fail-on` is given. |
| 1 | Partial: an inventory was written, but some check could not finish. The report says which and why. |
| 2 | Invalid usage, a missing or non-directory path, or an unreadable, invalid, oversized or misplaced advisory dataset. Nothing on stdout. |
| 3 | No supported WordPress layout found, or two found and none chosen. Nothing on stdout. |
| 4 | Cannot scan: the directory is `/`, your home directory or above it, cannot be opened, or the platform cannot confine reads (Windows). Nothing on stdout. Also: writing the output failed (full disk, closed pipe). |
| 5 | `--fail-on` was given and a finding is at or above that severity. The full report is still written; 5 wins over 1. |

`fleetrune scan-all` uses the same codes for the whole run, the most serious
one winning (5, then 4, then 1, then 0). `fleetrune fleet`, `validate` and
`fleetrune-advisories` have their own codes; see
[docs/USAGE.md](docs/USAGE.md#exit-codes).

## Platforms

| Platform | Status |
| --- | --- |
| Linux amd64, arm64 | Supported. Confinement uses `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)`, with an `O_NOFOLLOW` walk on kernels before 5.6. |
| macOS amd64, arm64 | Supported. Confinement uses `O_NOFOLLOW_ANY`. Developed and tested on macOS arm64; the amd64 build has not been run. |
| Windows | Builds, and `fleet`, `validate` and `schema` work, but `scan` refuses to run (exit code 4) because equivalent confinement is not implemented. Use WSL or a Linux container. |

Which versions were tested, and where: [docs/PERFORMANCE.md](docs/PERFORMANCE.md#tested-platforms).
With the full Wordfence dataset a scan takes about 0.3 seconds and 15 MiB of
memory on an Apple M4 Pro, for a site with 10 plugins or 1,000
([measurements](docs/PERFORMANCE.md#measurements)).

## Limits

Fixed at compile time; no flag or environment variable raises them.

| Limit | Value |
| --- | --- |
| Plugin and theme header read | first 8 KiB per file |
| `wp-includes/version.php` read | first 64 KiB |
| `composer.lock` | 16 MiB (larger files are refused, not truncated) |
| Directory entries listed per scan | 10,000 |
| Plugins + themes + Composer packages | 5,000 |
| Advisory dataset | 256 MiB, 500,000 records |
| Findings per inventory | 20,000 |
| JSON output | 8 MiB |
| Scan deadline | 30 seconds (checked between reads) |
| `--label` | 100 characters |
| Inventories per `fleet` command | 5,000 files |
| `scan-all --sites-file` | 1 MiB, 5,000 lines |

When a limit is hit the affected check becomes `partial` with reason
`limit_reached` (or the run fails closed); results are never silently cut.

## Security model in short

- One confined reader opens every file relative to a handle on the scan
  directory and refuses symbolic links anywhere below it, FIFOs, sockets and
  devices. Files are opened read-only.
- The scanner binary contains no network or subprocess code; a test fails the
  build if `net`, `os/exec` or the feed client become dependencies, or if a
  raw socket or exec system call becomes reachable in the linked program.
- It never writes to a site. `scan-all` writes only into its `--out`
  directory, which must be outside every site (checked by device and inode,
  not by spelling); a link-graph test proves no other code can create,
  rename or remove files.
- File names, headers and dataset text are treated as hostile: bounded
  grammars, control characters removed, nothing raw in errors.
- It still runs with the permissions of the account that starts it. For an
  enforced read-only, no-network run, scan a sanitized snapshot in a
  container: [docs/ISOLATION.md](docs/ISOLATION.md).

Residual risks (hard links, nested mounts, concurrent changes, account
permissions) are listed in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Documentation

| Document | For |
| --- | --- |
| [docs/SECURITY-OVERVIEW.md](docs/SECURITY-OVERVIEW.md) | One page for a security reviewer: what it reads and writes, how that is enforced and tested, residual risks, a 15-minute trial |
| [docs/READING-A-REPORT.md](docs/READING-A-REPORT.md) | How to read a report, for account managers and clients |
| [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md) | Tutorial: first inventory, Wordfence key, vulnerability report, second site, fleet summary |
| [docs/UPGRADE.md](docs/UPGRADE.md) | Upgrading, what happens to saved files, uninstalling |
| [docs/USAGE.md](docs/USAGE.md) | Every command, flag, format, environment variable, exit code and reason code |
| [docs/RECIPES.md](docs/RECIPES.md) | Task recipes: zero-day lookup, client reports, snapshots, cron, CI, jq, CSV, Bedrock, symlinked deploys |
| [docs/DATA-COLLECTION.md](docs/DATA-COLLECTION.md) | Exactly what is read and output, field by field |
| [docs/PERMISSIONS.md](docs/PERMISSIONS.md) | What access the scanner needs and how to give it less |
| [docs/ISOLATION.md](docs/ISOLATION.md) | High-assurance run: snapshot, container, verifying no network and no writes |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Assets, trust boundaries, threats, tests, residual risks |
| [docs/ADVISORIES.md](docs/ADVISORIES.md) | Dataset format, fetcher, Wordfence terms, matching rules, false positives and negatives |
| [docs/SCHEMA.md](docs/SCHEMA.md) | Inventory schema v1 for integrators |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Measured time and memory; tested operating systems, Go and WordPress versions |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Package map, data flow, import rules, adding a check |
| [docs/BUILD.md](docs/BUILD.md) | Building, testing, fuzzing, cross-compiling, reproducibility |
| [docs/FAQ.md](docs/FAQ.md) | Common questions |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Every error message, its cause and fix |
| [docs/ROADMAP.md](docs/ROADMAP.md) | What is in 0.1 and what is planned |
| [docs/RELEASING.md](docs/RELEASING.md) | How a release is made and checked |
| [tests/README.md](tests/README.md) | Test layout and acceptance criteria |
| [examples/](examples/) | Scripts and CI/systemd templates used by the recipes |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md) | Project policies |

The binary documents itself too: `fleetrune help`, `fleetrune help
<scan|scan-all|fleet|validate|schema|advisories|exit-codes|security|snapshots|ci>`,
`fleetrune scan --explain`, `--list-checks` and `--list-data-fields`.

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The only
third-party dependency is `golang.org/x/sys` (BSD-3-Clause), used by the
confined file reader and the writer of `scan-all`'s output directory. This
licence covers the code only: vulnerability data you download is licensed by its provider; see [docs/ADVISORIES.md](docs/ADVISORIES.md#licence-and-attribution).
