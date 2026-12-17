# Changelog

All notable changes to FleetRune are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/). The inventory
schema has its own version; see [compatibility policy](docs/reference/inventory-schema.md#compatibility-policy).

## [Unreleased]

Composer packages are checked for known vulnerabilities, findings that attackers are
known to use are marked and come first, and a finding you cannot fix can be accepted,
with a reason and an end date. `fleet diff` compares last night's scans with today's, and a
nightly script stays silent when nothing is new and nothing is checked less than before. The fleet summary works for hundreds of sites.
Guides and scripts cover sites on shared hosting and on many servers. A new, separate program,
`fleetrune-upload`, can send inventories to a hosted service; the scanner still has no network
code.

Without the new flags, scans find the same as in 0.1.2 and write the same JSON. Read the
next section before you upgrade: checks that could pass by mistake now fail, and
`scan-all` names some sites differently.

### What you may have to change

- **`fleet findings` with both `--min-severity` and `--fail-on` could pass when it should
  not.** It counted only the findings it printed, so
  `--min-severity=critical --fail-on=high` ended with exit code 0 although high
  findings were open. `--fail-on` now counts every finding. All earlier versions are
  affected. If you use both flags in a script, run the check again. `scan` and
  `scan-all` were not affected.
- **`fleet findings --fail-on` could pass for a site that was never checked**: for an
  inventory scanned without `--advisories`, and for a partial scan. It now ends with
  exit code 1 in both cases, as `scan` does for a partial scan, and names the sites on
  stderr. Findings at the threshold still give 5, and without `--fail-on` the exit
  code does not change. All earlier versions are affected. A script that treats every code except 0
  as a failure can now fail on a partial scan.
- **The same command ends with 1 when Composer packages of a site were listed but not
  checked.** This concerns you if you scan with `--include-composer`: add the new
  Composer dataset, or leave the flag out. `scan --fail-on` still ends with 0 for such a
  site, and its report says that the packages were not checked.
- **`fleet findings --fail-on` could also pass when a folder you named had no inventories**: an
  empty folder, or one with only symbolic links, hidden files or names such as `a.JSON`. All
  `fleet` commands now name such a folder on stderr and end with exit code 1. All earlier
  versions are affected.
- **`fleet diff` on two files could call a finding resolved when the second scan had not
  checked the component**: the plugins folder could not be read, a plugin was replaced by a
  symbolic link, it had no version any more, the package was on a branch, or `composer.lock` was
  missing or broken. All earlier versions are affected for plugins and themes. Such findings are now
  counted and listed as "could not be checked now". In JSON they moved from `findings_resolved` to the new
  field `findings_unconfirmed`, in CSV the change is `finding_unconfirmed`.
- **The same command listed components as removed or added when one scan could not read them**, for
  example every plugin when the plugins folder was not readable. All earlier versions are affected. They
  are now "not seen now" or "not known before". In JSON they moved from `removed` and `added` to the new
  fields `not_seen_now` and `not_known_before`, in CSV the change has these names.
- **`scan-all` with an `--out` that already has inventories** left the old inventory of a site in place when
  the site could not be scanned, so the fleet views took it for today's. It is now renamed to
  `LABEL.json.old`, which the views do not read, and stderr says so.
- **Copy `examples/snapshot-rsync.sh` again if you scan copies of sites.** Earlier versions left
  out every folder called `uploads` or with a name that ends in `.log` or `.sql`, also directly
  under `plugins` and `themes`. Such a plugin was missing from the copy and from the report
  without a word. A file with the same size and time as its old copy was not copied again, and a
  SOURCE without the slash at its end gave an empty copy. The script now compares the copy
  with the listing of the source, and fails instead of leaving something out. It copies every
  file in each run, and replaces DEST as a whole: DEST can hold only files that the script
  itself puts there.
- **An advisory dataset without records is refused** (exit code 2), by the scanner and by
  `fleetrune-advisories`. It used to give "no known vulnerabilities matched" for every site.
- **Default labels and file names of `scan-all`** no longer depend on the order of the
  sites. Before, two directories named `public_html` became `public_html` and
  `public_html-2`, and one site's result could be stored under the other's name when
  the list changed. Now a common directory name (`public_html`, `httpdocs`, `htdocs`,
  `html`, `www`, `web`, `public`, `wordpress`, `wp`, `site`, `current`), or one that two
  sites of the run share, gets the name of the directory above in front:
  `/home/bakery/public_html` is `bakery-public_html`. Sites that still cannot be told
  apart stop the run with exit code 2, also when one directory is given twice. Sites with
  a label in `--sites-file` keep it
  ([rules](docs/reference/cli/scan-all.md#labels-and-file-names)).
  **What to update:** scripts and saved lists that name files such as
  `public_html.json`; and for the first `fleet diff` or
  comparison with older inventories, name the old and the new file yourself. Old
  files stay in a reused `--out`: delete them, or the site is counted twice. The label
  can now contain the name of a client or an account.
- **Upgrade the machines that run `fleet` and `validate` before you use the new flags.**
  Scans with `--accepted`, `--exploited` or a dataset for Composer packages write
  inventory schema 1.1, which FleetRune 0.1 refuses. Other scans still write 1.0, and
  this version reads both.
- **The text of `fleet summary`, `find` and `findings` has changed**, as have some warnings on
  stderr: those about a partial scan now name the component. Also without new flags, `summary` and
  `findings` name the sites whose Composer packages were listed but not checked, and `findings`,
  `find` and `components` those that were only partly checked or have a list that is missing or
  incomplete. Scripts should read JSON or CSV.
- **With `--format=csv` and `--format=json`, the fleet views write what they cannot answer to
  stderr**: the sites that were not, or only partly, checked, and how many findings
  `--min-severity` leaves out. stdout holds only the CSV or JSON, as before. A job that treats any line on stderr
  as a failure needs a look.
- **CSV of the fleet views has more columns**: at the end in `summary` and `find`, and
  before `attribution`, which stays last, in `findings` and `diff`. Read columns by
  name, not by position.

### Added

- **Known vulnerabilities of Composer packages.** `--advisories` can be given twice: with
  the Wordfence dataset, and with one made from the OSV export for Packagist (GitHub
  Advisory Database and OpenSSF malicious packages). With `--include-composer`,
  vulnerable packages then appear next to plugin findings in every format, for
  `--fail-on`, the accepted file and the fleet views. Development packages are included
  and marked. A package locked to a branch is listed as not checked. A vulnerability
  that both datasets report, with the same CVE number, for a plugin installed through
  Composer is one finding ([guide](docs/guides/check-composer-packages.md)).
- **What is new since the last scan.** `fleet diff` also takes two directories and compares the
  sites by label. `--new-only` leaves out what got better, `--min-severity` filters by level, and
  `--fail-on` ends with exit code 5 when something new is at the level or became known to be
  exploited, and with 1 when less was checked than in the old scan: a site is missing or not
  compared, is partial for a new reason, or has a finding that could not be checked again. A gap that
  both scans have is named and does not change the exit code. When nothing is new the output is one
  line ([reference](docs/reference/cli/fleet.md#two-directories)).
- **`fleetrune report FILE`** shows a saved inventory as the report that `scan` printed, as text or
  Markdown ([reference](docs/reference/cli/report.md)).
- **Known exploited vulnerabilities.** `--exploited=FILE` for `scan` and `scan-all` marks
  findings that are in CISA's catalogue and puts them first, in every format and fleet
  view. `--fail-on=exploited` stops a pipeline on those alone,
  `--fail-on=high,exploited` on both
  ([guide](docs/guides/known-exploited.md)).
- **Accepted findings.** `--accepted=FILE` for `scan` and `scan-all`: a file of findings
  you have reviewed and accepted, each with a reason and an expiry date at most 12 months
  ahead, optionally for named sites only. They stay in every report, in a
  section of their own, and do not count for `--fail-on`. From the day after the
  expiry date (UTC) they count again and the report says so. A finding that is known to be
  exploited counts too, unless its entry has `"accept_exploited": true`
  ([guide](docs/guides/accept-findings.md)).
  - A warning names entries that matched nothing, and entries that cover
    more than one installed component of a site. `scan-all` also warns when an entry was
    used because it names a label that `scan-all` made itself. A file that is
    invalid, unreadable, too large or inside a scanned directory stops the scan with
    exit code 2.
  - `fleet summary`, `find` and `findings` show accepted findings apart from the open
    ones, and no longer count an acceptance that has run out since the scan.
    `fleet diff` shows findings that were accepted, and acceptances that expired or
    were withdrawn.
  - `fleetrune validate` also checks an accepted file, and says how many of its entries
    are current, expire within 30 days or have expired.
  - There is an example, `examples/accepted.json`, and both CI templates take the
    optional variable `FLEETRUNE_ACCEPTED`.
- `fleetrune-advisories` has the sources `osv-packagist` and `cisa-kev`, which need no
  key, and `fetch --source=all --out-dir=DIR` gets every source in one step. When one
  fails, its old file and the other sources are not affected.
- **`fleetrune-upload`** sends inventories to FleetRune Cloud, a hosted service that
  is **not publicly available yet**. It shows what would be sent and sends
  nothing without `--send`. A sites file says which report belongs to which site.
  The label, the Composer packages with the findings about them, and the reasons of
  accepted findings can be left out; a report with one of the last two is not sent before
  you decide. The service takes inventory schema 1.0 only for now
  ([guide](docs/guides/upload-to-cloud.md)).
- A guide for [sites on shared hosting](docs/guides/shared-hosting.md), for
  freelancers and small agencies without a server of their own.
- Scripts for a list of sites, on this machine and on other servers. They keep everything in
  [one folder](docs/start/install.md#one-folder-for-everything).
  - `examples/check-sites.sh` copies and scans every site with one command. It uses the Composer
    dataset, the list of known exploited vulnerabilities and `accepted.json` when they are there.
  - `examples/nightly.sh` runs it, compares the result with the last one, and prints only what is
    new and high, critical or known to be exploited, and what could not be checked that was
    checked before, so that cron or systemd sends a mail only then
    ([guide](docs/guides/schedule.md)).
  - `examples/snapshot-sftp.sh` copies what a scan needs over SFTP, for hosts without `rsync`.
  - Every script explains itself with `--help`.
- `fleet summary`, which `scan-all` prints too, names the acceptances that run out within 30 days.
- `--min-severity` takes the values of `--fail-on`: `exploited`, alone or with a level.
- Both copying scripts name WordPress sites they find in folders of the one they
  copy, such as `public_html/blog`. Those need a copy of their own.
- A [glossary](docs/reference/glossary.md), and what to change
  [when you come from 0.1](docs/start/upgrade.md#from-01-to-02).
- The topics `accepted` and `exploited` in `fleetrune help` and `fleetrune schema`.

### Changed

- **Both CI templates are new.** They fetch every source, check Composer packages, fail on high,
  critical and known exploited findings, and have every setting at the top. When a fetch fails
  they go on with the data of an earlier run, and fail when that is older than 7 days
  ([guide](docs/guides/ci.md)). Copy them again.
- The systemd units use `/var/lib/fleetrune/data` and `nightly.sh`, and the list of sites is
  `/var/lib/fleetrune/sites.txt`. The fetch can write only into `data`
  ([what to change](docs/start/upgrade.md#from-01-to-02)).
- **`fleet summary` is made for many sites.** It starts with the critical and high findings and how many
  sites have them, shows the vulnerable components before the long table, names at most ten sites in a
  sentence, and keeps a site with a name of up to 40 characters on one line. It says how many findings are repeats: a plugin with several
  main files has one for each. `fleet findings` names such a plugin's files once, not once for each site.
- `fleet find` without a match says how many inventories it searched and what to try. A version
  such as `5.x` is refused with a suggestion.
- Warnings about a partial scan name the components without a usable version.
- Common mistakes get an answer: a mistyped command or flag, a `~` that the shell did not replace (also in a
  sites file, with the line), the arguments of `fleet find` in the wrong order, a folder that only
  holds dated folders, a feed that still has to be converted, `wp-content` or a folder of sites given to
  `scan`, and an `--out` whose parent directory does not exist.
- Tables never break a header in the middle of a word, and fit a terminal of 40 columns. `fleet diff` has
  the title of a finding below its row, so that names, IDs and titles stay in one piece.
- Text and Markdown reports print the advisory ID of a finding whose link does not
  contain it.
- Inventory schema 1.1 adds three fields at the top and nine in each
  finding ([list](docs/reference/inventory-schema.md#what-11-adds)). Dataset format 1.1 is
  written only for Composer packages: Wordfence datasets are still 1.0, and existing ones
  work as before.
- JSON of the fleet views gains fields: `accepted_findings` and
  `expired_acceptances` in `summary`, `accepted_findings` in `find` and `findings`,
  `findings_accepted`, `acceptances_expired` and `acceptances_withdrawn` in `diff`,
  and the new inventory fields in every finding. Also new are `acceptances_expiring`,
  `sites_with_critical_or_high` and `findings_repeated` in `summary`, `inventories_searched` and
  `sites_with_other_versions` in `find`, `findings_left_out` and `partly_checked` in `findings`,
  `findings_unconfirmed` in `diff`, `incomplete_lists` in `find` and `components`, and `not_checked` in
  `components`. With `--type=any`, `not_checked` in `find` now also has the sites without a list of Composer packages. For Composer packages and exploited
  vulnerabilities there are more, such as `composer_checked`,
  `composer_listed_not_checked`, `known_exploited` and, in `diff`,
  `findings_now_exploited` and `acceptances_suspended`.
- When two sites are given the same label, the warning of `scan-all` says that the
  order of the list decides which file is which.
- `scan --dry-run` also says whether an accepted file and a list of exploited
  vulnerabilities would be read.
- The documentation site has fixed copies of the new schemas, `inventory-v1.1.json`,
  `advisories-v1.1.json` and `exploited-v1.0.json`.
- The release archives and the Homebrew cask will hold three programs instead of
  two. `scripts/verify-release.sh` accepts the old and the new contents.

### Fixed

- A site with a plugin `foo.php` and a must-use plugin `foo.php` in different versions could not
  be scanned with `--advisories`: the scan stopped with an internal error. Each is now compared
  with its own version. All earlier versions are affected.
- A cell of the CSV output that starts with the full-width form of `=`, `+`, `-` or `@` gets the
  same protection against spreadsheet formulas as the plain one.

## [0.1.2] - 2026-12-16

Clearer fleet tables and better CI examples. Scans find the same as in 0.1.1,
and JSON and CSV output is unchanged. If you copied a CI example, copy it again.

### Added

- `examples/accepted-gate.jq`: a CI job can pass when every high or critical
  finding is on a list you have reviewed, each with a reason and an end date.
- Guides for sites on many servers, comparing the whole fleet between two dates,
  reading scheduled results and getting an alert.

### Changed

- `fleet summary` and `fleet find` write a site name that does not fit its
  column on a line of its own above the row. It used to be broken over several
  short lines.
- The GitLab CI example says why the job failed, and neither CI example keeps an
  empty inventory file after a scan that could not run.
- The GitHub Actions example keeps the advisory dataset for the day also when
  the job fails on findings. It used to fetch it again on every such run.
- The GitLab CI example runs its jobs only on the default branch, because a
  protected variable reaches no other branch.
- `fleet find` refuses a second `--version` (exit code 2) and says to run one
  command per comparison. It used to keep only the last one without a word.
- The help says that only lines starting with `#` are comments in a sites file,
  and that `fleetrune-advisories inspect` exits 0 on a stale dataset.
- Programs built from source report `0.2.0-dev` instead of `0.1.0-dev`.

### Fixed

- All counts in text and Markdown output have thousands separators (`1,234`).
  Some did not, such as the severity counts in the headline and every number in
  the fleet tables. JSON and CSV are unchanged.
- Three integration tests failed on a slow machine because they measured
  elapsed time.
- The snapshot guide says how paths work with a key restricted by `rrsync`; its
  example path would have failed with such a key.

## [0.1.1] - 2026-12-16

The programs are the same as in 0.1.0. Use this version: its release is
complete.

### Fixed

- The release of 0.1.0 stopped at the Homebrew cask. Its files and images are
  signed, but have no build provenance, so `scripts/verify-release.sh`
  rejects them, and the cask is missing.
- The release workflow checks the Homebrew token before it publishes
  anything, and creates the build provenance even if the cask fails.
- The cask could not have been installed: its step that removes the
  quarantine mark was written in a form Homebrew refuses.
- `make release-check` also rehearses publishing, against a stand-in for
  GitHub. It finds both mistakes.

## [0.1.0] - 2026-12-15

First release.

### Added

- `plugins/hello.php` (Hello Dolly as bundled with WordPress) is also
  matched against the advisory slug `hello-dolly`; the finding keeps the
  inventory's slug `hello`.
- `fleetrune scan DIR`: offline, read-only inventory of one WordPress
  site: core version, plugins (folder and single-file), must-use plugins
  (including subfolders loaded by Bedrock's autoloader), themes (including
  grouped themes), layout (standard, Bedrock, custom via
  `--core-dir`/`--content-dir`).
- `fleetrune scan-all --out=DIR [--sites-file=FILE] SITE_DIR...`: scans a
  list of sites one after the other and writes one inventory per site into
  `--out` (0700 directory, 0600 files, atomic), which must be outside every
  site; prints a status line per site and a fleet summary. Exit precedence
  5 > 4 > 1 > 0. Replaces `examples/scan-all.sh`.
- `--include-composer`: Composer packages (name, version, group) from
  `composer.lock`.
- `--advisories=FILE`: offline matching of core, plugins and themes
  against a local advisory dataset, with PHP `version_compare` semantics,
  confidence labels, `undetermined` components, a staleness limit
  (`--max-advisory-age`, default 7 days, applied to both the fetch time and
  the feed's last update) and `--fail-on` (exit 5). Findings show the
  lowest fixed version above the installed one, so multi-branch fixes
  (WordPress 5.8 -> 5.8.3) are right. Advisories without a severity rating
  are shown last as informational notices and never counted.
- Output formats: text, JSON (inventory schema 1.0) and Markdown; `--label`
  to name a site; advisory `title` in findings.
- `--dry-run`, `--explain`, `--list-checks`, `--list-data-fields`.
- Partial results with stable reason codes and per-check counts of
  refused entries (`checks[].skipped`); `advisories.stale`; exit codes 0
  to 5.
- Confined file access: `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`
  on Linux, `O_NOFOLLOW_ANY` on macOS, refusal elsewhere; refusal of `/`
  and the home directory; fixed size, count and time limits.
- `fleetrune fleet summary|findings|components|find|diff` over saved
  inventories, in text, Markdown, CSV (formula-safe) and JSON.
- `fleetrune validate`, `fleetrune schema inventory|advisories`,
  `fleetrune help` with topics (advisories, ci, exit-codes, security,
  snapshots).
- `fleetrune-advisories fetch|convert|inspect`: Wordfence Intelligence v3
  feed to FleetRune dataset, key from `WORDFENCE_API_KEY` only; `inspect
  --max-age` says which staleness rule applies. Exit 6 when the dataset
  cannot be written; Ctrl-C/SIGTERM leaves no temporary file.
- JSON Schemas for the inventory and the dataset.
- Dockerfiles for scratch-based scanner and fetcher images; `make repro`
  reproducibility check; `make guard` import and symbol check; release
  tooling for signed archives, SBOMs, provenance and images.
- Documentation in `docs/` and examples in `examples/`.
- Text and Markdown reports start the vulnerability section with an action
  table, one row per component, the worst first: installed version, findings
  by severity, findings without a fix, and the version to update to. That
  version is checked against the affected ranges of the findings it should
  clear; where one still covers it, the table says "at least".
- `scan --all-findings`. The text report details at most three findings per
  component by default and counts the rest by severity; Markdown and JSON
  are always complete. A WordPress 5.8 site with 15 plugins and 283 findings
  went from 1,476 lines to 277.
- The report headline and `fleet summary` say how many findings have no fix
  (`findings_without_fix` in JSON and CSV).
- `scan-all --dry-run` prints, per site, the layouts looked for, the paths
  that would be read and the output file name, and opens nothing.
- `fleetrune validate` takes several files and directories.
- `--advisories` may be a symbolic link, such as `advisories.json` to a dated
  file. The file it leads to is what is checked, also for being outside the
  scan directory.
- `fixed_version_branch_dependent` in findings, "branch fix" in reports: the
  fix shown is for the installed branch, and newer branches have their own.
- Reason code `special_file` for FIFOs, sockets and devices among the
  plugins or themes (was `unsafe_entry`).
- `make strace` (system-call trace), `make schema-check` (real output against
  the schemas with an independent validator) and `make release-check` (a
  release rehearsal that publishes nothing); the first two also run in CI.
  `scripts/verify-release.sh --snapshot` checks an unsigned local build.
- [Releasing](docs/contributing/releasing.md): the release checklist, and what
  only a real release exercises.

### Changed during the pre-release (affects earlier builds from source)

- `scan-all --out` refuses (exit 2) a directory that belongs to someone else,
  is writable by group or others, or that another user could rename.
- A dataset dated more than 24 hours after the scan counts as stale.
- Text and Markdown list names in natural order (`plugin-2` before
  `plugin-10`); JSON and CSV keep byte order.
- `fleet findings` and `fleet diff` as CSV have a last column `attribution`,
  so that a file passed on carries the notice the data source requires;
  `fleet summary` as CSV has a last column `findings_without_fix`.
- The documentation enters the API key with `read -rs`, which keeps it out of
  the shell history, and summarises the Wordfence Intelligence terms: what
  copies must keep, and that the key must not be shared or put on a client's
  server.
- Version: both programs report one version, `0.1.0-dev` for a source
  build, set with `-ldflags "-X github.com/fleetrune/fleetrune/internal/buildinfo.Version=..."`
  (was `main.version`; `fleetrune` used to print `dev`).
- Dataset format: records have `fixed_versions` (array) instead of
  `fixed_version`. Datasets written by earlier builds are refused; recreate
  them with `fetch` or `convert`.
- Inventory schema 1.0 gained the required fields `advisories.stale` and
  `checks[].skipped`; inventories from earlier builds fail `validate`.
  Re-scan.
- `fleetrune validate` also checks that findings and undetermined entries
  match the component lists and names the JSON path of the first problem.
- Error messages: `<program>: error: <message>` with indented hints; the
  exit code is no longer printed. Scan warnings name the site (label, or the
  directory's base name in `scan-all`) and count refused entries.
- `fleet find` without `--type` searches plugins (Composer packages when the
  query contains `/`), not every type; `--version=8.2` means `=8.2`, and a
  malformed version is a usage error.
- `fleet` summary status words are `complete`/`partial` in every format;
  the CSV column `unrated` is now `informational`; every view prints the
  dataset attribution (CSV: also on stderr).
- `fleet diff` warns when the labels differ or BEFORE is newer than AFTER.
- `fleet` and `fleetrune-advisories` with no arguments print their help on
  stderr and exit 2.
- Every command exits 4 with "could not write the output" when stdout
  cannot be written (full disk, closed pipe); both programs ignore SIGPIPE
  so this is reported instead of a silent kill.
- `--include-composer` on a site without `composer.lock` gives composer
  `skipped not_found` instead of a partial scan; `"packages": null` counts
  as missing.
- A theme folder with `style.css` but no `Theme Name` is listed; a folder
  with no `style.css` produces no record and no `malformed`.
- `COLUMNS` applies to help pages as well as reports.
- Record numbers in dataset errors count from 1 everywhere.
- `examples/scan-all.sh` was removed (use `fleetrune scan-all`);
  `examples/snapshot-rsync.sh` copies must-use plugin subfolders and warns
  about symlinks; the systemd unit uses `scan-all`.
- `tests/security` is Unix-only (build constraint), so `GOOS=windows go
  vet ./...` passes.
- `make docs-check` runs the commands in every Markdown file in a sandbox
  and checks links and anchors; CI runs it on Linux and macOS.
- The documented `mkdir` commands use `-m 700`. With umask 002 the old ones
  made group-writable directories, which `scan-all --out` refuses.
- Documentation: a [security overview](docs/security/_index.md) for
  reviewers, [how to read a report](docs/start/read-a-report.md),
  [upgrading and uninstalling](docs/start/upgrade.md), and
  [measured performance](docs/reference/performance.md) with the
  [tested platforms](docs/reference/limits-and-platforms.md#tested-platforms).
- `docs/` is split into `start/`, `guides/`, `reference/`, `security/` and
  `contributing/`, with an index in [docs/README.md](docs/README.md). The old
  files, such as `USAGE.md` and `ADVISORIES.md`, are gone. `make docs-check`
  now requires every page to be reachable from the index or the README.

### Fixed after the first run against the live feed (15 December 2026)

- The dataset kept at most 64 fixed versions per record and dropped the
  oldest silently. Three Jetpack records have more, so Jetpack 5.2.0 was told
  7.6.4 instead of its own branch's fix. The limit is now 1,024, and `fetch`
  and `convert` warn if a record exceeds it. Recreate the dataset to get the
  missing versions.
- HTML entities in advisory titles (`&amp;`) are decoded, once and before
  control characters are removed.

### Fixed after the release candidate v0.1.0-rc.1

- `go install github.com/fleetrune/fleetrune/cmd/...@REF` works. It failed
  for every version, also in the CI examples, because Go refuses to pack a
  test fixture with a hostile file name. `make go-install-check` tests it.
- Programs installed that way report the installed version, not `0.1.0-dev`.
- `digests.txt`, with the digests of the container images, is attached to the
  release.

### Fixed after testing on real sites (15 December 2026)

- A `Requires PHP` or `Requires at least` header in words no longer makes a
  scan partial (exit 1). "5.6 or later", as in Classic Widgets 0.3, and
  "5.6+" are read as `5.6`; other text gives `null`.
- `examples/snapshot-rsync.sh` no longer leaves files the scanner does not
  read, such as old plugin archives in `plugins/`, in the snapshot.

### Fixed in the final pre-release review

- The inventory schema did not validate the five entries of `checks`
  (`prefixItems` combined with `items`), and allowed three reasons in
  `checks[].skipped` where the program can give four. Found with an
  independent validator.
- `inspect ~`, `validate ~` and similar commands printed the name of the home
  directory, which is usually the user name. It is shown as `~`. An absolute
  path typed where a command or topic belongs (`fleetrune /home/me/site`) is
  shown by its base name in the error message.
- Tests that judged speed by the wall clock failed on a busy machine; they
  now check the limits the program reports.

- Text tables never cut a cell any more: a long note, requirement, name or
  title continues on the next line (names and versions give up width
  last). At 100 columns the plugins table used to show `custom u…`; at 60
  columns two plugin entries of one folder became indistinguishable.
- Help pages at narrow widths (`COLUMNS` below about 80) no longer break
  the continuation line of a shell command or merge two exit-code lines.
- `fleet findings` counted a site once per plugin file: a folder with two
  plugin files on one site read "2 sites: acme 2.0.0, acme 2.0.0". It now
  reads "1 site: acme 2.0.0 (folder/a.php, folder/b.php)".
- `fleet summary --format=json|csv` printed the inventory file path as
  given, including absolute paths (which name your home directory). An
  absolute path is now shown by its base name, as everywhere else.
- `scan-all --out`: the output directory is opened once and every file is
  created and renamed relative to that handle, so replacing the `--out`
  path with a symlink into a site while the run is in progress no longer
  redirects the writes. The inside-a-site check is repeated on the opened
  directory. The directory is synced after each rename.
- Advisory matching ignores ASCII letter case in slugs (a plugin folder
  `Akismet` matches advisories for `akismet`). The documentation wrongly
  said grouped themes (`themes/group/theme`) are never matched; they are
  matched on the theme's folder name.
- Wording: "plugins check failed" instead of "check is failed"; a missing
  `composer.lock` with `--include-composer` says so; `inspect` prints
  `--max-age=36h` as "36 hours", not "36h0m0s"; `fleet components --drift`
  no longer says "1 plugins and themes ... 1 with version drift".
- `TestUnsafeRootWithoutHome` failed for a non-root user on Linux (`/root`
  is not readable there); the link-graph test also recognises the
  `os.Root` write helpers.

### Security

Every problem found in an internal adversarial test pass was fixed or
accepted; its tests are in `tests/security`. There has been no external audit.
In short: site names are sanitized in every fleet view and format; "dataset
inside the scan directory" is checked by device and inode; JSON whitespace is
bounded; matching runs under the deadline with a comparison budget and fails
closed; Markdown autolinks are neutralised; the home guard no longer depends
on `$HOME` alone; files outside the root are opened non-blocking without
following symlinks; stdout write errors exit 4 everywhere; `make guard` and
new tests check the linker's call graph for raw socket, exec and write calls;
`--label` refuses all Unicode format characters; the fetcher cleans up on
interrupt; an over-long path gets its own message; `"packages": null`; flag
values starting with `-`, `/System/Volumes/Data`, chunked directory reads in
`fleet` and documented runtime variables.

### Known issues

- The fetcher has been run against the live Wordfence API once (15 December
  2026, 49,954 records;
  [what was checked](docs/reference/advisory-dataset.md#tested-against-the-live-feed)). The
  sites of that test were assembled from real releases, not client sites.
- With Wordfence data no site is without findings, and `--fail-on=medium`
  always exits 5: CVE-2017-14990 covers every WordPress version and has no
  fix. Use `--fail-on=high`.
- Residual risks accepted in the
  [threat model](docs/security/threat-model.md): hard links and nested
  mounts inside a site, a doctored but valid dataset, one system call
  blocked in the kernel (hung NFS) not interrupted by the deadline.
- `scan-all` has no per-site `--core-dir`/`--content-dir`; scan such sites
  with `fleetrune scan`. An interrupt during `scan-all` can leave one hidden
  `.fleetrune-*.tmp` file in `--out`.
- No external security audit has been done.

[Unreleased]: https://github.com/fleetrune/fleetrune/compare/v0.1.2...main
[0.1.2]: https://github.com/fleetrune/fleetrune/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/fleetrune/fleetrune/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/fleetrune/fleetrune/releases/tag/v0.1.0
