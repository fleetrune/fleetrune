# Roadmap

What each version contains, and what is planned. **Plans are plans:** nothing below
"Planned" exists yet, dates are not promised, and priorities may change.

## 0.1 (released)

Scanner (`fleetrune scan`):

- Standard and Bedrock layout detection; `--core-dir`/`--content-dir`
  overrides; refusal of ambiguous trees.
- WordPress core version, plugins (folder and single-file), must-use
  plugins (including subfolders loaded by Bedrock's autoloader), themes
  (including one level of grouping), with WordPress's own header rules.
- Optional Composer packages from `composer.lock` (`--include-composer`).
- Offline vulnerability matching for core, plugins and themes against a
  local dataset (`--advisories`), PHP-compatible version comparison,
  per-branch "fixed in" versions, confidence labels, `undetermined`,
  staleness (fetch and feed age), informational notices, `--fail-on`.
- Text, JSON (schema 1.0) and Markdown output; `--label`; `--dry-run`,
  `--explain`, `--list-checks`, `--list-data-fields`.
- Confined read-only file access on Linux (`openat2`) and macOS
  (`O_NOFOLLOW_ANY`); fixed limits; partial results with reason codes;
  exit codes 0 to 5.

Fleet and tooling:

- `fleetrune scan-all`: scan a list of sites into one directory of
  inventories and print a fleet summary.
- `fleetrune fleet summary|findings|components|find|diff` over saved
  inventories, in text, Markdown, CSV and JSON.
- `fleetrune validate`, `fleetrune schema`, built-in help topics.
- `fleetrune-advisories fetch|convert|inspect` for the Wordfence
  Intelligence v3 feed (run against the live feed once, see
  [what was checked](../reference/advisory-dataset.md#tested-against-the-live-feed)).
- Dockerfiles for scratch-based scanner and fetcher images; reproducible
  builds (`make repro`); releases with signed archives and images, SBOMs,
  build provenance and a Homebrew cask (complete since 0.1.1).
- Examples: sites file for `scan-all`, safe rsync snapshot, CI templates
  for GitHub Actions and GitLab CI, systemd units.

The problems found in an internal adversarial test pass have been fixed or
explicitly accepted (see [Threat model](../security/threat-model.md)). An external audit
is wanted but not scheduled.

## 0.2 (released)

- `--accepted=FILE` for `scan` and `scan-all`: findings you have reviewed and
  accepted, each with a reason and an expiry date, stop triggering `--fail-on` but
  stay in every report ([guide](../guides/accept-findings.md)).
- [Composer packages](../guides/check-composer-packages.md) in `composer.lock` are checked
  against the OSV export of the GitHub Advisory Database and a list of malicious packages, which
  needs no key.
- `--exploited=FILE`: findings that are in CISA's catalogue of
  [known exploited vulnerabilities](../guides/known-exploited.md) are marked and come first, and
  `--fail-on=exploited` stops a pipeline on those alone.
- `fleetrune-advisories fetch --source=all` fetches all of it in one step.
- `fleetrune report` shows a saved inventory as a report, and `fleetrune fleet diff` compares two
  directories of them.
- Scripts that copy what a scan needs from other servers, over rsync or SFTP, and report
  [only what is new](../guides/schedule.md) each night, and complete
  [CI templates](../guides/ci.md). A copy from which something is missing is not scanned.
- A comparison calls a finding resolved, or a plugin removed, only when the newer scan proves it.
  What could not be checked is named instead.

Inventories made with `--accepted`, `--exploited` or a Composer dataset have schema
version 1.1.

## 0.3 (released)

- An optional [Agent Skill](../guides/ai-assistant.md) for Claude Code and Codex. `fleetrune fleet brief`
  gives an AI assistant the findings without the names of your clients, and `fleet check-answer` refuses
  an answer that leaves something out or invents it.
- `fleet check-answer --for-client` turns a checked answer into a draft report for the owner of one site,
  which says only what was checked.
- `fleetrune scan-all --missing` names the sites on your list that have no result.

## In development

- Nightly alerts name unreadable directories and the level used for
  comparison. Alerts and briefs count informational notices separately.
  The [brief reference](../reference/brief-and-answer.md#how-a-brief-is-made)
  explains how grouping affects finding IDs and totals in 1.0 briefs.
  Work lists show counts. Update lists keep versions with their site
  counts. The answer check catches more claims about an older fix.

- [Fleet updates](../guides/find-updates.md) lists only sites behind by
  default. Nightly alerts count new updates only from fresh release
  data. They list stale sites separately with the file date and age. Short status lines for saved
  rematches, fewer warnings for optional lockfiles, hints for unreadable
  directories and layouts, and a check for advice below `update_to`.
  [First night](../start/first-night.md) includes update and coverage alerts.

- Scans, reports, fleet summaries, briefs and first nightly alerts count
  each advisory once per component and site. Reports give ranges to check
  by hand and show which fixes are below the latest release.
  [Fleet findings](../reference/cli/fleet.md#findings) can list work by
  site with shared advisory details, show just the work list or select an
  advisory or CVE. Filters keep the checked update for all open findings.
  Give the download time to `convert` and preview an upload before filling
  in the site IDs or address. Use `--details` for a full preview.

`fleetrune-upload`, a separate program that sends approved reports to FleetRune Cloud, is in the
repository ([guide](../guides/upload-to-cloud.md)). The hosted service is not publicly available
yet. The scanner gains no network access.

- [Coverage and a work list](../start/read-a-report.md#coverage) in reports.
  [`--fail-on=incomplete`](../reference/exit-codes.md#incomplete-coverage)
  for `scan`, `scan-all` and `fleet findings`. The work list puts exploited
  findings first. A nightly job can report gaps that appear or go away.
  It lists sites without a new inventory separately. Reports count failed and
  partial checks separately. A complete scan can still have gaps.
  `--include-composer=if-present` makes the lockfile optional in a mixed fleet.
- [Check saved inventories against new advisory data](../guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
  with `fleetrune rematch`. Keep the collection date and scanner version.
  Record when and with which build the list was compared. `fleet diff`
  separates findings missing from the new data from fixes on a site,
  also after a fresh scan. Export the comparison time in `fleet summary`.
  Readers check the writing build and fetch dates. Upload only original scans.
- [One version comparison](architecture.md#version-comparison-contract) for the fleet
  views and advisory checks. Two spellings of one release count once.
  Different words such as `p` and `patch` can tie and still count separately.
  [Briefs](../reference/brief-and-answer.md) list each spelling with its sites.
- [Find updates](../guides/find-updates.md). Compare installed versions with
  a local copy of the public plugin and theme directories and core releases.
  `fleet updates` lists the sites behind. Fetch separately without sending
  any site information. The fetcher shows progress. `inspect` shows why
  rows were skipped. Reports show the share of each directory saved.
  The fetcher checks the first pages again for updates. Reports show
  the age of the data and the newest core release on the installed branch.
  A missing slug counts as `not_listed`. Uncertain matches get a reason
  instead of a public version. When no unique file matches the folder
  name, the scan keeps each public comparison and flags the entries.
  Fleet reports count sites behind on their core branch separately from
  those current on it with a newer major available.
  The [fleet reference](../reference/cli/fleet.md#csv-columns-and-json-fields)
  lists every CSV column and JSON field. The summary header stays the same
  with or without core checks and release data. Markdown comparisons name
  components as the site report does.
- [Full upload preview](../guides/upload-to-cloud.md#available-updates) with
  update counts for core, plugins and themes. It shows the age of the
  release data, marks stale data and names a missing optional lockfile.
  It counts core files outside the read rules, too large or not read.
- [Bounded checksum verification](../guides/core-checksums.md). With
  `--core-checksums`, compare listed core files with a local file or a
  directory of files by version and locale. Use `--fail-on=checksums` to
  stop a job on differences or missing files. A requested comparison without
  a matching file makes the scan partial. A changed `version.php` does too.
  Text and Markdown show up to 20 paths per kind. The JSON inventory keeps
  the full lists. The scanner never fetches checksums.
- [Confined scanning on Windows](build.md#windows) for one site on local NTFS.
  A plain Go build includes the reader. It refuses all reparse points
  and short aliases below the site. It expands short names in the site
  path and file options without listing the parent directories.
  It checks the profile by file identity.
  `scan-all` still needs owner and permission checks on `--out` and its parents.
  Windows stays source-only until native CI passes and release verification
  covers archives containing `.exe` files.
- A better `update_to` in the JSON: inventory schema 1.2 holds the version that `scan` names in text when
  the highest fix is vulnerable itself ("6.7.2, not 6.7.1"), and the reason when none is clean
  ([`update_advice`](../reference/inventory-schema.md#what-12-adds)). `report` and the `fleet` views say it
  too, and `fleetrune-upload` sends it to FleetRune Cloud.
- [Collect with a restricted key](../guides/collect.md). A separate SSH login copies
  one site under a server restriction. The setup script checks the read and five
  refusals, including forwarding to `127.0.0.1:22` and a terminal. Both the site
  and the jump login run without an SSH agent. Cron and systemd run the same `hosting.txt` list
  and nightly comparison. The systemd services use separate accounts.

- [First night](../start/first-night.md) with local folders. One build
  command makes the three programs. `check-sites.sh` accepts a dataset
  path in `FLEETRUNE_WORDFENCE`. The documentation checks run the report
  examples and check the skill file checksums.
- [Nightly scans](../guides/schedule.md) check program paths before copying,
  accept Windows line endings and report copy warnings. The rsync script
  stops when the usual content directory is missing. The [jq examples](../../examples/jq-cheatsheet.md)
  run with their expected output in `make docs-check`. Cron, launchd and
  systemd fetch public releases separately before scanning. The CI examples
  still check the age of both advisory datasets with the pinned fetcher.

## Planned

Nothing beyond the items in development. A new item here is a plan with no
committed date.

## Non-goals

The scanner will not do these, by design:

- run PHP, WP-CLI or any other program;
- read the database, `wp-config.php`, `.env` or other credentials, so it
  will not know which plugins are active;
- access the network, send telemetry or update itself;
- search the disk for WordPress installations;
- change, update or repair a site;
- detect malware, look for changes beyond that explicit core comparison or prove that a site is secure;
- load plugins, remote configuration or downloaded checks.

Ideas and requests: open an issue (no real site data, see
[CONTRIBUTING.md](../../CONTRIBUTING.md)).
