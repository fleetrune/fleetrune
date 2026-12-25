# Roadmap

What each version contains, and what is planned. **Plans are plans:** dates are not
promised, and priorities may change.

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

## 0.4.0 (released)

- Reports count each advisory once per component and site. They give
  ranges to check by hand and show which fixes are below the latest
  release. [Fleet findings](../reference/cli/fleet.md#findings) can list
  work by site, show just the work list or select an advisory or CVE.
  Filters keep the checked update for all open findings.
- Nightly alerts name unreadable directories and the level used for
  comparison. They count new updates only from fresh release data.
  Alerts and [briefs](../reference/brief-and-answer.md#how-a-brief-is-made)
  count informational notices separately. The answer check catches more
  claims about a fix below `update_to`.
- Give the download time to `convert`.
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
  Readers check the writing build and fetch dates.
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
  too.
- [Collect with a restricted key](../guides/collect.md). A separate SSH login copies
  one site under a server restriction. The setup script checks the read and five
  refusals, including forwarding to `127.0.0.1:22` and a terminal. Both the site
  and the jump login run without an SSH agent. Cron and systemd run the same `hosting.txt` list
  and nightly comparison. The systemd services use separate accounts.
- [First night](../start/first-night.md) with local folders. One build
  command makes both programs. `check-sites.sh` accepts a dataset
  path in `FLEETRUNE_WORDFENCE`. The documentation checks run the report
  examples and check the skill file checksums.
- [Nightly scans](../guides/schedule.md) check program paths before copying,
  accept Windows line endings and report copy warnings. The rsync script
  stops when the usual content directory is missing. The [jq examples](../../examples/jq-cheatsheet.md)
  run with their expected output in `make docs-check`. Cron, launchd and
  systemd fetch public releases separately before scanning. The CI examples
  check both advisory datasets with `inspect --fail-if-stale`.

## 0.5.0 (released)

- [Nightly alerts](../guides/schedule.md#without-mail) with curl for chat,
  a JSON webhook or ntfy. Check the settings and URL file permissions
  before copying. A failed post keeps the previous comparison.
- [Premium and custom plugins](../guides/premium-and-custom-plugins.md).
  Count plugin slugs without advisory records and check local notices.
  Explain low confidence for a local match.
- [Group sites by client](../guides/scan-many-sites.md#group-sites-by-client).
  Tag local and copied sites in `sites.txt` and `hosting.txt`. Filter
  the fleet views or get totals per client. Make one Markdown file per
  client with an optional display name and add client sections to the nightly mail.
- [Plugin and theme activation](../guides/scan-a-snapshot.md#plugin-and-theme-activation)
  from an optional WP-CLI export per site. Mark inactive plugins in the
  work list. Suggest dropping `.php` from plugin names and show where
  a truncated list ends. Filter fleet views by state. The scanner stays offline.
- [After a failed copy](../guides/schedule.md#when-a-copy-fails), check
  the last scan up to seven days old against the night's advisory data.
  Keep the copy date in the mail and the result separate from scans.
  Remove old rematch folders after a configurable number of days.
- [Reports](../start/read-a-report.md) flag stale data beside the scan
  status. Work lists include unconfirmed advisories to check by hand.
  [Nightly alerts](../guides/schedule.md) separate updates from stale
  data and label local and UTC dates. The sample commands use explicit
  age limits or dated copies.
- [Manage accepted findings](../guides/accept-findings.md) from the command
  line, with a reason and a last day.
- [Client Markdown](../guides/client-report.md) for updates and findings.
  List items to check by hand separately. Compare two months for one
  site or one client with several sites.

## 0.6.0 (released)

- [Test dated samples](build.md#testing-dates) with a fixed clock.
  Check that release builds leave it out.

- Check [several WordPress datasets](../reference/matching.md#several-wordpress-datasets)
  in one scan or rematch. Add local records for a site or the whole fleet.
  Set age limits by source. Keep each site's sources on a rematch.
  Show data dates in client reports and keep source names in the credits.
- [Fleet coverage](../reference/cli/fleet.md#coverage) counts sites per
  plugin or theme. Use `--by=site` to see which sites lack a record.
  Grouped reports give each source notice once at the end.
- [Client reports](../guides/client-report.md) link finding titles and
  explain uncertain matches. Agency reports give the age of the activation
  list. [Nightly alerts](../guides/schedule.md#without-mail) count sites
  with new findings and sites without a fresh scan.
- [Command help](../reference/cli/_index.md) and [troubleshooting](../troubleshooting.md)
  cover more options and errors. Tests check new messages, script
  variables and the [brief warnings and actions](../guides/ai-assistant.md#read-the-warnings-and-actions)
  against the guides and reference. The [security guide](../security/data-collection.md#example-scripts)
  lists what each example script reads, writes and sends.
- [Inventory 1.4](../reference/inventory-schema.md#what-14-adds) keeps
  plugin and theme slugs without advisory records. List them with
  `fleet coverage`, also by client. Save the date and warnings of a
  WP-CLI list and flag old lists. Compare times to the second.
- [Sites without scans](../guides/scan-many-sites.md#if-a-site-has-no-inventory)
  in client groups, reports and nightly mail. Optional site labels and
  client IDs in [chat alerts](../guides/schedule.md#without-mail).
- [Client reports](../guides/client-report.md) start with a status,
  counts and a data date. Count items to check by hand separately.
- A short `scan-all --dry-run` table with `--verbose` for the full plan.
  Clearer wording for plugin files and missing release comparisons.
- [Check one theme or plugin repository](../guides/ci.md#theme-and-plugin-repositories)
  with `scan --component`. Include locked packages when present.
  Read `Text Domain` and record the slug source. A guess makes the
  scan partial. Reports cover the repository alone. Run the component
  workflow on a hosted runner with a daily cache.
- [Record a branch checked by hand](../guides/check-composer-packages.md#check-a-branch-by-hand)
  per package and site or for a fleet. Give a last day in UTC up to
  12 months ahead. Keep the item and its date in reports. Warn on expired
  or undated reviews.
- [Refuse an exploited finding](../guides/accept-findings.md#known-exploited-vulnerabilities)
  when adding a decision without `--accept-exploited`. Use a saved
  inventory or local advisory and exploitation data.

## 0.7.0 (released)

- [`fleetrune-upload`](../guides/upload-to-cloud.md) ships in the release
  archives and the Homebrew cask, for [FleetRune Cloud](../cloud/_index.md),
  a hosted service in a private pilot, by invitation. The scanner gains no
  network access. The uploader sends nothing without `--send`.
- It sends inventory 1.3 and 1.4 unchanged, and FleetRune Cloud reads them.
  `--remove-client` leaves out the client ID. Component scans and rematches
  are refused.
- Preview an upload before filling in the site IDs or address. Upload only
  original scans. The uploader sends update advice with the findings.
- The [full preview](../guides/upload-to-cloud.md#available-updates) (`--details`)
  counts updates for core, plugins and themes. It shows the age of the
  release data, marks stale data and names a missing optional lockfile.
  It counts core files outside the read rules, too large or not read.
- [`upload-nightly.sh`](../guides/upload-to-cloud.md#6-run-it-every-night)
  runs the nightly job and sends what it has just reported.
- A [Cloud user guide](../cloud/_index.md): access and two-step login,
  workspace setup, uploads, findings, client reports, the audit log and
  what Cloud stores.

## Non-goals

The scanner will not do these, by design:

- run PHP, WP-CLI or any other program;
- read the database, `wp-config.php`, `.env` or other credentials;
- access the network, send telemetry or update itself;
- search the disk for WordPress installations;
- change, update or repair a site;
- detect malware, look for changes beyond that explicit core comparison or prove that a site is secure;
- load plugins, remote configuration or downloaded checks.

Ideas and requests: open an issue (no real site data, see
[CONTRIBUTING.md](../../CONTRIBUTING.md)).
