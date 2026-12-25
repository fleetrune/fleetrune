# Changelog

All notable changes to FleetRune are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/). The inventory
schema has its own version; see [compatibility policy](docs/reference/inventory-schema.md#compatibility-policy).

## [Unreleased]

## [0.7.0] - 2026-12-25

The upload tool `fleetrune-upload` is in a release for the first time. It
sends reports you approve to FleetRune Cloud, a hosted service in a
private pilot, by invitation. The scanner still has no network code, and
the inventory formats are those of 0.6.
[What changes](docs/start/upgrade.md#from-06-to-07) when you upgrade.

### Added

- **`fleetrune-upload`**, a separate program, sends results to FleetRune Cloud, a hosted
  service in a private pilot ([get access](docs/cloud/get-access.md)). It sends nothing without `--send`
  ([guide](docs/guides/upload-to-cloud.md)). The scanner still has no network code.
  `upload-nightly.sh` runs `nightly.sh` and sends what it found.
- `fleetrune-upload` previews each report in one or two lines. Use
  `--details` for the full preview. Both count findings once per advisory,
  component and site. The full preview gives the record count too when it differs. Uploads and
  `--print-body` stay the same.
- Full upload previews count the records to be sent.
- `fleetrune-upload` can preview without `--url` and warns for each
  `SITE-ID` in a template. `--send` still needs an address and valid IDs.
- `fleetrune-upload` refuses rematched reports. Upload the original scan.
- `fleetrune-upload --remove-client` leaves out the client ID, as
  `--remove-label` does the label. The full preview shows the client ID,
  counts activation states and slugs without advisory records, and names the
  WP-CLI list, each further WordPress dataset and each Composer branch checked
  by hand with its end date.
- `fleetrune-upload` shows available updates by component type, the age
  of the release data and whether it was stale at scan time. It shows a
  missing optional `composer.lock` even with `--remove-composer`.
- Look up the uploader's messages in the [upload guide](docs/guides/upload-to-cloud.md#if-something-goes-wrong).

### Changed

- The token file for `fleetrune-upload` must belong to the job user or root
  with no group or other permissions, like the URL file for nightly alerts.
- One build command for all three programs. Update FleetRune and
  `fleetrune-upload` together.
- The release archives and the Homebrew cask hold three programs instead
  of two. The cask removes the quarantine mark from all three. The
  uploader has no container image.
- `fleetrune-upload` reads original scans through 1.4 and sends 1.3 and 1.4
  unchanged, with the client ID, activation states, WP-CLI list details,
  plugin coverage, every WordPress dataset and the Composer branches checked
  by hand. FleetRune Cloud reads these formats. When a Cloud that does not
  read them yet refuses the format, the uploader says so and to contact
  support. It never sends an older format instead.
  Cloud has no site for component scans. The uploader refuses them.
  Unknown fields still make a report invalid. The full preview counts the components that have `update_advice` (version
  numbers and a state, nothing else), sums up the core comparison in one line ("core files:
  compared 228, 1 different, 0 missing", or "not compared" and why), names `--no-composer-dev`
  while the report says it, and says why the report has format 1.2, including `--core-checksums`
  and `--no-composer-dev`. No option changes the advice or the core comparison:
  `--remove-composer` takes a package's findings away with their advice, and a finding about a
  plugin or theme keeps its own. `--remove-composer` sets `composer_development_left_out` to
  `false` together with the Composer check, as in a scan without `--include-composer`; a check
  that had a problem with `composer.lock` stays, and so does the field. A newer format, such as
  1.5, is refused as one ("the report has a newer format than this version of fleetrune-upload
  can describe"), not as an invalid report because of its first unknown field.
- The full `fleetrune-upload` preview counts core files outside the read rules.
  It lists files that were too large separately from those not read.

### Docs

- A [FleetRune Cloud user guide](docs/cloud/_index.md) takes an agency from the
  invitation to nightly uploads and a client report: access and two-step
  login, workspace setup, uploads and what Cloud refuses, findings, client
  reports, the audit log, export and deletion, and what Cloud stores.

## [0.6.0] - 2026-12-21

Check a theme or plugin repository without WordPress. Check local
advisories alongside the public dataset and list sites with gaps in
coverage. Client reports now name sites without a scan.
[Upgrade readers](docs/start/upgrade.md#from-05-to-06) before writing
inventory 1.4. Plain scans still write 1.0.

### Added

- Repeat `--advisories` to check [local plugin records](docs/guides/premium-and-custom-plugins.md)
  alongside the public dataset in a scan, nightly job or rematch.
  Agency reports show each source and date. Reports of the same CVE on the
  same installation share one finding. Several WordPress datasets
  need inventory 1.4.
- Set an age limit by source with `--advisory-age=local:30d` or
  `FLEETRUNE_ADVISORY_AGES` for nightly scans and rematches.
- Look up scanner and fetcher messages in [troubleshooting](docs/troubleshooting.md).
  The [AI guide](docs/guides/ai-assistant.md#read-the-warnings-and-actions)
  explains each brief warning and answer action.
- [Inventory 1.4](docs/reference/inventory-schema.md#what-14-adds) saves
  `--plugin-coverage` for plugins and themes. Give the option to
  `scan-all` or to individual sites. [Fleet coverage](docs/reference/cli/fleet.md#coverage)
  counts sites per plugin or theme. Use `--by=site` for names with no
  advisory record. CSV and JSON keep the per-site rows.
- `--wp-cli` saves the file name, modification time and unmatched count
  with a warning code in 1.4. Reports and fleet views flag lists older
  than `--max-wp-cli-age` at collection (default seven days).
  [Upgrade readers first](docs/start/upgrade.md#from-05-to-06).
- `--sites=FILE` on fleet views and client reports names sites without
  a current scan. Nightly client sections use the scan list even when
  every copy failed. Failed copies keep their client ID.
- Set `NOTIFY_SITES=1` to include up to five site labels with client IDs
  in chat alerts for failed copies, new findings and stale data.
- [`scan --component DIR`](docs/guides/ci.md#theme-and-plugin-repositories)
  checks one theme or plugin repository and reads `composer.lock` if
  present. The [component workflow](examples/github-actions-component.yml)
  builds a pinned release on a hosted runner, caches data daily and saves
  the report and inventory.
- [`--composer-unversioned=vendor/package@YYYY-MM-DD`](docs/guides/check-composer-packages.md#check-a-branch-by-hand)
  records a branch checked by hand for one scan, a fleet or one site in
  a list. The review counts through that UTC day. Without a date the
  scanner warns that the review never expires. Reports show the last day.
  An expired review leaves the branch to check by hand again.
  Component scans and branch reviews use [inventory 1.4](docs/reference/inventory-schema.md#what-14-adds).

### Fixed

- Tests no longer fail when the sample advisories pass the default
  age limit. The tests use a fixed date. The scanner still checks the
  age of the data against the system clock.
- `rematch` keeps each site's WordPress sources in order. A missing
  source gives exit 2. Use `--replace-advisories` to change the set.
- Client reports give dates and keep source names in the required
  attribution. Link definitions with a source ID go there too.
- `--composer-unversioned` refuses a last day more than 12 months
  ahead in UTC, as `accept` does.
- A component scan uses `--slug`, then `Text Domain`, then the folder
  name. It names a difference, warns on a guess and saves
  `wordpress.slug_source` in 1.4. A guess makes the scan partial (exit 1,
  or 6 with `--fail-on=incomplete`). A finding that counts still gives 5.
  Reports describe the theme or plugin and leave out site checks.
- A WP-CLI list written in the same second as the scan no longer appears
  to come from after the scan. Reports compare whole seconds.
- Without a report, `accept` can check the local `--advisories` and
  `--exploited` files. A match needs `--accept-exploited`. A note says
  when exploitation could not be checked.
- The package table and `fleet find` show branches checked by hand.
  `fleet find` adds `checked_by_hand` to CSV and JSON.

### Docs

- Document inventories 1.3 and 1.4 in the output guide, the `--format=md` shorthand,
  text width and colour, and `--offline`. Show how to get the samples
  after `go install` and compare exit code 3 across tools.
- Add [troubleshooting](docs/troubleshooting.md) entries and list what the
  [example scripts](docs/security/data-collection.md#example-scripts) read, write and send.

### Changed

- Client reports link finding titles, explain uncertain matches and
  leave out WP-CLI list details. Agency reports show the list age and
  say when all names matched.
- [Nightly alerts](docs/guides/schedule.md#without-mail) count sites
  with new findings and sites without a fresh scan. They say when
  the job checked an earlier copy again.
- Grouped text and Markdown give each source notice once at the end.
  Each separate client report keeps its own notices. A grouped findings
  CSV carries each notice on the first row it covers.
- Help, messages and reports distinguish a client ID from a display name.
  They use “accepted findings” and “accepted file”.
- Client Markdown starts with the status, counts and data date. It
  counts items to check by hand and keeps the required attribution.
- `scan-all --dry-run` shows one row per site with the client ID. Add
  `--verbose` for the full plan.
- Reports say “plugin files” and explain when a release was missing
  from the saved directory or could not be checked.
- [`accept --from-report`](docs/guides/accept-findings.md#known-exploited-vulnerabilities)
  refuses to add a finding marked as exploited without `--accept-exploited`.
  The flag sets the existing `accept_exploited` field.

## [0.5.0] - 2026-12-20

Group sites by client, write monthly reports and record accepted findings
from the command line. Nightly scans can send chat alerts and check the
last scan after a failed copy. Upgrade readers before using client IDs
or saved WP-CLI lists. Both can give [inventory 1.3](docs/start/upgrade.md#from-04-to-05).
Plain scans still write 1.0.

### Added

- [`nightly.sh --notify`](docs/guides/schedule.md#without-mail) can send
  short alerts to Slack, Microsoft Teams, Google Chat, Discord, a JSON
  webhook or ntfy. The script uses curl. A failed post gives 2 and keeps
  the previous comparison.
- [Premium and custom plugins](docs/guides/premium-and-custom-plugins.md)
  explains how to check a local advisory file. With `--plugin-coverage`,
  `scan` and `scan-all` list plugins and themes without advisory records.
  Add `--releases` to narrow the list to possible premium or custom software.
  Inventory formats and scan exit codes stay the same.
- [Named client groups](docs/guides/scan-many-sites.md#group-sites-by-client).
  Use `--client=ID` in `scan`, `sites.txt` or `hosting.txt`. Only tagged
  inventories have `client` in format 1.3. Filter fleet summaries,
  findings and updates or use `--by=client` for totals. Save one
  [Markdown report per client](docs/guides/client-report.md) with
  `--audience=client --out-dir=DIR`. Use `--client-names=FILE` for
  display names. The command prints each file name on stdout.
  `BY_CLIENT=1` adds sections to nightly mail. Briefs leave out the client ID.
- [Plugin and theme activation](docs/guides/scan-a-snapshot.md#plugin-and-theme-activation)
  from a local file with `scan --wp-cli=FILE` or per site in a scan list.
  Known states use inventory 1.3. Reports mark inactive plugins and
  suggest deleting unused vulnerable ones. Severity stays the same.
  Filter fleet findings, components, updates and searches with `--active`
  or `--inactive`.
- [`nightly.sh`](docs/guides/schedule.md#when-a-copy-fails) checks the last
  scan up to seven days old against new advisory data when a copy fails.
  The mail gives the copy date. A new finding at your level gives 5.
  The failed copy alone gives 4. Rematches stay out of the next
  comparison. Set `REMATCH_FAILED=0` to skip them.
  The script removes rematch folders older than seven days on each run.
  Set `REMATCH_KEEP_DAYS` to change this. Use `0` to keep them all.
- [`fleetrune accept`](docs/guides/accept-findings.md) adds, lists and removes
  decisions in an accepted file. Take the component and label from a saved
  inventory or give them yourself. Edits need Linux or macOS.
- [Client Markdown](docs/guides/client-report.md) for `report`, `fleet updates`
  and `fleet diff` with `--audience=client`. Compare two scans or two
  directories for one monthly report. Site and monthly reports list items
  to check by hand apart from open findings. The optional names appear only in
  the report. The inventory and accepted file formats stay the same.

### Fixed

- A [saved WP-CLI list](docs/reference/cli/scan.md#wp-cli-lists) with
  an unmatched plugin name such as `hello.php` can prompt a reminder to
  drop `.php`. Truncated JSON errors give the line and byte column at
  the end of the file.
- [Local plugin advisories](docs/guides/premium-and-custom-plugins.md#why-a-local-finding-says-low-confidence)
  get a clearer low confidence note. Matching and severity stay the same.
- The [client report guide](docs/guides/client-report.md) shows how to
  set headings with `--client-names` and correct a bad line.

- `nightly.sh --notify` checks settings before copying or scanning.
  Bad settings give 2. The URL file
  must belong to the job user or root with no group or other permissions.
- With `BY_CLIENT=1`, nightly mail gives the table key and each full
  attribution once at the end.

- Client reports group updates from several entry files in one plugin
  folder. Accepting a plugin finding in that folder no longer gives a
  warning unless the decision also covers another installation.
- WP-CLI errors identify bad rows and fields. A warning counts names
  missing from the inventory and lists up to five.
- `fleet components` accepts `--client` and counts sites with matching
  components. A client filter that matches nothing lists up to ten names.
- With `--from-report`, `accept` suggests advisory IDs for a CVE number.
- Scan status lines name stale data. Text scans warn on stderr too.
  Refresh hints give the source and output directory. Path errors name
  the input, with only the last name of an absolute path.
- Site and fleet work lists rank advisories to check by hand by severity
  and count them separately. Inventory formats and exit codes stay the same.
- Nightly alerts separate updates from stale data from confirmed updates.
  Run times stay local. Fleet comparisons label UTC dates.
- The sample commands account for fixed dates. The install guide says
  where to get the samples. The CI guide covers existing GitLab pipelines
  and says which tests ran locally.

## [0.4.0] - 2026-12-19

FleetRune can check saved inventories against new advisories, list available
updates and compare core files with local checksums. Reports show gaps
in coverage. Plain scans still write inventory 1.0. Upgrade readers before
scanners for [inventory 1.2](docs/start/upgrade.md#from-03-to-04).

### Added

- Briefs and nightly alerts count informational notices separately.
  `fleet findings --work-list` shows counts. With `--advisory`, site
  lists omit repeated pointers to the advisory. Fleet warnings skip
  absent optional lockfiles and sort the names of the other sites.
- Incomplete coverage warnings and nightly alerts name unreadable
  directories when the inventory does. Nightly reports name the alert
  level and the command for listing all updates. The updates table
  keeps each version with its site count.

- `fleet updates` lists only entries behind in text, Markdown, JSON
  and CSV. Use `--all` for the full list. Text and Markdown group entry
  files and give counts for the rest. The update headline there and in
  fleet summaries counts one update per component and site. Exported
  coverage counts still count entries. `--since=DIR` marks new updates
  and gives exit 5 only for updates confirmed with fresh release data.
  Stale sites appear separately and give 3 when no fresh update is new.
  The nightly updates alert keeps each site's last fresh comparison.
- `rematch --out-dir` prints one status line per file in text. Markdown
  and JSON keep full output. No warning for an empty package list.
  `fleet diff` recognises the same collection with Composer release data
  and no longer warns about a missing lockfile absent in both reports.
- Inventory 1.2 adds optional `checks[].reason_detail` for unreadable
  plugin, must-use and theme directories. Text, Markdown and warnings
  name the directory and suggest checking permissions. Other plain
  scans keep byte-identical 1.0 JSON. Layout errors can suggest exact
  overrides. `--dry-run` lists the fixed paths checked for hints.
- `fleet check-answer` refuses some instructions and claims that a version
  below `update_to` is enough
  with exit 4. The first-night guide tries the exploited list, updates
  and coverage alerts. Mixed-site examples use `--include-composer=if-present`.
  Terminal reports keep full [attribution](docs/guides/vulnerability-data.md#licence-and-attribution).

- `fleet findings --by=site` lists work by site, exploited first, then
  highest severity and site name. JSON adds `by_site`. CSV adds
  `site_severity`, `site_exploited` and `update`. `--advisory=ID` selects
  an advisory or CVE in all four formats and adds `advisory` to JSON.
  Default fleet JSON and CSV keep their fields and order.
  Neither option changes `--fail-on`.
- One finding is one advisory on one component on one site. Several
  matching entry files of one plugin count once. The files remain in
  the details and in inventory JSON. This applies to the text and
  Markdown counts in `scan`, `report`, `fleet summary` and `fleet findings`,
  the `scan-all` status lines and summary, first nightly alerts, scan
  notices on stderr and finding counts in `--fail-on` messages.
  Informational notices stay out of open vulnerability counts.
- In `fleet summary` CSV this changes `critical`, `high`, `medium`, `low`,
  `informational`, their `accepted_` columns, `findings_without_fix`,
  `known_exploited`, `expired_acceptances` and `suspended_acceptances`.
  In JSON the same counts change in `sites[]` and `totals`, with severities
  in `findings` and `accepted_findings`, and in `top_components[].findings`
  and `top_components[].known_exploited`. In summary and findings JSON
  `findings_repeated` counts extra rated open records excluded from totals.
  In findings JSON `findings_left_out` counts filtered findings once per
  component and site. The per-entry JSON and CSV rows stay the same.
- In brief JSON, distinct installations and differences between sites in
  severity or known exploitation can split a row. This can change finding
  IDs, site counts, totals and `brief_id`. The coverage line in briefs and
  fleet summaries counts scans with STATUS complete. Sites with gaps are
  counted separately. Site reports distinguish failed checks from partial
  ones and say once when no vulnerability data was used.
- In text and Markdown, `fleet findings --by=site` points each site to
  shared advisory details and lists sites without matches. `--work-list`
  leaves out the details. A filtered work list, including the first
  nightly alert and JSON `by_site[].components[].update`, keeps the update
  checked against all open findings on that component.
- Identical entry files' findings share a row in the site report.
  Site reports link a lower fix to the latest release and explain extra
  plugin entries. Site reports and `fleet updates` split release coverage
  into directory comparisons, missing entries and skipped checks.
- Inventory 1.2 adds optional `details` on undetermined WordPress and
  Composer entries. Scans that save these records now write 1.2, including
  its sixth check and update advice. Scans that still write 1.0 or
  1.1 keep byte-identical JSON. If the dataset is dated over a day
  after collection and only these details would need 1.2, the scan
  keeps its older format and clock warning without the details. Text and Markdown give the ID, severity, affected
  versions and fixes.
- `fleetrune-advisories convert --fetched-at=RFC3339` sets the download
  time. Without it, `convert` labels the file date. `inspect` and site
  reports explain the default. Dataset formats and default bytes stay
  the same.
- Brief help explains why showing client names requires a terminal.

- [First night](docs/start/first-night.md) shows how to run the nightly
  job on local folders, change one site and read the next report.
  Set `FLEETRUNE_WORDFENCE` to use another path for the WordPress dataset.
  If the file is missing, `check-sites.sh` gives the path and exits 2.
- One build command for both programs. The documentation checks
  compare report excerpts with fixture runs. `docsgen` also checks the
  SHA-256 checksums in the [AI guide](docs/guides/ai-assistant.md).
- Reports show [coverage gaps](docs/start/read-a-report.md#coverage).
  Fleet summaries and briefs give counts across sites. Reports and
  `fleet findings` group open vulnerabilities into one job per component
  and site. A low-confidence match says to check the plugin's origin.
- [`--fail-on=incomplete`](docs/reference/exit-codes.md#incomplete-coverage)
  gives 6 for gaps in `scan`, `scan-all` and `fleet findings`.
  Combine it with a severity or use it alone. Set `FAIL_ON_INCOMPLETE=1`
  to report gaps that appear or go away. A plugin or theme found only in
  `composer.lock` counts. A missing must-use version header alone does not.
  Default exit codes stay the same.
- `--include-composer=if-present` for mixed fleets. A missing lockfile
  gives `skipped optional_not_found` in inventory 1.2. An unreadable
  file still fails the check. With the Composer dataset, `check-sites.sh`
  and `nightly.sh` check Composer automatically and write inventory 1.2
  for sites without `composer.lock`. Earlier releases cannot read those
  files.
- The work list puts exploited findings first, then the highest severity.
  It says when the worst has no fix.
  Fleet summaries and briefs show coverage counts only for a fleet with gaps.
- [Check saved inventories](docs/guides/find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
  with `fleetrune rematch`. It reads local advisory data and no site files.
  Inventory 1.2 keeps `collected_at` and `scanner_version` and adds
  `matched_at`, `matched_by` and `rematched`. Set `--max-advisory-age` and
  `--max-collection-age` separately. Collections older than seven days by
  default give partial results (exit 1). A collection more than 24 hours
  ahead is skipped (exit 4). An output limit leaves earlier reports intact.
  `fleet diff` lists findings missing from the new data separately when
  comparing the same collection. Rematched reports show coverage and
  the work list as a scan would, with data ages at `matched_at`, and keep
  `optional_not_found`.
- [Find updates](docs/guides/find-updates.md) for WordPress core, plugins
  and themes. Fetch the public directories separately with
  `fleetrune-advisories fetch --source=releases`. Use `--releases=FILE` for
  an offline comparison in inventory 1.2. See sites behind with
  `fleet updates`. Nightly alerts for updates are opt-in.
  The fetcher saves update times in UTC and waits between pages. It keeps
  the higher release for repeated slugs. The default timeout for releases
  is 30 minutes. Progress goes to stderr every 25 pages. `fetch` and
  `inspect` show coverage, duplicates and invalid rows. `inspect` also
  shows reasons for skipped rows. Each directory must reach 99% coverage.
  Reports show the percentages without warnings for small gaps. A missing
  slug gives `not_listed`. The fetcher checks the first pages again for
  entries that moved. `inspect` accepts fields in any order. Release dates
  before 2003-01-01 or more than 24 hours ahead stop the scan.
  Updates shows the age of the data and warns when it is old. It gives
  the newest core release overall and on the installed branch, when listed.
  `fleet updates` separates sites behind on their branch from those current
  on it with a newer major available. Plugin file names match the folder
  regardless of case. Without a unique match among several entries,
  the scan keeps the public comparisons with a note. Excluded entries get
  `not_checked_source` with a reason. Scan again for the new fields in 1.2.
  A rematch keeps the release comparison and `release_data` as collected.
  Release comparisons are not coverage: `--fail-on=incomplete` ignores them.

- [Nightly jobs](docs/guides/schedule.md) check for missing programs before copying
  or fetching. Set `FLEETRUNE` for the scanner and `FLEETRUNE_ADVISORIES` for
  the new `examples/fetch-data.sh` job in cron and launchd.
- `make docs-check` compares the [jq examples](examples/jq-cheatsheet.md)
  with the sample inventories, including both ways to compare two scans.

- [Compare core files](docs/guides/core-checksums.md) with `--core-checksums=FILE`
  or a directory of `checksums-*.json` files, also per site in `scan-all`.
  A missing package locale means `en_US`. A requested comparison without a
  matching file makes the scan partial. So does a changed `version.php`.
  Other listed core files are still compared. Inventory 1.2 keeps counts,
  paths of exceptions and whether all eligible paths were examined.
  Text and Markdown show up to 20 paths per kind and the number left out.
  A file within its size limit that would exceed the site budget and all
  remaining files count as unread.
  `--fail-on=checksums` gives exit 5 for different or missing files.
  `fleet summary` and `fleet findings` name sites with incomplete comparisons.
  `fleet diff` and, by default when configured, `nightly.sh` alert on new
  differences and lost coverage. Only different or missing files can be
  marked resolved.
- launchd jobs for a Mac, `examples/launchd/`, described in the scheduling guide: they fetch the data
  and run `nightly.sh` every morning, and catch up after sleep.
- `fleet diff` of two directories lists the findings that could not be checked now, as for two
  files: `sites[].findings_unconfirmed` in JSON, `finding_unconfirmed` rows in CSV and "not checked
  now" rows in text and Markdown. Before, only the count `findings_not_checked_now` said so.
- [Windows](docs/start/install.md#windows) builds from source with
  `go build -trimpath -o bin/ ./cmd/...`. `scan` opens one name at a time on local NTFS
  relative to a directory handle. It refuses all reparse points, including
  junctions. It expands 8.3 names in the site path and file options from
  the open handle and refuses them below the site. It checks the profile
  and its parents by file identity. It requests only read attributes and
  synchronization on directories it passes through.
  No `scan-all` or Windows download. Native tests are pending.
- [Collect with a restricted key](docs/guides/collect.md). `examples/setup-collector.sh` makes
  the key, prints the server restrictions and checks the login. `authorize` takes
  `--rrsync=PATH` and `--from=LIST` for IPv4 and IPv6 addresses and networks.
  `verify` and copies with `--identity=KEY` in `snapshot-rsync.sh` and `hosting.txt` take
  `--port=N` and `--ssh-config=FILE` for aliases, jump hosts and host keys. Cron and
  systemd check the same list every night. The scanner stays offline.
  `verify` checks that SSH refuses forwarding to `127.0.0.1:22` and a terminal and
  recognises refusals from Python and older Perl `rrsync`. The scripts work with
  OpenSSH from 8.0 and use all the settings from 8.5. They check the dedicated
  config before `ssh -G` and run without an SSH agent. Jump hosts need their own
  `IdentityFile`, and sections with `IdentityFile` need `IdentitiesOnly yes` and
  `BatchMode yes`.
  `FLEETRUNE_RSYNC` selects the local rsync program. Public keys with
  Windows line endings work. Both systemd services limit system calls, memory and tasks.
- Inventory schema 1.2 adds `update_advice` to each finding: the version to update the component
  to as the text report of the scan names it, also where `update_to` is `null`. It says "6.7.2, not
  6.7.1" when the highest fix is vulnerable itself, and why no version is clean ("at least",
  "later than"). A scan also writes 1.2 when it would write 1.1 and `update_to` cannot say what it
  found; [what 1.2 adds](docs/reference/inventory-schema.md#what-12-adds).
- `testdata/advisories/sample-update-advice.json`, a sample dataset whose highest fix is
  vulnerable itself.
- `scan` and `scan-all --no-composer-dev`, with `--include-composer`, leave the development packages
  of `composer.lock` out of the list and the check, for a site deployed with
  `composer install --no-dev`. The report says so, and the inventory has
  `"composer_development_left_out": true`, a field of format 1.2: a scan with the option writes 1.2,
  and every other file of 1.2 has `false`.
- `fleet find --version` takes a range: up to four comparisons joined by commas, which must all
  hold (`--version='>=4.0,<5.3.2'`). In JSON, `query.constraint` has the next one in `and`.
- `fleetrune-advisories inspect --fail-if-stale` ends with exit code 1 when the dataset or list is
  valid but stale. The CI templates and the CI guide use it instead of reading the `Status:` line
  with `grep`.

### Changed

- Text and Markdown reports say “1 check is partial”. The coverage
  threshold `--fail-on=incomplete` also counts gaps in complete scans.
- The cron, launchd and systemd examples fetch public releases separately
  with a 30-minute timeout. `--source=all` still fetches only vulnerability data.
- Markdown tables in `scan`, `report`, `fleet findings` and `fleet diff` now
  show component names as `akismet (plugin)` instead of `plugin akismet`.
- `fleet summary` CSV always includes the two core file columns and
  three update columns. Without results the cells are empty. Read the
  [38 columns](docs/reference/cli/fleet.md#csv-columns-and-json-fields)
  by name. In `fleet updates` JSON, `branch_latest`, `branch_status`
  and `note` are null when they do not apply.
- `scan --list-checks` includes `stale_collection`. `--list-data-fields`
  lists rematch among the reasons for inventory 1.2.
- With `FAIL_ON_INCOMPLETE=1`, `nightly.sh` lists sites without a new
  inventory separately. Their gaps no longer appear to have gone away.
- `fleet summary` includes `rematched` and `matched_at` in JSON and CSV.
  A rematch names both builds in text and Markdown and warns when the
  collection time is ahead of the clock.
- Readers of inventory 1.2 check which build wrote it. They refuse a scan
  with advisory data fetched more than 24 hours after collection. A rematch
  keeps the original build and can use later data.
- [Fleet views](docs/reference/cli/fleet.md#json-for-scripts) group spellings of
  one release. `v3.4.1` and `3.4.1` no longer cause drift or an update. WordPress
  `6.9` and `6.9.0` count once. Plugin and theme tags `2.0` and `2.0.0` count
  separately and neither is newer. Different words such as `hotfix` and
  `lts` also count separately when they tie. This includes `p` and `patch`.
  `PATCH` and `patch` count once. Inventories keep the versions as written.
- `fleet components` CSV always ends with `also_written`. The column is
  empty when there is no other spelling. `fleet diff` CSV adds
  `change=spelling` and `direction=not comparable`. In JSON, the lists of
  spellings are empty when there are none. The spelling on most sites
  comes first in the report. Ties favour the canonical spelling.
- [Briefs](docs/reference/brief-and-answer.md) with `spellings` or `totals.notices` use format
  1.1. Other briefs and all answers stay at 1.0. `fleet check-answer` reads
  both brief versions. Installed rows tied on acceptance and site count
  now follow release order. This can change `brief_id`. Versions such as
  `V.3.1.0` now appear in full.
- `fleet diff` JSON always has `findings_no_longer_in_data`,
  `same_collection` and `different_advisory_data`, as `[]`, `0` or `false`
  when they do not apply. A version that changed only in spelling counts
  as unchanged, so its findings are "no longer in the advisory data", not
  resolved. The work list gives one version and one update for entries
  that differ only in spelling.
- `report`, `fleet summary` and `fleet findings` read `update_advice` from files of format 1.2, so
  they name the same version as the scan did ("6.7.2, not 6.7.1", "later than 6.7.1") and explain
  it, instead of "at least 6.7.1". For files of format 1.0 and 1.1
  the update target stays the same, except for the fix below.
- `validate`, `report` and `fleet` accept inventory schema 1.2. FleetRune
  0.3 and earlier name the first unknown field, such as `matched_at`,
  `release_data` or `composer_development_left_out`. `validate` and `report`
  refuse the file and `fleet` skips it with a warning.
- The JSON of `fleet findings` and `fleet diff` has `update_advice` in each finding, `null` for
  files of format 1.0 and 1.1. In `fleet summary`, `top_components[].update_to` can now be a later
  version than `fixed_in`, when every site's file of 1.2 names that version as clean ("6.7.2, not
  6.7.1"). The brief for an AI assistant does not carry the advice.

### Fixed

- Restored the published brief 1.0 schema from 0.3.1. The
  [brief reference](docs/reference/brief-and-answer.md#how-a-brief-is-made)
  explains when finding IDs and totals change even in 1.0 briefs.
- `scan --list-data-fields` now lists an unreadable directory named by
  a check as a reason to write inventory 1.2.
- The CI templates check for stale advisory data with
  `inspect --fail-if-stale` on both advisory datasets.
- The documentation site keeps the released inventory schema at its 1.1
  address and publishes 1.2 separately.
- `fleet diff` names the sites that used different advisory data. A rescan
  with different data no longer counts a missing finding for an unchanged
  version as resolved. A finding threshold gives exit 1 for this gap,
  also with `--new-only`. Exit 5 still wins.
- `nightly.sh` includes copy warnings in alerts. Set `ALERT_COPY_WARNINGS=1`
  for a mail about those alone. Alerts describe the alert level without
  naming the internal severity flag. Both site lists accept Windows line endings.
- `snapshot-rsync.sh` stops before replacing a copy with core alone when
  the usual content directory is missing. It suggests `--content-dir=PATH`.
  With `--core-dir=.` it copies `wp-content` as for the standard layout.
- The jq example for plugin CSV uses the file name when the site has no label.

- An inventory of a later schema version than this FleetRune reads was refused with the first
  field it did not know (`unknown field "missing_software"`), which looked like a broken file. It
  is now refused with `schema_version: 1.3 is newer than this FleetRune reads (up to 1.2); update
  FleetRune`. Releases up to 0.3.1 still name the field.
- A standard site whose wp-content is not next to wp-includes (moved by `WP_CONTENT_DIR` in
  `wp-config.php`) only said that plugins and themes were not found. The report and a warning now
  name wp-content and suggest `--content-dir=PATH`. FleetRune still does not read `wp-config.php`.
- The hint after a dataset error named the old layout (`--out=advisories.json`); it now says
  `fetch --source=wordfence --out-dir=DIR`, which writes `DIR/wordfence.json`, as the guides do.
- `fleetrune-advisories` named no flag in its error for a bad one ("invalid arguments for fetch
  (unknown flag or bad value)"). It now names the flag, never the value: "invalid arguments for
  fetch: unknown flag --sourc", and for `--key` it says that the key is read from
  `WORDFENCE_API_KEY` only.
- The "matched nothing" warning about an accepted entry for a Composer package now says, when no
  scan of the run checked Composer packages, that they were not checked, instead of suggesting that
  the entry can go.
- "No supported WordPress layout found" (exit 3) now says that a Bedrock or other Composer site has
  no WordPress until `composer install` has run.
- A line of a sites file with options after the directory and a space instead of a tab
  (`acme<TAB>/srv/acme --core-dir=wp`) failed with "the scan directory does not exist" and a hint
  to check the directory. The hint now says that options must follow a tab.
- `fleet diff` printed two identical rows for a plugin with two main files, such as
  `updated plugin agency-tools 2.0.0 2.0.1` and its resolved finding, and counted both. Text and
  Markdown now name the file of each row, as `scan` does, so the count is of rows that differ. The
  Markdown table of `fleet findings` does the same.
- `fleet summary` and `fleet findings` named the version to update to of all findings of a
  component, also when an accepted finding had the highest fix. Like `scan` and `report`, they now
  say "at least" and the highest fix of the open findings then.

## [0.3.1] - 2026-12-18

### Added

- A line of `hosting.txt` can give the copy of a site `--core-dir` and `--content-dir`, between
  `rsync` and the source, so that a site with another layout can be in the nightly check.
  `check-sites.sh` refuses any other word there. In `scan-all --sites-file`, `LABEL<TAB>DIR` can be
  followed by a tab and `--core-dir=PATH`, `--content-dir=PATH` or `--copy-failed`.

### Changed

- A site whose copy failed is reported as "not scanned, because the copy of this site failed", with
  where to find why, instead of "the scan directory does not exist" and a hint about `fleetrune scan`.
- Each example script states its own exit codes in `--help`. No number changed.
- The quick start of `fleetrune help` fetches with `--source=all`, unsets the key and scans with all
  three files, as the README does.

## [0.3.0] - 2026-12-18

### Added

- `fleetrune fleet brief` writes the findings of saved inventories into one small file without names
  of sites, paths, reasons or components without a finding, for an AI assistant or another tool.
  It says what was not checked, which acceptances end soon, and how many sites it has, and names
  results of 0.2.0 and earlier that can miss vulnerabilities of WordPress itself. `--names-for` shows, only in a terminal, which site is which.
- `fleetrune fleet check-answer` compares an assistant's answer with the brief and refuses it when
  a finding, a site or a warning is missing, a count is wrong, or an ID, a CVE number or a version is
  not in the brief. `--work-list` and `--names-from` print a correct answer as a list of work, and
  `--for-client` as the draft of a report for the owner of one website, which gives of accepted findings only
  their number. It
  warns about a few plainly bad plans and does not judge the advice otherwise.
- `fleetrune schema brief` and `fleetrune schema answer`, and the help topic `brief`.
- `fleetrune scan-all --missing` names the sites on your list that have no result in a folder, and scans nothing.
- An optional [Agent Skill](skills/fleetrune/SKILL.md) for Claude Code and Codex, and a guide:
  [work with an AI assistant](docs/guides/ai-assistant.md). FleetRune itself has no AI in it and stays
  offline.

### Changed

- `fleetrune scan-all` reads every `--sites-file` that you give; before, only the last one counted.
  The same list given twice, under any name, is refused. One list is read as before.

### Fixed

- The release notes no longer have a comment behind the checksum command, which zsh would read as
  more arguments when pasted.
- `snapshot-rsync.sh` and `snapshot-sftp.sh` name the files and folders that they leave out because of
  capital letters in the name, such as `Style.css` of a theme or a folder `MU-Plugins`. WordPress uses
  them on some servers, and before, nothing said that the copy was without them
  ([details](docs/guides/scan-a-snapshot.md#what-is-copied)).
- Both scripts leave out `wp-config.php` in a plugin folder also when its name has capital letters,
  such as `WP-Config.php`, and name it.
- `snapshot-sftp.sh` says which name on the server is too long for your disk, and what to do. It
  stopped with only the message of `mkdir`. The earlier copy stayed, and still does.

## [0.2.1] - 2026-12-17

**Please upgrade and scan again.** 0.2.0 and earlier miss most known vulnerabilities of WordPress
itself on sites that run the first release of a series, such as 6.9. The version they said to
update to could have a known vulnerability too.

### Fixed

- **Vulnerabilities of WordPress 6.9, 6.8, 7.0 and every other version with two numbers were
  missed.** WordPress calls the first release of a series "6.9", and the vulnerability data
  calls it "6.9.0". FleetRune 0.2.0 and all earlier versions took 6.9 for an older version, so they
  left out most of its vulnerabilities and did not say so. With the Wordfence data of December 2026,
  WordPress 6.9 had 21 findings and 6.9.1 had 73.
  - **Who is affected:** everybody with a site whose WordPress version has two numbers, such as 6.9.
    `fleetrune fleet summary DIR` shows the versions. 6.9.1 and other versions with three numbers were
    checked correctly. Some plugins and themes with a version such as 2.0 or 2.0.0 are affected too.
  - **What to do:** scan the sites again with this version. The data can stay as it is. Saved results
    of older versions stay incomplete: `report` and the `fleet` commands now say so for such a WordPress
    version (also for a build of 0.2.0 from source, "0.2.0-dev"), and `fleet findings --fail-on` ends with 1 for it instead of 0.
  - **What you will see:** more findings on these sites, although nothing changed there. `fleet diff`
    and the nightly script show them as new and say why, once. `--fail-on` can now fail
    (exit code 5) where it passed.
  - **Now:** 6.9 and 6.9.0 of WordPress are one release. A pre-release such as 6.9-RC1 is still older. For a
    plugin or theme, 2.0 can be 2.0.0 or an older version, and nobody can tell: a finding is shown when
    either is affected ([the rule](docs/reference/matching.md#two-spellings-of-one-release)). A finding about WordPress 6.9
    disappears when the vulnerability was fixed in 6.9.0: it was wrong. `fleet diff` says so.
  - **Plugins and themes with a "v" in front of the version**, such as "v3.4.1", were taken for older than every
    other version. They had findings about vulnerabilities fixed long ago, and "Update to" could name an older
    version. These findings disappear, and so do those that came from capitals in "Beta", "RC" or "Alpha".
    No other finding about a plugin or theme does.
  - `fleet find --version=6.9.0` now finds 6.9 as well.

- **"Update to" could name a version with a known vulnerability.** 0.2.0 compared that version only
  with the findings of the site, not with the other vulnerabilities in the data. Example: all
  findings of WordPress 6.4.2 are fixed in 6.7.1, and another vulnerability covers 6.5 to 6.7.1.
  0.2.0 said "6.7.1" and nothing about the other one.
  - **Who is affected:** everybody who used "Update to" of `scan`, `report` or the `fleet`
    commands, or `update_to` in JSON and CSV. Old sites most of all. 0.1 has the same fault in
    the text and Markdown of `scan`. This fault did not change the findings, their "fixed in" versions or the exit codes.
  - **What to do:** scan the sites again with this version. If you updated to a version that
    0.2.0 named, a new scan with new data says whether it has a known vulnerability.
  - **Now:** the version is compared with every vulnerability in the data for that plugin, theme,
    package or WordPress. When the first one is vulnerable, the report names the next that is not:
    "6.7.2, not 6.7.1". When there is none, it says "at least" or "later than" and why
    ([all answers](docs/reference/matching.md#what-to-update-the-action-table)).
  - **A finding that nobody has a fix for does not count**, because an update neither causes nor clears it. With
    Wordfence data WordPress core always has one. It remains, and the reports and `fleet`
    views say so: "NO FIX 1", "6.7.1 (1 unfixed)".
  - **`update_to` is `null` more often**: whenever the highest fixed version is vulnerable itself. Saved
    results then say "at least". The JSON has no new fields, and 0.2.0 can read it.
  - `report` and the `fleet` commands do not use the `update_to` in files that 0.2.0 wrote, and
    say "at least" for them.
  - A package whose fixes are written in two ways, such as 3.0 and 3.0.0, has one version to update to.

- **Pasted uninstall commands could delete a folder of your own.** In the upgrade guide, comments stood
  behind the commands. The standard terminal of macOS, zsh, takes the words of a pasted comment for more
  file names, so `rm -r ~/fleetrune   # data, …, scripts` also deleted a folder or file called `scripts` in
  the folder you were in. No command in the guides has a comment behind it now.

## [0.2.0] - 2026-12-17

Composer packages are checked too, findings that attackers are known to use come first, and
a finding that you cannot fix can be accepted with a reason and an end date. New scripts
copy and check all your sites with one command, and a nightly one says only what is new or
was not checked.

Without the new options a scan finds the same as in 0.1 and writes the same JSON. But some
checks that could pass by mistake now fail, and `scan-all` names some sites differently, so
read the next section first. [From 0.1 to 0.2](docs/start/upgrade.md#from-01-to-02) has the
steps in order.

### What you may have to change

- **Upgrade every machine before you use the new options.** Scans with `--accepted`,
  `--exploited` or the data for Composer packages write inventory schema 1.1, which 0.1
  refuses. Other scans still write 1.0, and this version reads both.
- **`fleet findings --fail-on` ends with exit code 1 or 5 where it ended with 0.** If a
  script or a pipeline uses it, run it again. All earlier versions could pass although
  - `--min-severity` kept a finding out of the list, such as a high one with
    `--min-severity=critical --fail-on=high`;
  - a site was scanned without `--advisories`, or only partly;
  - a folder that you named had no inventories. Every `fleet` command now ends with 1 for
    that;
  - the Composer packages of a site were listed, not checked. Add the new data for them, or
    leave `--include-composer` out.
- **`fleet diff` says "resolved" and "removed" only with proof.** Earlier versions also said
  so when the second scan could not read the plugins folder or the version, or when a
  symbolic link had taken the place of a plugin. If you read its JSON, such findings moved
  from `findings_resolved` to `findings_unconfirmed`, and such components from `removed` and
  `added` to `not_seen_now` and `not_known_before`. CSV has the changes
  `finding_unconfirmed`, `not_seen_now` and `not_known_before`.
- **Copy `examples/snapshot-rsync.sh` again if you scan copies of sites, and make new
  copies.** It left out plugins and themes in a folder called `uploads`, or with a name that
  ends in `.log` or `.sql`, without a word. An update that kept the size and time of a file
  was not copied. Now the script compares the copy with the site and fails when something is
  missing. It replaces the whole copy each time, so keep no files of your own there. The
  rsync command in `fleetrune help snapshots` had the same fault, and also left out plugins
  called `vendor` and symbolic links: copy it again too.
- **`scan-all` makes other labels and file names for some sites without a label of their
  own.** `/home/bakery/public_html` was `public_html` and is now `bakery-public_html`,
  whatever the order of the sites. Sites that still cannot be told apart stop the run
  ([rules](docs/reference/cli/scan-all.md#labels-and-file-names)). Change scripts that name
  such files, and begin with a new `--out`: in an old one the site is there twice. A label
  can now contain the name of a client.
- **In an `--out` that is used again, the old result of a site that cannot be scanned now**
  is renamed to `LABEL.json.old`. It stayed in place before and passed for a new one.
- **Vulnerability data without any records is refused** (exit code 2). It gave "no known
  vulnerabilities" for every site.
- **Scripts that read the output of the `fleet` commands:** CSV has more columns, not only
  at the end, so read them by name. The text output has changed: read CSV or JSON. With
  these two, stderr now says what was not checked or is not shown.
- **Copy the [CI template](docs/guides/ci.md) and the [systemd
  units](docs/guides/schedule.md) again.** They use all the data, and the units a new folder
  and list of sites.

### Added

- **Composer packages are checked for known vulnerabilities**, with a second data file that
  needs no key. Give `--advisories` twice, with `--include-composer`. A vulnerability that
  is in both files for a plugin installed through Composer is one finding. Reports and the
  `fleet` commands also name plugins and themes that `composer.lock` has and the site does not
  ([guide](docs/guides/check-composer-packages.md)).
- **Known exploited vulnerabilities.** `--exploited=FILE` marks the findings on the list of
  the US agency CISA and puts them first. `--fail-on=exploited` fails for those alone,
  `--fail-on=high,exploited` for both, and `--min-severity` takes the same values
  ([guide](docs/guides/known-exploited.md)).
- **Accepted findings.** `--accepted=FILE` names findings that you have reviewed, each with
  a reason and an end date. They stay in every report and do not count for `--fail-on` until
  that date, or until attackers are known to use them. `fleet summary` names those that end
  within 30 days, and `fleetrune validate` checks the file
  ([guide](docs/guides/accept-findings.md)).
- **What is new since the last scan.** `fleet diff` also compares two folders, site by site.
  With `--new-only --min-severity=high,exploited --fail-on=high,exploited` it shows what is
  new and serious, and fails for that or when less was checked than before
  ([reference](docs/reference/cli/fleet.md#two-directories)).
- **`fleetrune report FILE`** shows a saved result as the report that `scan` printed.
- **`fleetrune-advisories fetch --source=all --out-dir=DIR`** gets all three data files.
  When one fails, the old one stays.
- **Scripts for all your sites**, each with `--help`, in [one
  folder](docs/start/install.md#one-folder-for-everything):
  - `check-sites.sh` copies and checks every site on your lists;
  - `nightly.sh` runs it and prints only what is new and serious, or is checked less than
    before, so that cron sends a mail only then ([guide](docs/guides/schedule.md));
  - `snapshot-sftp.sh` copies a site from a host without `rsync`. Both copying scripts also
    name other WordPress sites in the folders of the one they copy.
- A guide for [sites on shared hosting](docs/guides/shared-hosting.md) and a
  [glossary](docs/reference/glossary.md).

### Changed

- **`fleet summary` is made for many sites**: the critical and high findings first, then the
  vulnerable components, then the sites. It says how many findings are repeats, because a
  plugin with several main files has each of them more than once.
- **The `fleet` commands say which version to update to.** It clears all findings of the plugin
  that have a fix, not only one of them. Where a later version can be needed they say "at
  least", and always for results with schema 1.0
  ([details](docs/reference/cli/fleet.md#which-version-to-update-to)).
- Warnings name the plugin, theme or package that could not be checked. The `fleet` commands
  name the sites that were only partly checked, or whose list of plugins, themes or packages
  is missing or incomplete.
- Common mistakes get an answer that says what to do: a mistyped command or option, a `~`
  that was not replaced, the arguments of `fleet find` in the wrong order, a folder of sites
  given to `scan`.
- `fleet find` without a match says how many sites it searched and what to try.
- Tables fit a terminal of 40 columns, and no name is broken in the middle of a word.
- Reports print the ID of an advisory when its link does not contain it.
- JSON gains fields and loses none, apart from the ones of `fleet diff` above. `not_checked`
  of `fleet find --type=any` now also has the sites without a list of Composer packages.
  [Schema 1.1](docs/reference/inventory-schema.md#what-11-adds) is described in
  the reference.

### Fixed

- A site with a plugin `foo.php` and a must-use plugin `foo.php` in another version could
  not be scanned with `--advisories`. All earlier versions stopped with an internal error.
  Each of the two is now compared with its own version.
- `snapshot-rsync.sh` makes the folder above a copy readable only by you, when it was not there.
- CSV protects against spreadsheet formulas also when a cell starts with the full-width form
  of `=`, `+`, `-` or `@`.

## [0.1.2] - 2026-12-16

Never published: there is a tag, but no release to install. These changes came out with 0.2.0.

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

[Unreleased]: https://github.com/fleetrune/fleetrune/compare/v0.7.0...main
[0.7.0]: https://github.com/fleetrune/fleetrune/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/fleetrune/fleetrune/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/fleetrune/fleetrune/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/fleetrune/fleetrune/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/fleetrune/fleetrune/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/fleetrune/fleetrune/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/fleetrune/fleetrune/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/fleetrune/fleetrune/compare/v0.1.1...v0.2.0
[0.1.2]: https://github.com/fleetrune/fleetrune/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/fleetrune/fleetrune/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/fleetrune/fleetrune/releases/tag/v0.1.0
