---
title: "Command-line reference"
description: "Every command of the programs, how arguments are parsed, the environment variables they read, and the built-in help topics."
weight: 10
---

# Command-line reference

The programs of FleetRune, command by command. The help text on these
pages is the output of the programs themselves. The examples run from the root
of a clone, against the made-up sites in `testdata/`. The commands that you need most are on one
page in the [cheat sheet](../cheat-sheet.md).

Build `fleetrune-upload` from `next`. No release includes it yet.
FleetRune Cloud is not publicly available yet.

## Commands

| Command | What it does | Touches |
| --- | --- | --- |
| [`fleetrune scan DIR`](scan.md) | Inventory one site and optionally match a dataset | `DIR` (read-only), the dataset files, release file, exploited list, accepted file and saved WP-CLI list |
| [`fleetrune scan DIR --dry-run`](scan.md#look-before-you-scan) | Show the paths a scan of `DIR` would read | nothing (not even `DIR`) |
| [`fleetrune scan --explain`](scan.md#look-before-you-scan), `--list-checks`, `--list-data-fields` | Describe the tool | nothing |
| [`fleetrune scan-all --out=OUT DIR...`](scan-all.md) | Scan several sites, save `OUT/LABEL.json` each, print a fleet summary | each `DIR` (read-only), the dataset files, release file, exploited list, accepted file, sites file and saved WP-CLI lists. Writes only into `OUT` |
| [`fleetrune rematch DIR --advisories=FILE`](rematch.md) | Compare saved versions with new data | inventories and local data files, writes only into an optional `--out-dir` |
| [`fleetrune accept --file=FILE`](accept.md) | Add, list or remove a decision | the accepted file and optional inventory, writes only the accepted file |
| [`fleetrune report FILE`](report.md) | Show a saved inventory as a report | that file |
| [`--audience=client`](fleet.md#client-markdown) with `report`, `fleet updates` or `fleet diff` | Markdown for one client or all of them | saved inventories, writes files only with `--out-dir` |
| [`fleetrune fleet summary\|find\|components\|coverage\|updates\|findings\|diff`](fleet.md) | Questions across saved inventories | the inventory files you name |
| [`fleetrune fleet brief`](fleet.md#brief), [`check-answer`](fleet.md#check-answer) | Findings without names of sites for an AI assistant, and a check of its answer | the inventory files, the brief and the answer you name |
| [`fleetrune validate FILE`](validate-and-schema.md#fleetrune-validate) | Check inventory files and accepted files | those files |
| [`fleetrune schema inventory\|advisories\|accepted\|exploited\|brief\|answer`](validate-and-schema.md#fleetrune-schema) | Print a built-in JSON Schema | nothing |
| [`fleetrune version`](validate-and-schema.md#fleetrune-version), `fleetrune help` | Version, help pages | nothing |
| [`fleetrune-advisories fetch`](fleetrune-advisories.md) | Download from one or more sources, write a file for each | network, the `--out` file or `--out-dir` |
| [`fleetrune-advisories convert`](fleetrune-advisories.md) | Normalize a feed file you already have | `--in`, `--out` |
| [`fleetrune-advisories inspect FILE`](fleetrune-advisories.md) | Validate and summarize a dataset | that file |
| [`fleetrune-upload DIR`](fleetrune-upload.md) | Show what would be sent to FleetRune Cloud (not publicly available yet) | the inventories, the sites file |
| [`fleetrune-upload DIR --send`](fleetrune-upload.md) | Send the approved inventories | the same, the token, network |

`fleetrune` with no arguments prints this overview and exits 0, as
`fleetrune help` does:

<!-- BEGIN GENERATED: help -->

```text {class=flow}
FleetRune lists a WordPress site's core, plugins and themes, and possible known
vulnerabilities from a local advisory dataset. It reads files without running
them, never writes to the site and never uses the network.

Most used:
  fleetrune scan DIR                              what is installed in one site
  fleetrune scan DIR --advisories=FILE            ... and which of it has known vulnerabilities
  fleetrune scan DIR --label=NAME --format=json > NAME.json     save an inventory
  fleetrune scan-all --out=DIR SITE...            save an inventory of each site in DIR
  fleetrune fleet summary INVENTORY-DIR           every saved site at a glance
  fleetrune fleet find SLUG INVENTORY-DIR         which sites run a plugin, and which version

Quick start: the second line waits for the key. Paste it and press Enter.
  mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data" && cd "$HOME/fleetrune/data"
  read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
  fleetrune-advisories fetch --source=all --out-dir=.; unset WORDFENCE_API_KEY
  fleetrune scan /var/www/example.com --include-composer --advisories=wordfence.json \
    --advisories=osv-packagist.json --exploited=cisa-kev.json
  fleetrune help advisories       how to get the free key, and what findings mean

Commands: scan, scan-all, rematch, accept, report, fleet, validate, schema, version, help
Help:     fleetrune help scan | scan-all | rematch | accept | report | fleet | validate | schema
Topics:   fleetrune help advisories | exploited | accepted | brief | exit-codes | security |
          snapshots | ci
```

<!-- END GENERATED -->

What the commands print and where: [output](../output.md). What they return:
[exit codes](../exit-codes.md).

## Argument parsing rules

- Flags go after the command: `fleetrune scan DIR --format=json`, not
  `fleetrune --format=json scan DIR`. For `fleet`, after the subcommand.
- Flags may come before or after positional arguments. After a literal `--`,
  everything is positional (for a directory whose name starts with `-`).
- `--flag=value` and `--flag value` both work; `-flag` works too. Use `=` when
  a value contains spaces: `--label="Acme Ltd"`.
- Boolean flags take no value (`--no-color`, not `--no-color=yes`).
- Unknown flags and bad values are errors (exit 2). Error messages name the
  flag but never echo its value, in case it was a pasted secret. For a mistyped
  command or flag they suggest the one that was probably meant.
- The shell replaces `~` only at the start of a word, so `--advisories=~/data.json`
  reaches `fleetrune` as it is written. It is refused with a message; write
  `--advisories="$HOME/data.json"`. The same goes for a `~` in a sites file.
- `fleetrune-advisories` uses Go's standard flag parsing (only `inspect`
  also accepts flags after its file). Its error for a bad flag names the flag, not
  the value ("invalid arguments for fetch: unknown flag --sourc"), but suggests nothing.
  `fleetrune-upload` uses the same parsing, accepts flags before and after its argument,
  and its error for a bad flag is generic.

## Environment variables

| Variable | Read by | Effect |
| --- | --- | --- |
| `NO_COLOR` | `fleetrune` | Any non-empty value turns colour off ([no-color.org](https://no-color.org)). |
| `TERM` | `fleetrune` | `dumb` turns colour off. |
| `COLUMNS` | `fleetrune` | Text width for reports, help tables and fleet views, if 40 to 300; otherwise 100. |
| `HOME` | `fleetrune scan`, `scan-all` | Your home directory, and every directory above it, is refused as a scan directory (compared by device and inode). Without relying on `HOME`, `/root`, the usual home parents (`/home`, `/Users`, `/var/home`, `/usr/home`) and any directory directly below them owned by you are refused too, so unsetting or changing `HOME` does not get round it. |
| `WORDFENCE_API_KEY` | `fleetrune-advisories fetch` | The API key. Required to fetch the source `wordfence`, and not used for the others; printable ASCII without spaces, up to 1024 characters. Never printed. `convert` and `inspect` ignore it. |
| `FLEETRUNE_CLOUD_TOKEN` | `fleetrune-upload --send` | The token, unless `--token-file` is given. Both together are an error. Never printed. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower-case forms) | `fleetrune-advisories fetch`, `fleetrune-upload --send` | Standard Go proxy settings for the connection. |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | `fleetrune-advisories fetch` and `fleetrune-upload --send`, on Linux | A file, or directories separated by `:`, with the CA certificates to trust instead of the system's. Whoever sets them decides which servers these programs trust. |

Nothing else configures FleetRune: no config file, no other variables. No
variable can widen what the scanner reads or raise a limit. Variables of
the Go runtime (`GODEBUG`, `GOMAXPROCS`, `GOGC`, `GOMEMLIMIT`, `GOTRACEBACK`)
are honoured by every Go program, these included; they change performance
and diagnostics, not what is read or written (`TestEnvironmentIgnored` in
`tests/security`).

## Script variables

Set these variables in the job that runs the
[example scripts](../../guides/schedule.md#programs-on-path).

| Variable | Default | Read by | Effect |
| --- | --- | --- | --- |
| `ALERT_ON` | `high,exploited` | `nightly.sh`, `upload-nightly.sh` | Which changes to report. Use `updates` alone for new releases. Each value has its own folder under `reported/`. |
| `FAIL_ON_INCOMPLETE` | `0` | `nightly.sh` | `1` reports gaps that appear or go away. |
| `BY_CLIENT` | `0` | `nightly.sh` | `1` adds [client sections](../../guides/schedule.md#client-sections) to the mail. |
| `ALERT_COPY_WARNINGS` | `0` | `nightly.sh` | `1` reports [copy warnings](../../guides/schedule.md#copy-warnings) even on an otherwise quiet night. |
| `REMATCH_FAILED` | `1` | `nightly.sh`, `upload-nightly.sh` | Check the last scan up to seven days old [after a failed copy](../../guides/schedule.md#when-a-copy-fails). Set to `0` to skip it. |
| `REMATCH_KEEP_DAYS` | `7` | `nightly.sh` | Remove older [rematch folders](../../guides/schedule.md#when-a-copy-fails) on each run. Give 0 to 99999 days. `0` keeps them all. |
| `FLEETRUNE_NOTIFY_URL_FILE` | unset | `notify.sh` | Private file holding the [webhook URL](../../guides/schedule.md#without-mail). Owner must be the job user or root, with no permissions for group or others. |
| `FLEETRUNE_NOTIFY_URL` | unset | `nightly.sh`, `notify.sh` | Secret URL from the job environment. Leave unset when using the file. |
| `FLEETRUNE_NOTIFY_BASE_URL` | unset | `notify.sh` | Optional HTTPS link to your report page. The channel can see it. |
| `NOTIFY_SITES` | `0` | `nightly.sh`, `notify.sh` | `1` shares up to five site labels with client IDs in [chat alerts](../../guides/schedule.md#without-mail). Leave it off if the channel must not see names. |
| `WAIT_MINUTES` | `180` | `nightly.sh` | Minutes to wait for another run in the same folder. |
| `FLEETRUNE` | `fleetrune` on `PATH` | `nightly.sh`, `check-sites.sh` | Path to the scanner. |
| `FLEETRUNE_ADVISORIES` | `fleetrune-advisories` on `PATH` | `fetch-data.sh` | Path to the fetcher. |
| `FLEETRUNE_ADVISORY_AGES` | empty | `check-sites.sh`, `nightly.sh`, also via `upload-nightly.sh` | [Age limits](../../guides/schedule.md#local-advisories) for scans and rematches, one `SOURCE:AGE` per line. |
| `FLEETRUNE_EXTRA_ADVISORIES` | empty | `check-sites.sh`, `nightly.sh`, also via `upload-nightly.sh` | [Additional WordPress files](../../guides/schedule.md#local-advisories), one path per line. Applies to scans and rematches after a failed copy. |
| `FLEETRUNE_WORDFENCE` | `DIR/data/wordfence.json`, then `DIR/advisories.json` | `check-sites.sh`, also via `nightly.sh` and `upload-nightly.sh` | [Another path](../../start/first-night.md#if-the-data-has-another-name) for the WordPress dataset. Relative to the working directory. A missing file stops the job. |
| `FLEETRUNE_RSYNC` | `rsync` on `PATH` | `setup-collector.sh`, `check-sites.sh`, `snapshot-rsync.sh` | Path to the local rsync program. |
| `RSYNC_RSH` | rsync's default remote shell | `snapshot-rsync.sh` via rsync | Remote shell for the copy. With `--identity` the script sets its own SSH command. `setup-collector.sh` also sets its own for verification. |
| `TMPDIR` | `/tmp` | `setup-collector.sh` | Parent of the temporary directory for verification. |
| `HOME` | job user's home | `check-sites.sh`, `nightly.sh`, `upload-nightly.sh`, `fetch-data.sh` | The first three use `$HOME/fleetrune` when you omit the directory. The fetch job reads `wordfence.env` there and writes to `data/` there. |
| `PATH` | inherited | all scripts | Where to find programs. `fetch-data.sh`, `nightly.sh` and `upload-nightly.sh` append `/usr/local/bin` and `/opt/homebrew/bin`. |
| `WORDFENCE_API_KEY` | unset | `fetch-data.sh` via the fetcher | Set the feed key in `wordfence.env`. |
| `FLEETRUNE_CLOUD_TOKEN` | unset | `upload-nightly.sh` via the uploader | Token for `--send`. Leave unset with `--token-file`. |
| `RSYNC_LINKS` | unset, copy links as links | `snapshot-rsync.sh` | `drop` leaves links out of the copy. The scanner then cannot report them. |
| `RUN_DATE` | today's local date | `check-sites.sh` | Inventory folder date (`YYYY-MM-DD`). `nightly.sh` sets it so a run across midnight uses one date. |

`upload-nightly.sh` passes the environment to `nightly.sh`. Only
`nightly.sh --notify=SERVICE` enables notifications. The upload script
does not take that option.

When a site asks for core checksums, `nightly.sh` adds `checksums` to its
default. Set `ALERT_ON=high,exploited,checksums` explicitly for
`upload-nightly.sh` in that case so both scripts use the same folder.

The [CI examples](../../guides/ci.md) have their own settings.

| Variable | Default | Read by | Effect |
| --- | --- | --- | --- |
| `FLEETRUNE_REF` | pinned release for site scans, unset for a component | all three workflows | Build this revision. The component workflow needs a full commit SHA from the repository settings. |
| `SITE_DIR` | `.` | all three workflows | Directory to scan in the checkout. |
| `COMPONENT_SLUG` | unset | `github-actions-component.yml` | Installed plugin or theme slug. Overrides the header and folder name. |
| `FAIL_ON` | `high,exploited` | all three workflows | Threshold for the scan. The component workflow also includes `incomplete` by default. |
| `SCAN_OPTIONS` | empty | all three workflows | Extra scan flags separated by spaces. |
| `MAX_DATA_AGE` | `7d` | all three workflows | Oldest advisory data the job accepts. |
| `FLEETRUNE_ACCEPTED` | unset | all three workflows | Accepted file contents in the two Actions workflows (passed as `ACCEPTED`). File path in `gitlab-ci.yml`. |
| `COMPOSER_INSTALL` | `false` | `github-actions.yml`, `gitlab-ci.yml` | Set to `true` to install dependencies in a separate step. |
| `COMPOSER_AUTH` | unset | Composer in the install step | Credentials for private packages. Keep them out of the scan. |

## Help topics

`fleetrune help TOPIC` prints background that belongs to no single command.
The topic `exit-codes` is on the page [exit codes](../exit-codes.md), and
`accepted` on the page [accepted file](../accepted-file.md) and `exploited` on
[known exploited vulnerabilities list](../exploited-list.md). `brief` is on the page
[brief and answer](../brief-and-answer.md).

### fleetrune help advisories

<!-- BEGIN GENERATED: help advisories -->

```text {class=flow}
Vulnerability check: advisories

FleetRune ships no vulnerability data. You download it with the separate
fleetrune-advisories program (it uses the network and never reads website
files), then scans match against that file offline.

1. Get a Wordfence Intelligence API key (free)
   Sign in at wordfence.com, open your account's Integrations section and
   create a Vulnerability Data Feed API key. The key is shown once; keep it
   like a password. It is for your account only: fetch on one machine you
   control and copy the dataset to others. Never put the key on a client's
   server. The data has its own licence (the Wordfence Intelligence Terms and
   Conditions): every copy of findings, also one pasted into a ticket or
   email, must keep the attribution stored in the dataset, which FleetRune
   prints with the findings. Summary: docs/guides/vulnerability-data.md.

2. Fetch the dataset (once a day is plenty; the feed is rate-limited). The first
   line waits for the key: paste it and press Enter.
     read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
     mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
     fleetrune-advisories fetch --source=wordfence --out-dir="$HOME/fleetrune/data"
     unset WORDFENCE_API_KEY
   Typed like this the key is not shown, not stored in the shell history and
   not visible in the process list. There is no flag for it. For cron or
   systemd keep it in an environment file that only the fetch user can read
   (mode 0600), never in the crontab line.
   The file is data/wordfence.json. Keep it outside every site directory: scan
   refuses a dataset inside the directory it scans.

3. Inspect it
     fleetrune-advisories inspect "$HOME/fleetrune/data/wordfence.json"
   shows source, feed and fetch time, age, record counts and attribution.

4. Air-gapped machines
   Download the Wordfence production feed on a connected machine, carry the
   file over, and convert it there:
     fleetrune-advisories convert --source=wordfence --in=production.json --out=advisories.json
   Give the time you got the data with --fetched-at=RFC3339. Otherwise convert
   uses the file date, which can change when you copy the file.

5. Scan
     fleetrune scan ./example.com --advisories="$HOME/fleetrune/data/wordfence.json"
   An unreadable, invalid or oversized dataset is an error (exit code 2): the
   scan never quietly continues without the check.

Composer packages (Bedrock and other sites with a composer.lock)
   A second dataset covers them. It needs no key:
     fleetrune-advisories fetch --source=osv-packagist --out-dir="$HOME/fleetrune/data"
     fleetrune scan ./bedrock --include-composer \
       --advisories="$HOME/fleetrune/data/wordfence.json" \
       --advisories="$HOME/fleetrune/data/osv-packagist.json"
   With the Wordfence key in the environment, --source=all fetches vulnerability data
   in one step: wordfence.json, osv-packagist.json and cisa-kev.json. When one
   fails, its old file stays, the others are still written, and the exit code
   says that something went wrong.
   Fetch releases separately with --source=releases --out-dir=DIR. This reads
   both public directories and core offers, without a list of installed plugins.
   Schedule at most one fetch a day. The default timeout is 30 minutes.
   Progress goes to stderr every 25 pages. Use fleetrune-advisories inspect
   DIR/releases.json to see coverage and why rows were skipped.
   Use scan --releases=DIR/releases.json without or alongside advisories.
   Either dataset can be used alone; the report then says what was not checked.
   Only packages in composer.lock are checked, at the version locked there.
   Development packages are checked too and marked; they count for --fail-on.
   A package locked to a branch, such as dev-main, has no version to compare:
   when it has advisories it is listed as could not be checked.
   After reviewing the commit and advisories, give
   --composer-unversioned=vendor/name@YYYY-MM-DD. The review counts through
   that UTC day, at most 12 months ahead. Without a date it never expires.
   Check again when either changes.
   WordPress core installed as a package (roots/wordpress, for example) is
   checked by its version with the Wordfence data, never as a package.
   A plugin installed through Composer can be in both datasets. The same
   vulnerability (by CVE number) is then one finding, under the plugin, that
   also names the package; update it with Composer. Reports without a CVE number
   in common stay two findings that name each other.
   "Malicious package" means that the package itself is malware: remove it, do
   not update it.

Staleness: the dataset is stale when it was fetched, or the feed itself was
last updated, more than 7 days before the scan (either one is enough: a
fresh download of a feed that stopped updating is still old data). A stale
dataset is still used. The status line and stderr warn. In JSON, check
stale in advisories, each entry of additional_advisories and
composer_advisories. Change the threshold with --max-advisory-age=36h
or =14d. Add --advisory-age=local:30d for a dataset with source local.
The other sources keep the shared limit.
Advisories published after the fetch are missing whatever the
threshold. A dataset dated more than 24 hours after the scan counts as stale
as well, because its age cannot be known: check the clock, or recreate the
dataset. Up to 24 hours is reported as a clock difference only. A scan
that writes format 1.2 or later refuses a fetch date more than 24 hours ahead.
Use --fail-on=incomplete for exit 6 on stale data, also with a severity.

What a finding means: the installed version of a component with that slug
falls inside an affected version range of an advisory. It is a POSSIBLE known
vulnerability: exposure by version, not proof that the site can be exploited
(the plugin may be inactive, the vulnerable feature unused, or mitigated).
Even with --wp-cli, inactive plugins count at full severity. Their files
can still be reached directly. Delete an inactive plugin if you no longer need it.

Two spellings of one version: WordPress 6.9 is the release that advisories call
6.9.0. For a plugin or theme, 2.0 can be 2.0.0 or an older version. Nobody can
tell, so a finding is shown when either is affected. A "v" in front of a version
does not count: v3.4.1 is 3.4.1.

Renamed plugin folders: advisories are matched by the plugin's folder name
(its slug). A plugin installed under another folder name, as some premium
bundles and manual uploads do, misses advisories under the original slug.
Use --plugin-coverage with scan or scan-all and a WordPress dataset.
A record for another version still counts. Read saved results with
fleet coverage DIR. Add --releases to flag missing directory entries.
For a local advisory file, use fleetrune schema advisories and check the
file with fleetrune-advisories inspect FILE. Add --advisories=local.json
to the regular scan. A rematch keeps each site's WordPress sources.
Use --replace-advisories to change them. Use a distinct source for each WordPress
file. With a shared CVE on the same installed component, the first file
supplies the finding and also_reported lists the other reports. The
highest severity counts. Any of the IDs can be accepted. Local records
match by slug and version. They cannot specify a publisher or override
low confidence. Compare the installed files with the publisher's copy.
An accepted file marks reviewed findings. It cannot supply an advisory.

Informational notices: advisories without a severity rating (CVSS 0 or
rating None in the source) are listed last as "informational", are not
counted as vulnerabilities and never trigger --fail-on.

Fixed version: the lowest patched version above the installed one, so a
site on an older branch sees that branch's fix (WordPress 5.8.1 is told
5.8.3, not 6.7.2). None is shown when no patched version is newer.
"branch fix" after the version means the advisory lists several fixes and
this one is itself inside an affected range: it fixes its own branch only,
so read the advisory before moving to a newer branch.

Confidence "low" (marked * in text output): the plugin declares a custom
Update URI. A fork can share the same slug. Check the edition and version
even for a local advisory. The severity and --fail-on stay the same.

"Could not be checked": the component has advisories but its version is
unknown or not comparable (and core is always listed when its version is
unknown). It was NOT found safe; check it by hand. This makes the
vulnerability check, and so the scan, partial (exit code 1).

What no finding does NOT mean: that the site is secure. Premium plugins,
custom code, themes from marketplaces and anything disclosed after the fetch
may be absent from the dataset. The server, PHP and code bundled inside plugins
are not checked, and Composer packages only with a dataset for them.
```

<!-- END GENERATED -->

### fleetrune help ci

<!-- BEGIN GENERATED: help ci -->

```text {class=flow}
FleetRune in CI

Scan the checked-out site, fail the job on high or critical findings, keep the
inventory as an artifact. Fetch the dataset in its own step so the API key is
never in the scanner's environment, and write it outside the checkout: scan
refuses a dataset inside the directory it scans. Fetch at most once a day
(the feed is rate-limited); cache the file between jobs.

Use --fail-on=incomplete to stop on gaps in coverage (exit 6). Combine it
with a severity as in --fail-on=high,incomplete. A finding that counts still
gives 5. Save the inventory in both cases. See 'fleetrune help exit-codes'.
Use --include-composer=if-present when a site need not have a lockfile.
For one theme or plugin use scan --component DIR. It reads composer.lock
if present. In examples/github-actions-component.yml pin FLEETRUNE_REF
to a full commit SHA. Set COMPONENT_SLUG to the installed slug or leave
it empty to use Text Domain. A folder guess makes the scan partial.
It fails the default job (6). Without incomplete the job warns on exit 1.

For core files, set --core-checksums=DIR and add checksums to --fail-on,
for example --fail-on=high,checksums. Use a trusted directory outside the site.
A different or missing core file gives 5. No matching file gives 1.

Use --fail-on=high. With Wordfence data, --fail-on=medium (or low) fails for
every site, also a fully updated one: CVE-2017-14990 (medium) covers all known
WordPress versions and has no fix. The report's headline says how many findings
have no fix. To use a stricter limit, accept such a finding with a reason and
an expiry date in a file outside the checkout, and add --accepted=FILE: see
'fleetrune help accepted'.

A site with a composer.lock: fetch with --source=all --out-dir=DIR, and scan
with --include-composer and --advisories given twice (see 'fleetrune help
advisories'). To fail on what attackers are known to use as well, add
--exploited=FILE and --fail-on=high,exploited (see 'fleetrune help exploited').

Complete templates, ready to copy, with Composer packages, the list of exploited
vulnerabilities and a readable report: examples/github-actions.yml and
examples/gitlab-ci.yml in the source code, explained at
https://docs.fleetrune.com/guides/ci/. The parts below show only the principle.

GitHub Actions:
  - name: Fetch advisories
    env:
      WORDFENCE_API_KEY: ${{ secrets.WORDFENCE_API_KEY }}
    run: fleetrune-advisories fetch --source=wordfence --out="$RUNNER_TEMP/advisories.json"
  - name: Scan
    run: |
      fleetrune scan . --advisories="$RUNNER_TEMP/advisories.json" \
        --format=json --fail-on=high > "$RUNNER_TEMP/inventory.json"
  - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
    if: always()
    with: { name: wordpress-inventory, path: "${{ runner.temp }}/inventory.json" }

GitLab CI (two jobs, so the scanner never sees the key):
  fleetrune-advisories:
    stage: build
    environment: { name: advisories, action: prepare }
    script:
      - fleetrune-advisories fetch --source=wordfence --out=/tmp/advisories.json
      - mv /tmp/advisories.json advisories.json
    artifacts: { paths: [advisories.json], expire_in: 1 day }
  wordpress-vulns:
    stage: test
    script:
      - mv advisories.json /tmp/advisories.json
      - >
        fleetrune scan . --advisories=/tmp/advisories.json
        --format=json --fail-on=high > inventory.json
    artifacts:
      when: always
      paths: [inventory.json]
  (set WORDFENCE_API_KEY as a masked CI/CD variable, scoped to the
  environment "advisories")

Exit codes a pipeline sees: 5 = finding or checksum threshold hit,
6 = incomplete coverage with the option above, 1 = partial inventory (something could not be read or
compared; the report says what), 2/3/4 = no inventory. To fail only on findings and accept
partial scans:
  code=0; fleetrune scan ... || code=$?; [ "$code" -eq 1 ] && code=0; exit "$code"

stdout carries exactly one JSON document; warnings go to stderr. Validate a
stored inventory with 'fleetrune validate inventory.json'; the schema is
'fleetrune schema inventory'.
```

<!-- END GENERATED -->

### fleetrune help security

<!-- BEGIN GENERATED: help security -->

```text {class=flow}
Security: what FleetRune does and does not guarantee

The boundary
  - Reads only the fixed paths listed by 'fleetrune scan --explain', each with
    a byte limit, through one confined reader: every open is relative to a
    handle on DIR, and a symbolic link anywhere below DIR is refused, not
    followed (openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS on Linux,
    O_NOFOLLOW_ANY on macOS). FIFOs, sockets and devices are never opened.
  - On Windows scan opens one name at a time on local NTFS.
    It refuses every reparse point, including junctions and volume mounts,
    also on the way to DIR and the files you give with flags. Only those
    paths allow 8.3 aliases. It gets the long path from the open handle.
    It requests list access only where it lists a directory. Device names
    and alternate data streams are refused everywhere. No scan-all.
  - scan opens files read-only; it never creates, writes, renames or deletes
    anything. scan-all writes only the inventories, only into its --out
    directory, which must be outside every site. rematch reads saved inventories
    and local data. Give it a new or empty --out-dir outside every site.
    Client reports with --out-dir save Markdown under the same rules on
    Linux and macOS. Check each site's client ID before sharing a report.
    accept edits only --file on Linux and macOS. Leave sites unmounted.
    Give it a private directory outside the sites. It cannot know custom
    site roots. Reasons and reviewer names can appear in reports.
  - Executes nothing: no PHP, no WP-CLI, no shell, no subprocess. The binary
    contains no network or subprocess code (checked in its tests).
  - Treats every file name, header and dataset string as hostile: bounded
    grammars, control and bidi characters removed before display, JSON
    escaped. Errors never print file content, OS error text or absolute paths.
  - Refuses /, your home directory and anything above it as DIR.
  - Fixed limits (no flag or environment variable raises them):
      - plugin and theme headers: first 8 KiB of each file
      - wp-includes/version.php: first 64 KiB
      - composer.lock: 16 MiB (larger files are refused, not truncated)
      - core checksums: 2 MiB, 10,000 entries. Core files: 16 MiB each, 128 MiB in total
      - directory entries listed per scan: 10,000
      - plugins, themes and Composer packages together: 5,000
      - advisory dataset: 256 MiB, 500,000 records; findings: 20,000
      - accepted file: 1 MiB, 5,000 entries, expiry at most 12 months ahead
      - WP-CLI list: 2 MiB, 5,000 entries
      - list of known exploited vulnerabilities: 8 MiB, 50,000 entries
      - JSON output: 8 MiB
      - advisory matching: 50,000,000 version comparisons, within the scan deadline
      - scan deadline: 30s

Residual risks (not prevented by FleetRune)
  - It runs with the permissions of the account that starts it. Confinement
    limits which paths it opens, not what that account could read.
  - Hard links inside DIR to files elsewhere are ordinary files and are read.
  - On Unix a filesystem mounted below DIR is entered like any directory.
  - On Windows a filter driver can redirect a folder without a reparse
    point. Use a local copy outside mapped folders. NTFS can block renames
    of directories above DIR while the scanner holds it open.
  - A tree that changes during the scan can give inconsistent results.
  - Access times may change, and reads affect caches and disk load.
  - The deadline is checked between reads; a read that hangs in the kernel
    (a dead network filesystem) is not interrupted.
  - Component names, versions and advisory text are untrusted metadata: they
    can be false, and a crafted name can still carry encoded data. Review
    reports before sharing; JSON with --include-composer may name private
    packages.
  - An old or false --wp-cli list can give a wrong state. Check before deleting a plugin.
  - A false or incomplete checksum file can hide or invent differences.
    Only listed core paths are compared. MD5 does not prove authenticity.
  - A false release file can invent or hide updates. Only fleetrune-advisories
    downloads public releases. It sends no inventory or site name.
  - A tampered dataset can hide or invent findings, and a tampered --exploited
    list can hide or invent marks.
  - Whoever can edit the --accepted file decides which findings count for
    --fail-on. They stay visible in every report.

Strongest setup: scan a sanitized snapshot (no secrets, no symlinks) in a
read-only container without network, as a non-root user. See
'fleetrune help snapshots'.

How to verify
  - Source: go list -deps ./cmd/fleetrune | grep -E '^(net|net/http|os/exec)$'
    prints nothing.
  - Binary: go tool nm fleetrune | grep -c -E 'net/http\.|os/exec\.' prints 0.
  - Behaviour (Linux): strace -f -e trace=network,process,openat,openat2 fleetrune scan DIR
    shows no socket or exec calls and only opens below DIR.
  - Snapshot unchanged: before and after a scan, record the size, time and
    mode of every file and a checksum, and compare. Linux:
      find DIR -exec stat -c "%n %s %Y %a" {} + ; find DIR -type f -exec sha256sum {} +
    macOS and BSD:
      find DIR -exec stat -f "%N %z %m %Lp" {} + ; find DIR -type f -exec shasum -a 256 {} +
  - Run it with --network=none and a read-only mount (see snapshots): it
    still works, because it needs neither.
```

<!-- END GENERATED -->

### fleetrune help snapshots

<!-- BEGIN GENERATED: help snapshots -->

```text {class=flow}
Snapshots and isolated runs

FleetRune never writes to the site, but the strongest guarantee comes from not
trusting that: scan a copy, read-only, without network.

1. A sanitized copy with rsync (run from your workstation)
     mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/snapshots"
     rsync -a --include='*plugins/*/' --include='themes/*/' --include='themes/*/*/' \
       --exclude=wp-config.php --exclude=.env --exclude='.env.*' \
       --exclude=auth.json --exclude=uploads/ --exclude='*.log' \
       --exclude=.git/ --exclude=node_modules/ --exclude=vendor/ \
       user@server:/var/www/example.com/ \
       "$HOME/fleetrune/snapshots/example.com-$(date +%F)/"
     fleetrune scan "$HOME/fleetrune/snapshots/example.com-$(date +%F)" \
       --label=example.com --advisories="$HOME/fleetrune/data/wordfence.json"
   The excludes keep secrets and customer data off your machine. The includes
   come first, so that a plugin called uploads or vendor is not left out. Use a
   new directory for each copy. Symbolic links stay links: the scan does not
   follow them and says so. examples/snapshot-rsync.sh copies only the files
   that a scan needs, and checks that none is missing. If the usual content
   directory is missing, the script stops. Give --content-dir=app to both
   the copy and the scan if app holds plugins and themes. In hosting.txt
   put it between rsync and the source. Neither reads wp-config.php.

   For scheduled copies, restrict a separate key on the server. See
   examples/setup-collector.sh --help to make the key and check the restriction.
     examples/snapshot-rsync.sh --identity=/keys/read reader@example.com:./ \
       "$HOME/fleetrune/snapshots/example.com"
   authorize takes --rrsync=PATH and --from=LIST (IP addresses or CIDR networks).
   verify and the copy take --port=N and --ssh-config=FILE for a dedicated
   SSH configuration. Use the settings in docs/guides/collect.md. No Match or
   Include. In hosting.txt give these with --identity=KEY after rsync.
   Give each ProxyJump alias its own Host section with the jump key's
   IdentityFile. There and in sections with IdentityFile, set
   IdentitiesOnly yes and BatchMode yes. Leave forwarding of
   the agent off. Both scripts run these logins without an SSH agent.
   Set FLEETRUNE_RSYNC to the local rsync path if needed.
   verify checks the read and refusals of an upload, a parent listing, a shell
   command, forwarding to 127.0.0.1:22 and a terminal. Install the printed
   restrict line unchanged. The forced rrsync -ro command is
   no jail. A stolen key can read secrets, even through links out of the site
   if the server allows it. The scanner never uses the key.

2. On the server, as the site user
   Copy the fleetrune binary (one static file) to the server and run it as
   the account that owns the site, never as root:
     sudo -u www-data ./fleetrune scan /var/www/example.com --format=json \
       > "$HOME/example.com.json"
   Write the output outside the site directory. To include the vulnerability
   check, copy the dataset too (it must not be inside the site directory),
   but never the API key.

3. In Docker: read-only, no network, no capabilities
     docker run --rm --pull=never \
       --read-only --network=none --cap-drop=ALL \
       --security-opt=no-new-privileges:true \
       --user=65534:65534 --memory=128m --cpus=0.25 --pids-limit=32 \
       --mount type=bind,src=/absolute/path/to/snapshot,dst=/site,readonly,bind-recursive=disabled \
       --mount type=bind,src=/absolute/path/to/wordfence.json,dst=/wordfence.json,readonly \
       ghcr.io/fleetrune/cli@sha256:<verified-digest> \
       scan /site --advisories=/wordfence.json --format=json > inventory.json
   The digest is in digests.txt on the release page. Verify the image, then
   docker pull it by that digest. Or build one from the source code with
   docker build -t fleetrune:dev . and use that name instead.
   Fetch the dataset beforehand, outside the container, on a machine without
   site files. The snapshot and the dataset must be readable by UID 65534, and
   fetch writes files that only you can read: give the container a copy with
   mode 644. Docker option support varies by version (bind-recursive needs a
   recent engine).

On Windows build from source and use a local NTFS copy without links,
junctions, mapped folders or data deduplication. Use the Linux container
above for isolation or to run scan-all.
```

<!-- END GENERATED -->
