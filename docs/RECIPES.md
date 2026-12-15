# Recipes

Task-oriented instructions for agency work. Commands that start with
`fleetrune` run against the fixtures in this repository; adapt the paths.
Scripts and templates live in [examples/](../examples/).

- [A critical plugin vulnerability was announced this morning: which clients are affected?](#a-critical-plugin-vulnerability-was-announced-this-morning-which-clients-are-affected)
- [Monthly client maintenance report](#monthly-client-maintenance-report)
- [Scan a list of sites](#scan-a-list-of-sites)
- [Scan a remote site from a safe snapshot](#scan-a-remote-site-from-a-safe-snapshot)
- [Run the binary on the server as the site's own user](#run-the-binary-on-the-server-as-the-sites-own-user)
- [Nightly scans with cron or a systemd timer](#nightly-scans-with-cron-or-a-systemd-timer)
- [CI gate with --fail-on](#ci-gate-with---fail-on)
- [Feeding JSON to jq](#feeding-json-to-jq)
- [Spreadsheet export via CSV](#spreadsheet-export-via-csv)
- [Bedrock and other Composer projects](#bedrock-and-other-composer-projects)
- [Sites deployed with a current symlink](#sites-deployed-with-a-current-symlink)

## A critical plugin vulnerability was announced this morning: which clients are affected?

The answer comes from the inventories you already have, not from the
advisory dataset. Findings in a saved inventory reflect the dataset used at
scan time, so an advisory published this morning is in none of them.
Component versions, however, are, and `fleet find` filters on them.

Say Contact Form 7 versions before 5.3.2 are affected:

```console
$ fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2'
FIND: plugin contact-form-7 <5.3.2
  3 matches on 3 sites.

  SITE         COMPONENT              VERSION  FINDINGS
  acme-shop    plugin contact-form-7  5.3.1    1 (critical)
  clinic       plugin contact-form-7  5.3.1    1 (critical)
  gallery (2)  plugin contact-form-7  5.3.1    1 (critical)

  Version filters use simple numeric ordering for display, not the advisory matcher.

Attribution required by the advisory data source: Contains vulnerability data from Wordfence
  Intelligence (synthetic test attribution).
```

`fleet find` looks for a plugin by default (a Composer package when the
query contains `/`); `--type=theme`, `core`, `composer` or `any` widen or
change that. A bare version, `--version=5.3.1`, means exactly that version.
The attribution line appears because the matching sites have findings from
that data source.

Check before acting:

- **How old are the inventories?** `fleetrune fleet summary DIR` shows each
  scan's date. A site updated since its last scan shows its old version.
  Rescan the matches (or everything) to confirm.
- **Unknown versions** are always listed, marked "version unknown: check by
  hand", because they cannot be ruled out.
- **Premium forks and renamed folders.** The slug is the plugin's folder
  name. A plugin installed under another folder name is not found by slug;
  `fleetrune fleet find 'contact*' DIR` widens the net.
- **Ranges.** `--version` takes one comparison. For "4.0 up to 5.3.1", run
  `--version='>=4.0'` and `--version='<5.3.2'` and intersect, or filter the
  CSV output.

For a spreadsheet to hand to account managers:

```sh
fleetrune fleet find contact-form-7 testdata/inventories --version='<5.3.2' --format=csv > "$HOME/fleetrune-cf7.csv"
```

This file has only counts and severities. The attribution is printed on
stderr (`fleetrune: note: attribution required by the advisory data
source: ...`); if you add advisory titles, CVE numbers or links to the
spreadsheet by hand, add that text too. `fleet findings --format=csv` has
all of these, with the attribution in its last column.

Once the advisory is in the feed, fetch a fresh dataset and rescan; the
findings then carry the advisory ID, CVE and fixed version.

## Monthly client maintenance report

Scan before and after the update window, then diff. Both scans must use the
same label so `diff` can tell they are the same site, and both should use a
current dataset.

<!-- docs-check: skip (real site path and dataset) -->
```sh
site=/var/www/example.com
reports="$HOME/fleetrune/reports/example.com"; mkdir -p -m 700 "$HOME/fleetrune" "$reports"
ds="$HOME/fleetrune/advisories.json"

fleetrune scan "$site" --label=example.com --advisories="$ds" --format=json > "$reports/$(date +%F)-before.json"
# ... update plugins, themes and core ...
fleetrune scan "$site" --label=example.com --advisories="$ds" --format=json > "$reports/$(date +%F)-after.json"
fleetrune scan "$site" --label=example.com --advisories="$ds" --format=markdown > "$reports/$(date +%F)-report.md"
fleetrune fleet diff "$reports/$(date +%F)-before.json" "$reports/$(date +%F)-after.json" --format=markdown > "$reports/$(date +%F)-changes.md"
```

With the sample inventories (a month apart, so the advisory data differs
too, and the diff says so):

```console
$ fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json --format=markdown
## Maintenance changes: gallery

Compared scans from 2026-11-15 10:00 UTC and 2026-12-15 10:00 UTC.

> The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.

### Updated

| Component | From | To |
| --- | --- | --- |
| WordPress core | 6.6.2 | 6.7.1 |
| plugin akismet | 5.2 | 5.3 |
| plugin contact-form-7 | 5.3.1 | 5.3.2 |
| theme storefront | 4.1.0 | 4.0.0 (downgrade) |

### Added

| Component | To |
| --- | --- |
| plugin redirection | 5.4.2 |

### Removed

| Component | From |
| --- | --- |
| plugin old-slider | 1.4.0 |

### Vulnerabilities

1 resolved, 1 new.

| Change | Severity | Component | Advisory | Title |
| --- | --- | --- | --- | --- |
| Resolved | Critical | plugin contact-form-7 | [CVE-2020-35489](<https://example.test/advisories/wf-cf7-0001>) | Contact Form 7 \<= 5.3.1 - Unrestricted File Upload |
| New | Low | plugin redirection | [wf-redir-0001](<https://example.test/advisories/wf-redir-0001>) | Redirection \<= 5.4.2 - Missing Authorization |

_Attribution required by the advisory data source: Contains vulnerability data from Wordfence Intelligence (synthetic test attribution)._
```

`diff` warns on stderr when the "before" inventory is newer than the
"after" one (arguments swapped) and when the two have different labels
(probably two different sites).

Before sending either file to a client:

- The Markdown scan report ends with the advisory source's attribution
  paragraph, and so do the text and Markdown `fleet` views that show
  findings. Keep it, and the links, also when you paste single findings into
  a ticket or email: the licence of the data allows copies only with its
  notice ([ADVISORIES.md](ADVISORIES.md#licence-and-attribution)). JSON fleet
  output has an `attribution` field, and the CSV of `fleet findings` and
  `fleet diff` an `attribution` column.
- Read it once for anything you would not show the client (internal plugin
  names, Composer packages); see [DATA-COLLECTION.md](DATA-COLLECTION.md#reviewing-a-report-before-sharing-it).

## Scan a list of sites

List the sites explicitly. FleetRune never discovers installations, and a
recipe that does (`find / -name wp-config.php`) would scan things you did not
mean to, including backups and staging copies.

`fleetrune scan-all` takes the site directories as arguments or from a list
file, scans them one after another and writes `LABEL.json` per site into
`--out`. The list file has one site per line: a label, a tab or space, and
the directory; or only the directory, and the label is its base name. `#`
starts a comment. [examples/sites-fixtures.txt](../examples/sites-fixtures.txt)
lists the fixtures. Add `--dry-run` to see each site's paths and file name
without scanning or writing. `--out` is created if missing, but its parent must
exist and not be writable by group or others. `-m 700` sees to that, also on
systems where new directories are group-writable (umask 002, common on Debian
and Ubuntu); for a directory you already have, use `chmod go-w`:

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
```

<!-- docs-check: exit 4 (one site in the list is deliberately ambiguous) -->
```console
$ fleetrune scan-all --out="$HOME/fleetrune-demo/2026-12-15" --advisories=testdata/advisories/sample-advisories.json --sites-file=examples/sites-fixtures.txt
fleetrune: warning: standard: advisories check is partial (undetermined): some installed versions could not be compared with the advisory data.
standard: partial, WordPress 6.7.1, 9 plugins, 3 themes, 6 possible known vulnerabilities -> standard.json
bedrock: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> bedrock.json
fleetrune: warning: hostile: core check is partial (unknown_version): one or more versions are missing or not in a recognised format.
[...]
hostile: partial, WordPress unknown, 8 plugins, 3 themes, 0 possible known vulnerabilities -> hostile.json
fleetrune: error: ambiguous: found two WordPress installations in this directory; pick one
[...]
ambiguous: not scanned (see the error above)

Wrote 3 inventories to the output directory; 1 site was not scanned or not written.

FLEET SUMMARY
  3 sites: 2 with possible known vulnerabilities, 2 partial, 0 not checked for vulnerabilities. 7
  findings in all, 0 without a fix.
[...]
```

Exit code 4: one site could not be scanned. The others were scanned and
saved anyway; a site that fails never stops the run (an invalid advisory
dataset does, because it would fail every site). The precedence is 5 (a
`--fail-on` hit), then 4, then 1 (a partial scan), then 0.

What `scan-all` guarantees about the output directory:

- It must be yours alone. An existing directory that belongs to another
  user, or that group or others can write to, is refused (exit 2); so is a
  place where another user could rename the directory or one above it. Use a
  directory under your home. `/tmp` itself is accepted as a parent because
  of its sticky bit, but not a directory someone else created there.
- It must be outside every site directory. The check compares device and
  inode, so `../site/./inventories`, a different letter case on a
  case-insensitive disk or a symlink to the site are all refused (exit 2)
  before anything is scanned.
- It is created with mode 0700 if it does not exist (its parent must). Each
  inventory is written with mode 0600 to a temporary file in the same
  directory and renamed into place, so a reader never sees half a file.
- File names are the label reduced to letters, digits, `.`, `_` and `-`;
  two sites with the same name get `-2`, `-3`, and so on. An existing file
  of the same name is replaced.
- Nothing else is written, anywhere. Writing is confined to one package
  (`internal/outdir`), and a link-graph test fails the build if any other
  code in the scanner can create, rename or remove a file.

The inventories are ordinary `scan --format=json` output, so every `fleet`
command works on the directory:

```sh
fleetrune fleet findings "$HOME/fleetrune-demo/2026-12-15" --min-severity=high
```

A site whose layout needs `--core-dir` or `--content-dir` cannot be given
those per site in the list; scan it on its own into the same directory:

```sh
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content --label=subdir \
  --advisories=testdata/advisories/sample-advisories.json --format=json > "$HOME/fleetrune-demo/2026-12-15/subdir.json"
```

## Scan a remote site from a safe snapshot

The scanner needs only a few files. Copying just those to your machine
keeps `wp-config.php`, `.env`, uploads and logs where they are, and lets you
scan with no access to the server at all.

[examples/snapshot-rsync.sh](../examples/snapshot-rsync.sh) builds its
rsync include list from the same patterns `fleetrune scan DIR --dry-run`
prints:

| `--dry-run` line | rsync rule |
| --- | --- |
| `wp-includes/version.php` (and `web/wp/...`) | `+ /wp-includes/version.php` |
| `wp-content/plugins/` list, `plugins/*.php` | `+ /wp-content/plugins/*` (every entry, so symlinks there are copied as links and still reported) |
| `wp-content/plugins/*/*.php` | `+ /wp-content/plugins/*/*.php` |
| `wp-content/mu-plugins/*.php`, `mu-plugins/*/*.php` | `+ /wp-content/mu-plugins/*` (every entry), `+ /wp-content/mu-plugins/*/*.php` |
| `wp-content/themes/*/style.css` | `+ /wp-content/themes/*`, `+ /wp-content/themes/*/style.css` |
| `wp-content/themes/*/*/style.css` | `+ /wp-content/themes/*/*/`, `+ /wp-content/themes/*/*/style.css` |
| `composer.lock` (with `--include-composer`) | `+ /composer.lock` (script option `--composer`) |
| everything else | `- *` |

Before those rules it excludes `wp-config.php`, `.env`, `.env.*`,
`auth.json`, `.git/`, `uploads/`, `*.log`, `*.sql` and `*.sql.gz` at any
depth. Same for Bedrock (`web/wp`, `web/app`), and `--core-dir` /
`--content-dir` work like the scanner's flags.

After copying, the script lists on stderr any symbolic link in the top two
levels of the snapshot (`find -maxdepth 2 -type l`). A symlinked
`wp-content` or `web/app` (some deploy tools do this) arrives as a link, and
FleetRune does not follow links, so everything behind it would be missing
from the scan:

```text
snapshot-rsync.sh: warning: the snapshot has symbolic links near the top;
  fleetrune does not follow them, so what is behind them is not scanned:
    web/app
  Copy the target directory instead (or use --content-dir), then rescan.
```

<!-- docs-check: skip (real server) -->
```sh
RSYNC_RSH='ssh -i ~/.ssh/fleetrune_readonly' \
  examples/snapshot-rsync.sh deploy@web1.example.com:/var/www/example.com/ "$HOME/fleetrune/snapshots/example.com"
fleetrune scan "$HOME/fleetrune/snapshots/example.com" --label=example.com \
  --advisories="$HOME/fleetrune/advisories.json" --format=json > "$HOME/fleetrune/inventories/example.com.json"
```

**Tested:** the script was run on local copies of every fixture and the
scan JSON of the snapshot compared with the scan JSON of the original, with
`collected_at` removed (script:
`jq -S 'del(.collected_at)'`, then `cmp`). Results for 0.1.0, with the
must-use subfolder rules (the standard fixture has one,
`mu-plugins/agency-loader/`):

```text
standard: IDENTICAL (exit live=0 snapshot=0; files live=31 snapshot=18; snapshot files with secret canary: 0)
bedrock: IDENTICAL (exit live=0 snapshot=0; files live=25 snapshot=11; snapshot files with secret canary: 0)
hostile: IDENTICAL (exit live=1 snapshot=1; files live=18 snapshot=15; snapshot files with secret canary: 1)
subdir: IDENTICAL (exit live=0 snapshot=0; files live=9 snapshot=4; snapshot files with secret canary: 0)
ambiguous: IDENTICAL (exit live=0 snapshot=0; files live=12 snapshot=3; snapshot files with secret canary: 0)
withlinks: IDENTICAL (exit live=1 snapshot=1; files live=31 snapshot=18; snapshot files with secret canary: 0)
plugins check, live:     {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot: {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot with RSYNC_LINKS=drop: {"id":"plugins","reason":null,"skipped":[],"status":"ok"}
```

(`bedrock` with `--composer` / `--include-composer`; `subdir` with
`--core-dir=wp --content-dir=content`; `ambiguous` scanned with
`--core-dir=web/wp`; `withlinks` is the standard fixture plus a symlinked
plugin folder and theme.) The fixtures plant a canary string in
`wp-config.php`, `.env`, `auth.json`, `vendor/`, uploads and `debug.log`;
none of those reached a snapshot. The one hit in `hostile` is a plugin entry
file whose `Update URI` header contains the canary: entry files are copied
whole because the scanner reads their headers.

Things to know:

- A snapshot holds complete plugin entry files and `style.css` files, not
  just their first 8 KiB (rsync cannot truncate). Some premium plugins put
  licence keys in those files. Treat the snapshot as confidential and keep
  it on an encrypted disk.
- `RSYNC_LINKS=drop` adds `--no-links`. The snapshot then has no symlinks
  (the strongest setup for [ISOLATION.md](ISOLATION.md)), but a symlinked
  plugin silently disappears from the result instead of being reported as
  `symlink_skipped`, as the last line above shows.
- The snapshot has fewer directory entries than the live site, so a live
  scan that hits the 10,000-entry limit might not hit it on the snapshot.
- Use a dedicated SSH key restricted on the server, for example with
  rsync's `rrsync` helper in read-only mode (`-ro`) as the `command=` of
  that key in `authorized_keys`. An unrestricted SSH key is not read-only
  just because this script only reads. FleetRune itself never connects
  anywhere; the script runs your local `rsync`.
- The script was tested with macOS's bundled `openrsync` (protocol 29) on
  local directories, not against a remote server.
- `fleetrune help snapshots` shows a simpler exclude-only rsync command. It
  copies more (all plugin and theme files) and uses `--no-links`.

## Run the binary on the server as the site's own user

FleetRune is one static binary with no dependencies. Running it as the
account that owns the site gives it exactly the read access PHP already has,
and nothing more. Never run it as root.

<!-- docs-check: skip (real server) -->
```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$HOME/fleetrune-linux-amd64" ./cmd/fleetrune
scp "$HOME/fleetrune-linux-amd64" deploy@web1.example.com:fleetrune
scp "$HOME/fleetrune/advisories.json" deploy@web1.example.com:advisories.json
ssh deploy@web1.example.com 'sudo -u www-data ./fleetrune scan /var/www/example.com --label=example.com --advisories=advisories.json --format=json' > example.com.json
```

Notes:

- Copy the dataset, as above, never the Wordfence API key: it belongs to
  your account and must not be put on a client's server
  ([ADVISORIES.md](ADVISORIES.md#licence-and-attribution)).
- The binary and dataset must be readable by the site user. They must not
  be inside the site directory (the dataset is refused there; a binary there
  would be served by the web server).
- Redirect output on your side of the SSH connection, as above, or to a path
  outside the site. Never `> /var/www/example.com/inventory.json`.
- If the site root *is* the account's home directory (some shared hosts set
  it up that way), FleetRune refuses it: it never scans a home directory. Pass
  `HOME=/nonexistent` for that one command, or scan a snapshot.
- Shared hosting without `sudo`: run it as your hosting account if that
  account owns the site. Check the host's terms first.

## Nightly scans with cron or a systemd timer

Three systemd units in [examples/systemd/](../examples/systemd/) run the
whole job with independent enforcement:

| Unit | Does | Enforced by systemd |
| --- | --- | --- |
| `fleetrune-fetch.service` | Fetches the dataset to `/var/lib/fleetrune/advisories.json` | Only unit with network and the API key (`EnvironmentFile`, root-only); writes only `/var/lib/fleetrune` |
| `fleetrune-scan.service` | Runs `fleetrune scan-all --sites-file=/etc/fleetrune/sites.txt` into `/var/lib/fleetrune/inventories/YYYY-MM-DD/` | `PrivateNetwork=yes`, `ProtectSystem=strict`, writable only `/var/lib/fleetrune`, no capabilities, memory and task limits |
| `fleetrune-scan.timer` | Starts the scan nightly at 03:30 (+ up to 30 min random delay); the scan pulls in the fetch first | |

Install the fetch unit, and the key, only on a machine you control. On a
client's server install just the scan unit and its timer: the scan unit asks
for the fetch unit with `Wants=`, which systemd ignores when it is not
installed. Then copy `advisories.json` there from your own machine, for
example nightly with `scp`.

All three pass `systemd-analyze verify` (systemd 257, Debian 13 container);
they have not been run on a production host.

<!-- docs-check: skip (installs system files; needs root and a Linux host) -->
```sh
sudo useradd --system --home-dir /var/lib/fleetrune --create-home --shell /usr/sbin/nologin fleetrune
sudo usermod -aG www-data fleetrune          # or whichever group can read your sites
sudo install -m 0755 bin/fleetrune bin/fleetrune-advisories /usr/local/bin/
sudo install -d -m 0750 /etc/fleetrune
sudo install -m 0600 /dev/null /etc/fleetrune/wordfence.env
sudoedit /etc/fleetrune/wordfence.env       # WORDFENCE_API_KEY=...
sudoedit /etc/fleetrune/sites.txt           # LABEL DIR, one site per line
sudo install -m 0644 examples/systemd/fleetrune-*.service examples/systemd/fleetrune-scan.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fleetrune-scan.timer
sudo systemctl start fleetrune-scan.service  # run once now
journalctl -u fleetrune-fetch -u fleetrune-scan --since today
```

With cron instead (no sandboxing; the key file is sourced only for the fetch
line):

<!-- docs-check: skip (crontab entries) -->
```text
# /etc/cron.d/fleetrune
0 3 * * *  fleetrune  sh -c '. /etc/fleetrune/wordfence.env && export WORDFENCE_API_KEY && exec /usr/local/bin/fleetrune-advisories fetch --source=wordfence --out=/var/lib/fleetrune/advisories.json --timeout=15m'
30 3 * * * fleetrune  mkdir -p -m 700 /var/lib/fleetrune/inventories && /usr/local/bin/fleetrune scan-all --out=/var/lib/fleetrune/inventories/$(date +\%F) --advisories=/var/lib/fleetrune/advisories.json --sites-file=/etc/fleetrune/sites.txt
```

For cron, the key file must be readable by the `fleetrune` user
(`chown root:fleetrune`, mode 0640). `%` must be written `\%` in a crontab.
The scan unit treats exit code 1 (some scan partial) as success
(`SuccessExitStatus=1`); 4 (a site could not be scanned) and 5 (a
`--fail-on` hit, if you add it) make the unit fail, which is what monitoring
should see. Old inventory directories are not
deleted automatically; keep as many months as your contracts require.

## CI gate with --fail-on

Complete templates, both building FleetRune from a pinned source ref because
no binaries are published yet:

- GitHub Actions: [examples/github-actions.yml](../examples/github-actions.yml)
  (passes `actionlint`)
- GitLab CI: [examples/gitlab-ci.yml](../examples/gitlab-ci.yml) (valid YAML;
  not run on a GitLab instance)

What they do, and why:

- Both keep the API key as a secret of the CI system. Use them in
  repositories your own organisation administers; in a client's CI, supply
  the dataset file instead and leave out the fetch
  ([why](ADVISORIES.md#licence-and-attribution)).
- Fetch the dataset in a separate step or job so `WORDFENCE_API_KEY` is never
  in the scanner's environment. GitHub caches it per day; GitLab passes it as
  a one-day artifact, with the key scoped to an `advisories` environment.
- Keep the dataset outside the checkout (`$RUNNER_TEMP`, `/tmp`): the scanner
  refuses a dataset inside the directory it scans.
- `FAIL_ON` is `high`. Do not lower it to `medium` with Wordfence data:
  CVE-2017-14990 (medium) covers every WordPress version and has no fix, so
  the job would fail for every site, also a fully updated one
  ([more](ADVISORIES.md#findings-without-a-fix)).
- Exit codes: 5 fails the job; 1 (partial) passes with a warning; 2, 3, 4
  fail the job because there is no inventory. This logic, extracted from both
  templates, was run locally against the standard fixture: both exit 5 with
  `FAIL_ON=high`.
- Bedrock and other Composer sites have no core or plugins in the checkout
  until `composer install` has run; both templates carry a commented step.

The core of it, for any CI system:

<!-- docs-check: skip (fragment for a CI job) -->
```sh
code=0
fleetrune scan . --advisories=/tmp/advisories.json --fail-on=high --format=json > /tmp/inventory.json || code=$?
fleetrune fleet findings /tmp/inventory.json --min-severity=high
case "$code" in 0|1) ;; *) exit "$code" ;; esac
```

## Feeding JSON to jq

The JSON output is one document per scan, stable in shape (see
[SCHEMA.md](SCHEMA.md)). A dozen tested one-liners are in
[examples/jq-cheatsheet.md](../examples/jq-cheatsheet.md). Three to start:

```console
$ fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --format=json 2>/dev/null | jq -r '.findings[] | "\(.severity)\t\(.slug)\t\(.installed_version) -> \(.fixed_version // "no fix")"'
medium	wordpress	6.7.1 -> 6.7.2
medium	wordpress	6.7.1 -> 6.7.2
critical	acme-premium	3.1.0 -> 3.2.0
high	agency-tools	2.0.0 -> 2.0.1
high	agency-tools	2.0.0 -> 2.0.1
low	agency-base	4.2.0 -> 4.2.1
$ fleetrune scan testdata/sites/hostile --format=json 2>/dev/null | jq -r '.checks[] | select(.status != "ok") | "\(.id): \(.status) \(.reason)"'
core: partial unknown_version
plugins: partial multiple
themes: partial malformed
composer: skipped not_enabled
advisories: skipped no_dataset
$ fleetrune scan testdata/sites/bedrock --include-composer --format=json | jq -r '.composer[] | select(.group == "runtime") | "\(.name) \(.version)"' | head -3
acme/private-toolkit dev-main
composer/installers v2.3.0
roots/bedrock-autoloader 1.0.4
```

Findings are sorted by component type (core, plugin, theme), slug, entry and
advisory ID, not by severity; sort in jq if you need severity order, or use
`fleetrune fleet findings`, which is worst-first.

## Spreadsheet export via CSV

Every fleet view has `--format=csv`: a header row, one record per line,
formula-like cells defused with a leading `'`.

```console
$ fleetrune fleet summary testdata/inventories --format=csv | head -3
site,file,wordpress,plugins,themes,critical,high,medium,low,informational,status,incomplete_checks,collected_at,scan_age_days,dataset_fetched_at,dataset_stale,undetermined,findings_without_fix
acme-shop,testdata/inventories/acme-shop.json,6.7.1,4,1,1,1,0,1,0,complete,,2026-12-15T09:00:00Z,0,2026-12-14T09:30:00Z,false,0,1
gallery (2),testdata/inventories/gallery-before.json,6.6.2,4,1,1,1,0,1,0,complete,,2026-11-15T10:00:00Z,29,2026-11-14T09:00:00Z,false,0,1
```

```sh
fleetrune fleet components testdata/inventories --format=csv > "$HOME/fleetrune-components.csv"
fleetrune fleet findings testdata/inventories --format=csv > "$HOME/fleetrune-findings.csv"
fleetrune fleet find 'woo*' testdata/inventories --format=csv > "$HOME/fleetrune-woo.csv"
```

`components` has one row per component and version, with the site names in
the last column separated by `; `. The `informational` column counts
advisories with no severity rating; they are not counted as
vulnerabilities. `scan_age_days` and the "(0h)" ages in text output are
relative to when you run the command, not to the scan.

`findings` and `diff` end with an `attribution` column. The data licence
requires the notice in every copy, so it is in the file itself: the full
text on the first row it covers, empty cells below. Before you sort or
filter the sheet, or copy rows out of it, put that text somewhere it stays,
such as a note above the table. It is also printed on stderr.

## Bedrock and other Composer projects

Bedrock is detected automatically (`web/wp/wp-includes/version.php`; content
in `web/app`). The plugins and themes reported are the ones on disk in
`web/app`, which is what WordPress loads, whatever `composer.json` says.

`--include-composer` adds the packages from `composer.lock` at the scan
root, with their group (`runtime` for `packages`, `development` for
`packages-dev`):

```sh
fleetrune scan testdata/sites/bedrock --include-composer --format=markdown
```

- Composer packages are listed, not checked for vulnerabilities, in 0.1
  (planned via OSV; see [ROADMAP.md](ROADMAP.md)). WordPress plugins installed
  through `wpackagist-plugin/*` are still checked, as plugins in `web/app`.
- Only `name` and `version` are read from each package; URLs, `dist`,
  `source`, `notification-url`, scripts and descriptions are never output.
  `composer.json`, `auth.json` and `vendor/` are never opened.
- Package names can reveal private code (`acme/private-toolkit` in the
  fixture). That is why it is opt-in; review before sharing.
- On a site without `composer.lock`, `--include-composer` reports the
  composer check as `skipped` with reason `not_found`; the scan is not made
  partial by it, so `scan-all --include-composer` can cover a mixed fleet.
  A `composer.lock` with `"packages": null` is treated the same way.
- A Bedrock repository checkout has no `web/wp` and no plugins until
  `composer install` has run: scan the deployed release, not the repository.

## Sites deployed with a current symlink

Capistrano, Deployer and Trellis deploy each release into its own directory
and point a `current` symlink at the active one. Shared files (uploads,
`.env`, sometimes `wp-config.php` or cache plugins) are symlinked from a
`shared/` directory into every release.

Scan the `current` link itself. The scan directory may be a symlink: it is
resolved once, at the start, so the whole scan reads one release even if a
deploy switches the link meanwhile. Below that, no symlink is followed.

Tested on a Trellis-like tree (a copy of the Bedrock fixture as a release,
`web/app/uploads` linked to `shared/uploads`):

```text
$ ls -l
current -> releases/20261215093000
releases
shared
$ fleetrune scan current --format=json | jq -c '{layout: .wordpress.layout, plugins: (.plugins|length), checks: [.checks[] | "\(.id)=\(.status)"]}'
{"layout":"bedrock","plugins":6,"checks":["core=ok","plugins=ok","themes=ok","composer=skipped","advisories=skipped"]}
```

The uploads symlink does not matter: uploads are never read. After adding a
plugin that is a symlink into `shared/` (a pattern some teams use for cache
plugins):

```text
$ fleetrune scan current --format=json | jq -c '{plugins: [.plugins[].slug], check: .checks[1]}'
fleetrune: warning: plugins check is partial (symlink_skipped): one or more symbolic links were not followed.
{"plugins":["akismet","query-monitor","wordpress-seo","bedrock-autoloader","disallow-indexing","register-theme-directory"],"check":{"id":"plugins","status":"partial","reason":"symlink_skipped"}}
```

`symlink_skipped` means: there is something where a plugin, must-use plugin
or theme could be, it is a symbolic link, and FleetRune did not follow it, so
whatever it points to is not in the list. The scan is partial (exit 1). The
report does not name the link (names of refused entries are not output); find
it with (run in the deploy root from the test above):

<!-- docs-check: skip (needs the deploy tree from the test above, not in the repository) -->
```console
$ find current/web/app/plugins/ current/web/app/mu-plugins/ current/web/app/themes/ -maxdepth 2 -type l
current/web/app/plugins/w3-total-cache
```

Then either scan the link's target as part of a snapshot where it is a real
directory, or accept the partial result knowing exactly what is missing.
Following links would let any site direct the scanner to read anywhere on
the disk, so there is no option to do it.
