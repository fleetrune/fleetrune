---
title: "Scan many sites"
description: "Scan a list of sites in one command, also on many servers, get a fleet summary and see what is new since the last scan."
weight: 20
---

# Scan many sites

`fleetrune scan-all` scans the sites you list one after another, saves one
[inventory](../reference/glossary.md#inventory) per site and prints a summary of them
all. The saved inventories answer later questions without another scan.

On [Windows](../start/install.md#windows), build from source. Run `scan` once
per site and save each JSON file outside the sites. `scan-all` exits 4
before opening the list or output folder.

| Your sites are | Do this |
| --- | --- |
| on this machine | [make a list](#make-a-list) and [scan](#scan) |
| on other servers or web hosts | [copy and scan them](#sites-on-many-servers) with one script |
| checked every night | [schedule it](schedule.md), and get a mail only for what is new |

List the sites explicitly. FleetRune never discovers installations, and a
script that does (`find / -name wp-config.php`) would scan things you did not
mean to, including backups and staging copies.

## Make a list

One site per line: a label, a tab or space, and the directory. The guides and scripts
keep the list in `~/fleetrune/sites.txt`, in
[one folder with everything else](../start/install.md#one-folder-for-everything).

<!-- docs-check: skip (local sites.txt example) -->
```text
# LABEL           DIRECTORY
bakery.example    /var/www/bakery.example
shop.example      /srv/shop/current
```

The label names the site in every result and is the name of its file. A line with only
a directory gets a label [made from its
path](../reference/cli/scan-all.md#labels-and-file-names): `bakery-public_html` for
`/home/bakery/public_html`. Labels of your own are better: they stay the same when the
list changes, and they keep account names out of the inventories.

A line that starts with `#` is a comment. Do not put a comment after the directory: it
becomes part of the path, and the site is not found. `~` is not expanded: write the
whole path. With `--dry-run` you see the label, client ID, directory, options
and planned action on one line per site. Add `--verbose` for the layouts
and paths. Neither form scans or writes.

## Group sites by client

Put `--client=ID` on each line that belongs to a client.
In `sites.txt`, use a tab after the site label and another after the directory. This is
a [per-site option](#sites-with-an-unusual-layout). Move a line and
the client ID goes with it. A line without the option still works.
In [hosting.txt](#sites-on-many-servers), put it before the source.

Try two sites for one client and one for another. `printf` writes each
`\t` as a tab. Use the long age limits only with the sample files.

```sh
groups=$(mktemp -d)
printf 'shop\ttestdata/sites/bedrock\t--client=north\n' > "$groups/sites.txt"
printf 'news\ttestdata/sites/standard\t--client=north\n' >> "$groups/sites.txt"
printf 'gallery\ttestdata/sites/subdir\t--client=south --core-dir=wp --content-dir=content\n' >> "$groups/sites.txt"
fleetrune scan-all --sites-file="$groups/sites.txt" --out="$groups/scans" \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --releases=testdata/advisories/sample-releases.json --max-release-age=3650d
fleetrune fleet summary "$groups/scans" --by=client --sites="$groups/sites.txt"
fleetrune fleet findings "$groups/scans" --client=north
fleetrune fleet updates "$groups/scans" --by=client
```

Use 1 to 100 letters `A-Z` or `a-z`, digits, dots, underscores or
hyphens. No leading dot or hyphen. Case matters. Keep site labels unique
across the whole list. File names, comparisons and accepted findings
still use the site label.

These views and `fleet coverage` take either option or both. `--client=north` selects
those sites, also for `--fail-on`. `--by=client` gives totals and details
for each group. Sites without a client ID come last under “No client ID”.
[Make a report per client](client-report.md#one-directory-for-all-clients)
or [add the groups to nightly mail](schedule.md#client-sections).

### If a site has no inventory

Save the list with each run. Without it a view knows only the clients
in the inventories. Try adding a site whose copy failed.

```sh
printf 'rose\tmissing\t--client=florist --copy-failed\n' >> "$groups/sites.txt"
```

<!-- docs-check: exit 1 (no inventory for rose) -->
```sh
fleetrune fleet summary "$groups/scans" --by=client --sites="$groups/sites.txt"
fleetrune fleet coverage "$groups/scans" --by=client --sites="$groups/sites.txt"
fleetrune fleet findings "$groups/scans" --client=florist --sites="$groups/sites.txt"
fleetrune scan-all --missing --out="$groups/scans" --sites-file="$groups/sites.txt"
```

Look for `rose: not scanned` under `florist`. The site contributes no
findings or updates to the totals. Check the scan log for the cause.
For nightly jobs save `scan-list.txt` before the next run replaces it.

## Make a place for the inventories

`--out` is created if missing, but its parent must
exist and not be writable by group or others. `-m 700` sees to that, also on
systems where new directories are group-writable (umask 002, common on Debian
and Ubuntu); for a directory you already have, use `chmod go-w`:

```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/inventories"
```

The directory must belong to you and lie outside every site; otherwise
`scan-all` stops with exit code 2 before anything is scanned
([the exact rules](../reference/cli/scan-all.md#the-output-directory)).

## Scan

With your own list and [data](vulnerability-data.md):

<!-- docs-check: skip (real sites and data) -->
```sh
fleetrune scan-all --sites-file="$HOME/fleetrune/sites.txt" \
  --out="$HOME/fleetrune/inventories/$(date +%F)" \
  --include-composer=if-present \
  --advisories="$HOME/fleetrune/data/wordfence.json" \
  --advisories="$HOME/fleetrune/data/osv-packagist.json" \
  --exploited="$HOME/fleetrune/data/cisa-kev.json"
```

The script [check-sites.sh](../start/install.md#get-the-example-scripts) does the same
with fewer words: `~/fleetrune/scripts/check-sites.sh`.

To see what it looks like, try it in a clone of the repository with the sample sites, which
[examples/sites-fixtures.txt](../../examples/sites-fixtures.txt) lists. The results go to
a folder of their own. Use the long age limits only for these fixed samples.

```sh
demo="$HOME/fleetrune-demo"
mkdir -p -m 700 "$demo" "$demo/inventories"
```

<!-- docs-check: exit 4 (one site in the list is deliberately ambiguous) -->
```console
$ fleetrune scan-all --out="$demo/inventories/2026-12-15" --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --sites-file=examples/sites-fixtures.txt
fleetrune: warning: standard: advisories check is partial (undetermined): some installed versions could not be compared with the advisory data: cache-control (must-use plugin) has no usable version.
standard: partial, WordPress 6.7.1, 9 plugins, 3 themes, 5 possible known vulnerabilities -> standard.json
bedrock: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> bedrock.json
fleetrune: warning: hostile: core check is partial (unknown_version): one or more versions are missing or not in a recognised format: WordPress core has no usable version.
[...]
hostile: partial, WordPress unknown, 8 plugins, 3 themes, 0 possible known vulnerabilities -> hostile.json
fleetrune: error: ambiguous: found two WordPress installations in this directory; pick one
[...]
ambiguous: not scanned (see the error above)

Wrote 3 inventories to the output directory; 1 site was not scanned or not written.

FLEET SUMMARY
[...]
```

Exit code 4: one site could not be scanned. The others were scanned and
saved anyway; a site that fails never stops the run (an invalid advisory
dataset does, because it would fail every site). The precedence is 5 (a
`--fail-on` hit), then 4, then 6 (a [coverage gap](../reference/exit-codes.md#incomplete-coverage)),
then 1 (a partial scan), then 0.

Use a new directory for each day, as above. In a directory that you use again, the file of
a site that was renamed or taken off the list stays there, and the summary counts it. The old file
of a site on the list that could not be scanned is renamed to `LABEL.json.old`, which the `fleet`
commands do not read.

## Ask questions

Every `fleet` command works on the directory:

```sh
fleetrune fleet summary "$demo/inventories/2026-12-15"
fleetrune fleet findings "$demo/inventories/2026-12-15" --min-severity=high
fleetrune fleet find akismet "$demo/inventories/2026-12-15"
```

To see the work for each site, add `--by=site`.

```console
$ fleetrune fleet findings "$demo/inventories/2026-12-15" --by=site --min-severity=high
FINDINGS
  2 possible known vulnerabilities at high or above on 1 site: 1 critical, 1 high.
  4 other open findings are not shown because of --min-severity=high.
  To check by hand: 1 unconfirmed advisory, highest high.

  standard
  - Update acme-premium (plugin) 3.1.0 → 3.2.0: 1 advisory, highest critical — check the plugin's
    origin first (its Update URI points elsewhere, so the name may match another plugin)
  - Update agency-tools (plugin) 2.0.0 → 2.0.1: 1 advisory, highest high, 2 plugin files
[...]

  hostile
  - Check by hand WordPress core (unconfirmed, high): 00000000-0000-4000-8000-000000000005
[...]
```

[Find affected sites](find-affected-sites.md) has more. For a spreadsheet or a script,
see [export data](export-data.md).

### Try the fleet commands together

This example adds a [release file](find-updates.md). It writes
`standard.json`, `bedrock.json` and `hostile.json` in the output folder.
The last command compares two saved scans of another sample site.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
fleetrune scan-all --out="$HOME/fleetrune-demo/fleet" \
  --releases=testdata/advisories/sample-releases.json --max-release-age=3650d \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  testdata/sites/standard testdata/sites/bedrock testdata/sites/hostile
fleetrune fleet findings "$HOME/fleetrune-demo/fleet" --min-severity=high
fleetrune fleet updates "$HOME/fleetrune-demo/fleet"
fleetrune fleet find akismet "$HOME/fleetrune-demo/fleet" --version='<5.4'
fleetrune fleet diff testdata/inventories/gallery-before.json testdata/inventories/gallery-after.json
```

When new data arrives, [check the saved versions again](find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit).
A rematch keeps the collection dates. Scan the sites again to confirm a fix.

## Sites with an unusual layout

A site whose layout needs `--core-dir` or `--content-dir` gets them in the list, after the
directory and a **tab**: `LABEL<TAB>DIR<TAB>--core-dir=wp --content-dir=content`. The label
needs a tab after it too, and the options are separated by spaces. Many editors turn a tab into
spaces; `printf` writes a real one with `\t`:

```sh
printf 'subdir\ttestdata/sites/subdir\t--core-dir=wp --content-dir=content\n' > "$demo/sites-layout.txt"
fleetrune scan-all --out="$demo/inventories/2026-12-15" --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --sites-file="$demo/sites-layout.txt"
```

`cat -A` (`cat -et` on macOS) shows a tab as `^I`. With spaces instead of the tabs, the options
become part of the directory and the site ends with "the scan directory does not exist", with a
hint that they must follow a tab. Only `--advisories`, `--client`, `--core-dir`, `--content-dir`, `--core-checksums`, `--wp-cli`, `--plugin-coverage`,
[`--composer-unversioned`](check-composer-packages.md#check-a-branch-by-hand) and
`--copy-failed` can be given per site. Other flags apply to the whole run.

For [local advisories](premium-and-custom-plugins.md#keep-a-local-advisory-file),
repeat `--advisories=FILE` on the command line for all sites. On a
`sites.txt` line it adds a file for that site only. Repeat it there too
if needed. In `hosting.txt`, put it before the source of the copy.
Use an absolute local path without spaces. The copy script passes the
option to the scan only. Use `--advisory-age=local:30d` on the command
line for files with source `local`. A rematch keeps the WordPress sources
saved for each site.

For a branch reviewed on one site, put
`--composer-unversioned=vendor/package@YYYY-MM-DD` after the second
tab. The last day counts in UTC and can be at most 12 months ahead. A review on the command line applies
to every site unless its line gives another review for that package.

To [compare core files](core-checksums.md) add `--core-checksums=FILE` to the site's options
too, or give `scan-all` a directory with `--core-checksums=DIR`. A site with no matching release
or locale has a partial scan (exit 1). A site without that option uses the file given to
`scan-all`, if any.

Use [`--plugin-coverage`](premium-and-custom-plugins.md) with a WordPress
dataset for one site or the whole run. Read the counts per plugin or
theme with `fleet coverage DIR`. Add `--by=client` for client totals.
Use `fleet coverage DIR --by=site` for names without an advisory record.

### Add a saved WP-CLI list

Put [the export](scan-a-snapshot.md#plugin-and-theme-activation) outside every site.
In `sites.txt`, put a tab before the directory and another before the options.
Use absolute paths without spaces for scheduled jobs. Leave the option
out on sites without a list.

<!-- docs-check: skip (your paths, exports and output directory) -->
```sh
printf 'shop\t/srv/copies/shop\t--client=north --wp-cli=/srv/lists/shop.json\n' > shop-sites.txt
fleetrune scan-all --sites-file=shop-sites.txt --out=reports
fleetrune fleet findings reports --client=north --inactive --work-list
fleetrune fleet components reports --active
```

## Sites on many servers

Copy a [snapshot](scan-a-snapshot.md) of each site to your own machine and scan
the snapshots together. FleetRune does not run on the servers.
[check-sites.sh](../../examples/check-sites.sh) does both. It works for servers of your
own and for ordinary [web hosting](shared-hosting.md), and you need:

- the four [example scripts](../start/install.md#get-the-example-scripts);
- the [data](vulnerability-data.md) in `~/fleetrune/data`;
- an SSH login for each server, and `rsync` there, or only SFTP;
- the list `~/fleetrune/hosting.txt`, one site per line: a label, `rsync` or `sftp`, and
  where the site is.

<!-- docs-check: skip (hosting.txt entries for remote sites) -->
```text
# LABEL            HOW     FROM
www.example.com    rsync   deploy@web1.example.com:/var/www/www.example.com
shop.example.com   rsync   deploy@web2.example.com:/srv/shop/current
florist.example    sftp    florist:public_html
```

Both lists accept Unix and Windows line endings. The scripts check for
[the programs they need](schedule.md#programs-on-path) before copying.

The label becomes a file name: use the letters a to z, digits, `.`, `_` and `-`, and use each label
once. `Shop` and `shop` count as the same label.
A site whose WordPress is in neither the standard nor the Bedrock [layout](../reference/layouts.md)
gets its directories between `rsync` and `FROM`, as for `fleetrune scan`. They are used for the copy and its
scan. If only the [content directory moved](scan-a-snapshot.md#a-moved-content-directory),
give just `--content-dir=app` for a folder called `app`. For [a restricted key](collect.md) give `--identity=KEY` and `USER@HOST:./`.
You can add `--port=N` and `--ssh-config=FILE`. Write out absolute paths without spaces.
These login options go to the copy only. All five options work only with `rsync`.

With either `rsync` or `sftp`, put `--client=ID` before `FROM` to
[group the sites](#group-sites-by-client). You can add `--wp-cli=FILE`
with an absolute path on the scanning machine. Both options go only to
the scan after a successful copy.

<!-- docs-check: skip (hosting.txt entries with layout and login options) -->
```text
agency.example     rsync   --core-dir=wp --content-dir=content deploy@web1.example.com:/var/www/agency
shop               rsync   --identity=/keys/read --port=2222 --client=north reader@example.com:./
news               rsync   --identity=/keys/read --ssh-config=/keys/collector.conf reader@news:./
gallery            sftp    --client=north --wp-cli=/srv/lists/gallery.json gallery:public_html
```
 `florist` is a name from `~/.ssh/config`, where a port or a key of its own can be set
([how](shared-hosting.md#set-up-the-login-once)). Sites on this machine can be in
`sites.txt` at the same time. Then one command copies and scans them all:

<!-- docs-check: skip (real servers) -->
```sh
"$HOME/fleetrune/scripts/check-sites.sh"
```

To try it without a server, use local directories in a clone. The last
one is missing. Give only the sample copies today's date with `jq`.

```sh
mkdir -p -m 700 "$demo/data"
jq '.fetched_at = (now | todate) | .feed_updated_at = .fetched_at' testdata/advisories/sample-advisories.json > "$demo/data/wordfence.json"
jq '.fetched_at = (now | todate) | .feed_updated_at = .fetched_at' testdata/advisories/sample-composer-advisories.json > "$demo/data/osv-packagist.json"
jq '.fetched_at = (now | todate) | .released_at = .fetched_at' testdata/advisories/sample-exploited.json > "$demo/data/cisa-kev.json"
printf '%s\n' 'www.example.com rsync testdata/sites/standard' 'shop.example.com rsync testdata/sites/bedrock' 'old.example.com rsync testdata/sites/moved-away' > "$demo/hosting.txt"
```

<!-- docs-check: exit 4 (one site cannot be copied on purpose) -->
```console
$ examples/check-sites.sh "$demo"
[...]
old.example.com: COPY FAILED
[...]
shop.example.com: partial, WordPress 6.6.2, 6 plugins, 1 theme, 3 possible known vulnerabilities, 2 known to be exploited -> shop.example.com.json
fleetrune: error: old.example.com: not scanned, because the copy of this site failed
[...]
old.example.com: not scanned (see the error above)

Wrote 2 inventories to the output directory; 1 site was not scanned or not written.
[...]
```

A site that could not be copied, or only in part, is reported as not scanned and the exit
code is 4. Why the copy failed is in the lines above `COPY FAILED`; see also
[Troubleshooting](../troubleshooting.md). The old copy is still on disk, but it is never
scanned as if it were new.

Later you can still see which sites of the list have no result in a folder. This scans nothing, and works with
`sites.txt` too:

<!-- docs-check: exit 1 (one site has no result) -->
```console
$ fleetrune scan-all --missing --sites-file="$demo/hosting.txt" --out="$demo/inventories/$(date +%F)"
No result in this folder for 1 of 3 sites on the list:
  old.example.com (old.example.com.json): no file
```

- **Composer packages** are checked when `data/osv-packagist.json` exists: the scripts then
  copy each site's `composer.lock` if present. Use the scanner from the same
  release as the scripts. They pass `--include-composer=if-present`
  so a missing lockfile leaves no gap. This automatic check needs at least inventory 1.2
  for sites without `composer.lock`. Reading those files needs FleetRune 0.4.0 or later.
  `sftp` supports the standard WordPress layout only,
  so use `rsync` for Bedrock.
- **The results** are in `~/fleetrune/inventories/DATE/`. A second run on the same day
  replaces them.
- **Keys.** [Set up a restricted key](collect.md) for unattended runs. With
  `--identity` the script reads only [the SSH file you name](collect.md#set-up-ssh) and sets a connection timeout of
  20 seconds. Without it, set `ConnectTimeout 20` in `~/.ssh/config` yourself.
- **Many sites on one server.** The copy of one site opens several SSH connections (a listing,
  the copy, a check for other WordPress sites), and each logs in again. SSH can keep one
  connection open and reuse it for all of them. In `~/.ssh/config`, for that host:

  <!-- docs-check: skip (SSH configuration) -->
  ```text
  Host web1.example.com
      ControlMaster auto
      ControlPath ~/.ssh/cm-%C
      ControlPersist 2m
  ```

  This is for copies with your own login. With `--identity` the scripts read only the SSH file
  you name and do not share connections.

  The connection stays open for two minutes after the last copy. Some hosts limit the sessions of
  one connection (`MaxSessions`) or forbid this; then leave it out. A key that the server restricts
  to reading stays restricted: the server applies the restriction to every session of the
  connection.

## Check for version drift

```sh
fleetrune fleet components testdata/inventories --drift
```

Look for plugins and themes that run in several versions. A leading `v`
alone does not cause drift. When a release has several spellings, see
[`spellings` in JSON](../reference/cli/fleet.md#json-for-scripts) for the sites
that use each one. The spelling on most sites is shown first.
Two tags such as `2.1-ce` and `2.1-ee` count separately even though
neither is newer.

## See what is new

`fleet diff` compares two dates, site by site. Give it two directories, the older one first. To
try it, scan the sample sites again as if a day had passed. One site is off the list, one is new,
and the list of known exploited vulnerabilities is used for the first time.
The dates in the heading are the actual scan dates in UTC. Both can be
the same even when the folder names differ.

```sh
printf '%s\n' 'standard testdata/sites/standard' 'bedrock testdata/sites/bedrock' 'new-shop testdata/sites/bedrock' > "$demo/sites.txt"
fleetrune scan-all --out="$demo/inventories/2026-12-16" \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --exploited=testdata/advisories/sample-exploited.json --sites-file="$demo/sites.txt"
```

<!-- docs-check: exit 5 -->
```console
$ fleetrune fleet diff "$demo/inventories/2026-12-15" "$demo/inventories/2026-12-16" --new-only --min-severity=high,exploited --fail-on=high,exploited
FLEET CHANGES: 2026-12-19 -> 2026-12-19 (UTC)
  2 sites compared. 1 new finding on 1 site (1 medium), 4 now known to be exploited; shown is only what is at
  high or above, or known to be exploited.
  ! Not scanned now: hostile, subdir.
  ! Scanned before without --exploited, so what is shown as now exploited may have been so then:
    bedrock, standard.
  ! New, with nothing to compare with, so every finding there counts as new: new-shop.
  - Not fully checked, as in the old scan: standard.

NEW FINDINGS (1)

  medium        WordPress core · fixed in 6.7.2
                Known to be exploited (on the list since 2026-12-10)
                Authenticated (Author+) Path Traversal in media handling
                CVE-2026-90009
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000009?source=api-prod
                1 site: new-shop 6.6.2

NOW KNOWN TO BE EXPLOITED (4)
[...]
```

| Option | What it does |
| --- | --- |
| `--new-only` | leaves out what got better and which versions changed, and has one line for the sites that are no more checked than before |
| `--min-severity=high,exploited` | shows only findings that are high or critical, or known to be exploited |
| `--fail-on=high,exploited` | ends with exit code 5 when something of that kind is new. 1 means that less was checked than in the older scan: a site is missing or cannot be compared, is partial for a new reason, or has a finding that could not be checked again |

Without options you see every change, also updates and removed plugins. When nothing is new, one
line says how many sites were compared.

- Sites are matched by label. "Not scanned now" means that the site was taken off the list, its
  label changed, or it could not be scanned. Check which.
- "!" marks what is new or less checked than before, "-" what the older scan could not check either.
- A finding can be new because the site changed, or because the advisory was published between the
  two scans.

### Every night, without reading it

[nightly.sh](../../examples/nightly.sh) runs `check-sites.sh`, compares the result with the last
one it reported, and prints something only when something is new or
[less is checked](schedule.md#when-less-is-checked): the output above, with the sites that could not
be scanned and a warning when the data is old at the top. You can also ask
for a mail about [copy warnings alone](schedule.md#copy-warnings). Run it by hand
whenever you like, or [schedule it](schedule.md) and get a mail:

<!-- docs-check: skip (your own sites) -->
```sh
"$HOME/fleetrune/scripts/nightly.sh"
```

## Next

- [Try two nights by hand](../start/first-night.md) with local folders.
- [Schedule nightly scans](schedule.md) with cron or systemd.
- [Find updates](find-updates.md) with a release file for the whole fleet.
- [Find affected sites](find-affected-sites.md) by plugin and version.
- [Rematch the inventories](find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
  when a new advisory arrives.
- [Show or send one site's report](client-report.md).
- [`fleetrune scan-all`](../reference/cli/scan-all.md) and [`fleetrune fleet`](../reference/cli/fleet.md) in the reference.

