---
title: "Upgrade and uninstall"
description: "Replace an older version, what to change when you come from 0.1, 0.2, 0.3, 0.4 or 0.5, what happens to saved files, and how to remove FleetRune."
weight: 40
---

# Upgrade and uninstall

Upgrade the scanner, the fetcher and, if you use FleetRune Cloud, the
[uploader](install.md#the-program-for-fleetrune-cloud) together.
FleetRune has no database to migrate or background process to restart.

Read [CHANGELOG.md](../../CHANGELOG.md) for output changes. With Homebrew,
`brew upgrade fleetrune` replaces the installed programs.
For a [download](install.md#download),
unpack the new programs in a folder of their own and continue with step 2.

1. From source, note what you have, then build the new version.

   ```sh
   fleetrune --version
   make build
   bin/fleetrune --version
   ```

   Start in a [clone of the release tag](install.md#build-from-source).
   [`make build`](../contributing/build.md#build) takes the version from
   `git describe` and drops the leading `v`. After a tag you can see a
   commit count and hash, as in `0.4.0-14-g98cf279`. Local changes can
   add `-dirty`. Without Git information the default is `0.7.0-dev`,
   as for a plain `go build`.

2. Replace each program where you use it. Upgrade the machines that read
   inventories before the machines that scan. The fetcher
   writes the dataset format that the scanner of the same version reads.
   `install` puts a new file in place of the old one, so a scan that is
   running keeps the old binary. Run this in the unpacked folder or in
   `bin` in your clone. Omit any commands for programs you do not use on that machine.

   <!-- docs-check: skip (installs into system directories) -->
   ```sh
   sudo install -m 0755 fleetrune fleetrune-advisories /usr/local/bin/
   # Servers that run the scanner only
   scp fleetrune deploy@web1.example.com:fleetrune.new
   ssh deploy@web1.example.com 'sudo install -m 0755 fleetrune.new /usr/local/bin/fleetrune'
   ```

   A server needs the program for its own system, usually the `linux_amd64`
   download, not the one for your Mac.

3. [Fetch fresh data](../guides/vulnerability-data.md#fetch-the-data) with the new
   `fleetrune-advisories` and copy it to the machines that scan.
4. Run one scan and check it: `fleetrune scan DIR --advisories=FILE`.
5. [Get the example scripts](install.md#get-the-example-scripts) of the new version, compare
   your systemd units, cron lines and CI jobs with [examples/](../../examples/), and run each job
   once: a flag that no longer exists stops the command with exit code 2.

To go back, put the old binaries in place again. Files written by the newer
version may be refused by the older one (below).

## From 0.6 to 0.7

The inventory formats stay the same. FleetRune 0.7 reads and writes
what 0.6 does, through [1.4](../reference/inventory-schema.md#what-14-adds),
so 0.6 and 0.7 can read each other's inventories.

The release archives and the Homebrew cask now hold a third program,
[`fleetrune-upload`](install.md#the-program-for-fleetrune-cloud), for
FleetRune Cloud. Cloud is in a private pilot, by invitation
([get access](../cloud/get-access.md)). The uploader sends nothing without
`--send`. If you do not use Cloud, you need not install it.
`brew upgrade fleetrune` installs it with the other two.

If you built the uploader from `next` before, replace it with the release.
It now [sends 1.3 and 1.4](../guides/upload-to-cloud.md#report-formats) site
scans unchanged, with the client ID, activation states, list details,
plugin coverage and branches checked by hand. Earlier builds sent them as
1.2 without these. `--remove-client` leaves out the client ID. Check the
label separately. It can name a client. Run one upload without `--send`
and read the preview before the next night. Component scans and rematches
are still refused. Take `upload-nightly.sh` from the same tag.

Set `FLEETRUNE_REF` to `v0.7.0` in the [CI templates](../guides/ci.md).

## From 0.5 to 0.6

Upgrade readers before scanning with `--wp-cli`, `--plugin-coverage`,
`--component`, `--composer-unversioned` or several WordPress datasets.
These options can now write [inventory 1.4](../reference/inventory-schema.md#what-14-adds).
FleetRune 0.5.0 reports
`schema_version: 1.4 is newer than this FleetRune reads (up to 1.3); update FleetRune`.

Reading 1.4 needs FleetRune 0.6.0 or later. Keep the old inventories.
Plain scans still write 1.0 and a client ID alone still gives 1.3.
Scan again to save coverage for `fleet coverage`.
A saved WP-CLI list now puts its file name and modification time in
the inventory, even when no name matched. Check the name before sharing.

Scan earlier component repositories again. A folder guess now needs
`wordpress.slug_source` and a partial check. Give the installed slug
with `--slug`. For branch reviews, add `@YYYY-MM-DD` to the package
name for a last day in UTC, at most 12 months ahead. Undated options
still work with a warning. Scan again if an earlier development build
saved a review beyond the limit.

A [rematch](../reference/cli/rematch.md) now needs a file for each saved
WordPress source. To change the sources for every input, add
`--replace-advisories`.
Check the last column of `fleet find` CSV if you import it by
position. It now ends in `checked_by_hand`.

Set `FLEETRUNE_REF` to `v0.6.0` in the [CI templates](../guides/ci.md).
The [component workflow](../guides/ci.md#theme-and-plugin-repositories)
now sets it in the file. It no longer needs a repository variable.

## From 0.4 to 0.5

Upgrade readers before using [client groups](../guides/scan-many-sites.md#group-sites-by-client)
or [saved WP-CLI lists](../guides/scan-a-snapshot.md#plugin-and-theme-activation).
A client ID or a known plugin or theme state needs
[inventory 1.3](../reference/inventory-schema.md#what-13-adds).
FleetRune 0.4.0 reports
`schema_version: 1.3 is newer than this FleetRune reads (up to 1.2); update FleetRune`.

Reading 1.3 needs FleetRune 0.5.0 or later. Keep your saved inventories.
Plain scans still write 1.0. Without either addition a scan writes the
same format as before. A rematch keeps the client ID and activation states.

- **Scheduled scans.** Copy `notify.sh` beside `nightly.sh` for
  [notifications](../guides/schedule.md#without-mail). Check the URL
  file permissions before the first run. After a [failed copy](../guides/schedule.md#when-a-copy-fails),
  `nightly.sh` now checks the last scan up to seven days old against
  tonight's data. A new finding at your level can give **5** where
  the failed copy alone gave **4**. Check any job that reads this code.
  Set `REMATCH_FAILED=0` to skip the comparison. The script removes
  `rematch.XXXXXXXX` folders older than seven days by default.
  Set `REMATCH_KEEP_DAYS` to change that time or to `0` to keep them all.
- **CI.** Set `FLEETRUNE_REF` to `v0.5.0` in the [templates](../guides/ci.md).

## From 0.3 to 0.4

- **Inventory 1.2.** Reading it needs FleetRune 0.4.0 or later. Plain scans
  still write 1.0. A scan writes the oldest format that holds its result.
  Even with only a WordPress dataset,
  a scan can now write 1.2 if it saves advisory ranges to check by hand.
  [What 1.2 adds](../reference/inventory-schema.md#what-12-adds)
  explains when it needs 1.2. A 0.3 reader refuses the file and names the
  first field it does not know, such as `matched_at` or `release_data`.
- **Scheduled scans.** Get the [example scripts](install.md#get-the-example-scripts) of 0.4.0.
  With `data/osv-packagist.json`, `check-sites.sh` and
  `nightly.sh` use `--include-composer=if-present`. A missing `composer.lock`
  gives `skipped optional_not_found` and a 1.2 inventory even on a site
  that never used Composer.
- **Exit codes.** `--fail-on=incomplete` gives [exit 6](../reference/exit-codes.md#incomplete-coverage)
  for gaps in `scan`, `scan-all` and `fleet findings`. Exit 5 still wins.
  `FAIL_ON_INCOMPLETE=1` tells `nightly.sh` to report all gaps once and
  then report changes, including gaps that go away.
- **Markdown.** In the findings tables of `scan`, `report` and `fleet findings`,
  `plugin akismet` becomes `akismet (plugin)`.
- **`fleet diff` JSON.** Allow for `core_files`, `spellings`, `same_collection`,
  and `findings_no_longer_in_data`. A finding missing from the new data
  for an unchanged version is no proof of a fix. Changes have
  `not_comparable`. For two directories, `sites[].different_advisory_data`
  marks a change of data and `sites[].findings_unconfirmed` lists what
  could not be checked again. The CSV has rows for these findings too.
- **[Rematch](../reference/cli/rematch.md).** Keep `collected_at` and
  `scanner_version` for the scan. Use `matched_at` and `matched_by` for
  the new comparison. A stale collection adds `collection_stale: true`.
- **[Releases](../guides/schedule.md#fetch-releases-once-a-day).**
  `--source=all` still gets only vulnerability data. Replace `fetch-data.sh`
  to fetch `--source=releases` separately. The scripts use `data/releases.json`
  when present, which also gives 1.2. Use `ALERT_ON=updates` for update mail.
- **CI.** Set `FLEETRUNE_REF` to `v0.4.0`. The [templates](../guides/ci.md)
  use `inspect --fail-if-stale` for both advisory datasets.

Scripts counting versions should count [releases](../reference/cli/fleet.md#json-for-scripts).
`components` and `summary` can list several spellings in one row. `diff` lists
changes of spelling separately. Old inventories work as they are.
Allow for the last column `also_written` in `components` CSV, even when
empty. In `diff` CSV, allow for `change=spelling` and `direction=not comparable`.

Use the same build for `brief` and `check-answer`. The order of installed
versions can change the `brief_id`. Keep the answer with its original brief.

## From 0.2 to 0.3

Your commands from 0.2 still work. A scan finds the same as with 0.2.1 and writes the same JSON
(inventory schema 1.0 or 1.1). One flag changed, the rest is new:

1. **Scan again if your results are from 0.2.0 or earlier.** They miss most vulnerabilities of
   WordPress itself on a site whose version has two numbers, such as `6.9`
   ([why](../reference/matching.md#two-spellings-of-one-release)). The data can stay. Results of 0.2.1
   are complete. `report`, `fleet summary` and `fleet brief` name the sites whose result is too old.
2. **`scan-all --sites-file` reads every list that you give.** 0.2 used only the last one when the flag
   was there more than once. Now the sites of all lists are scanned, in the order of the lists. The same
   list given twice, also under another name or through a link, stops the run before the first scan
   (exit code 2). A command with one list works as before.
3. **Example scripts in 0.3.** `snapshot-rsync.sh`
   and `snapshot-sftp.sh` now name the files and folders that they leave out because of capital
   letters in the name, such as `Style.css` or `MU-Plugins`, and also leave out `wp-config.php`
   written with capitals ([what is copied](../guides/scan-a-snapshot.md#what-is-copied)). `check-sites.sh`,
   `nightly.sh` and the systemd units are the same as in 0.2. In the [CI templates](../guides/ci.md)
   only `FLEETRUNE_REF` changed.
4. **Leave `reported/` of `nightly.sh` as it is.** The first run after the upgrade compares with the
   last result that 0.2 reported. When that is from 0.2.0 or earlier, it can show findings of
   WordPress as new although nothing changed on the site, says "The old scan is from FleetRune 0.2.0
   or earlier", and ends with 5. That happens once: the next run compares with the new results. After
   0.2.1 nothing changes. If you delete `reported/`, the next run is a first run again and prints every
   finding.
5. **The new parts are optional.** `fleet brief`, `fleet check-answer` with the draft of a report for a
   client, and the skill for Claude Code and Codex are for [working with an AI
   assistant](../guides/ai-assistant.md). Nothing that you already run uses them, and FleetRune
   itself still sends nothing. `scan-all --missing` names the sites on your list that have no result
   in a folder.

The [changelog](../../CHANGELOG.md) has the complete list of changes.

## From 0.1 to 0.2

Your commands from 0.1 still work. Without the new flags a scan finds the same and writes the same
JSON. Do these in this order:

1. **Replace the programs everywhere first**, also where you only run `fleet` or `validate`. Scans
   with the new flags write inventory schema 1.1, which 0.1 refuses.
2. **Move the data to one folder.** 0.2 has three data files instead of one:

   <!-- docs-check: skip (needs a real Wordfence API key and network) -->
   ```sh
   mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
   # Paste your key and press Enter. It is not shown and not in the history
   read -rs WORDFENCE_API_KEY && export WORDFENCE_API_KEY
   fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data"
   unset WORDFENCE_API_KEY
   ```

   In your own commands, `--advisories=.../advisories.json` becomes
   `--advisories=.../data/wordfence.json`. The other two files are for
   [Composer packages](../guides/check-composer-packages.md) and
   [known exploited vulnerabilities](../guides/known-exploited.md). You can keep the old file and
   leave the new checks out.
3. **Give `scan-all` a new output directory, and your sites labels of their own.** Sites without a
   label can have [another name](../reference/cli/scan-all.md#labels-and-file-names) now:
   `/home/bakery/public_html` was `public_html` and is `bakery-public_html`. In a directory that is used
   again, the file with the old name stays, and the site is counted twice. A directory for each day
   avoids that, as in all the guides. The first comparison with an older result shows such a site as
   gone and new.
4. **Check scripts that use `fleet findings --fail-on`.** It now ends with exit code 1 for a site that
   was never checked or only partly, and for a folder without inventories, and `--min-severity` no
   longer hides a finding from `--fail-on`. All of these could pass by mistake before.
5. **Read CSV columns by name.** There are new ones, not only at the end. The text output of the
   `fleet` commands has changed too; scripts should read CSV or JSON. With these two formats, stderr
   now says which sites were not, or only partly, checked. In the JSON of `fleet diff`,
   `findings_resolved` and `removed` have only what is proven to be gone; the rest is in
   `findings_unconfirmed` and `not_seen_now`. For two directories, 0.2 and 0.3 give
   the count `sites[].findings_not_checked_now`.
6. **Replace the systemd units and cron lines** with those of
   [the guide](../guides/schedule.md). They use the new folder, and report only what is new. The site
   list moves from `/etc/fleetrune/sites.txt` to `/var/lib/fleetrune/sites.txt`:

   <!-- docs-check: skip (changes system files; needs root) -->
   ```sh
   sudo mv /etc/fleetrune/sites.txt /var/lib/fleetrune/sites.txt
   sudo chmod 0755 /etc/fleetrune
   ```

   If your server used the cron file of 0.1, `/etc/cron.d/fleetrune`, and stays with cron: fetch into
   `/var/lib/fleetrune/data` with `--source=all --out-dir=/var/lib/fleetrune/data`, and replace the scan line
   by `/usr/local/lib/fleetrune/nightly.sh /var/lib/fleetrune`, with `nightly.sh` and `check-sites.sh` in
   that folder.

   Remove lines that you added to the units with `systemctl edit` to change `ExecStart=`.
7. **Copy the [CI template](../guides/ci.md) again.** It now has every setting at the top.
8. **If you scan copies of sites, get [snapshot-rsync.sh](install.md#get-the-example-scripts) again and
   make new copies.** The old script, and the rsync command in `fleetrune help snapshots` of 0.1, left
   out plugins in folders with some names, such as `uploads`, without a word.

The [changelog](../../CHANGELOG.md) has the complete list of changes.

### Lists for accepted-gate.jq

0.1 could not accept findings. An example filter for CI,
[examples/accepted-gate.jq](../../examples/accepted-gate.jq), did it after the scan, with a list of its
own. With 0.2 use [`--accepted`](../guides/accept-findings.md), which also marks the findings in
the report. Its file names the component as well. `jq` takes that from a saved inventory of the
site. The long age limit is only for the fixed dates in the sample.
Here is a list in the old format for that site.

```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json > "$HOME/fleetrune-inventory.json"
echo '[{"advisory_id": "00000000-0000-4000-8000-000000000010", "reason": "Patched in our fork", "until": "2099-12-31"}]' > "$HOME/fleetrune-old-list.json"
```

```sh
jq -n --slurpfile old "$HOME/fleetrune-old-list.json" --slurpfile inventory "$HOME/fleetrune-inventory.json" '
  (now + 364 * 86400 | strftime("%Y-%m-%d")) as $latest
  | {format: "fleetrune-accepted", version: "1.0", accepted: ([
      $old[0][] as $entry
      | $inventory[0].findings[]
      | select(.advisory_id == $entry.advisory_id)
      | {advisory_id, component_type, slug, reason: $entry.reason,
         expires: ([$entry.until, $latest] | min)}
    ] | unique_by([.advisory_id, .component_type, .slug]))}' > "$HOME/fleetrune-accepted.json"
fleetrune validate "$HOME/fleetrune-accepted.json"
```

- A date more than a year ahead is shortened to 364 days from today, because 0.2
  accepts at most 12 months.
- An entry without a finding in the inventory is left out: it is no longer needed. For
  several sites, convert the list with each site's inventory.
- 0.2 is stricter about reasons: one line of at most 500 characters. `validate` names
  an entry that needs a shorter one.

## What happens to saved files

| File | Across versions |
| --- | --- |
| Saved inventories (`scan --format=json`, `scan-all`) | Read `schema_version`. [FleetRune 0.6](#from-05-to-06) and [0.7](#from-06-to-07) read through 1.4. [FleetRune 0.5](#from-04-to-05) reads through 1.3. FleetRune 0.4 reads [1.0, 1.1 and 1.2](../reference/inventory-schema.md). FleetRune 0.2 and 0.3 read through 1.1, and 0.1 reads only 1.0. Readers before 0.4 name the first unknown field, such as `missing_software` in 1.1 or `matched_at` or `release_data` in 1.2 ([mixed versions](#mixed-fleetrune-versions)). |
| Inventories of 0.2.0 and earlier | Still read, but they can miss vulnerabilities of WordPress itself ([below](#scan-again-after-020)). `report`, the `fleet` commands and `fleet brief` say so for such a site. Scan again. |
| Inventories from builds before 0.1.0 | Schema 1.0 was not frozen before the first release: required fields were added without a new number. Such files fail `fleetrune validate` and are skipped by `fleet`. Scan again. |
| Datasets (`wordfence.json`, `osv-packagist.json`; `advisories.json` in 0.1) | Format `fleetrune-advisories` 1.x. Wordfence datasets are 1.0 in every version and can be used across them. The Composer dataset is 1.1, which FleetRune 0.1 refuses. Datasets written by earlier pre-release builds (with `fixed_version` instead of `fixed_versions`) are refused. There is nothing to convert: fetch a new one. |
| Briefs and answers (`fleet brief`, `fleet check-answer`) | 0.3.1 reads brief 1.0. FleetRune 0.4 through 0.7 read 1.0 and 1.1. A brief with `spellings` or `totals.notices` needs 1.1. Answers stay at 1.0. 0.2 has no command that reads them. |
| `nightly.sh` memory (`reported/`) | Saved inventories, read by the `fleet diff` of the version that runs next. Keep it across an upgrade; [From 0.2 to 0.3](#from-02-to-03) says what the first run then shows. |
| Text and Markdown reports | Plain files; nothing reads them back. Their wording can change between versions. |
| Your scripts over the JSON | Ignore fields you do not know, and stop on another major `schema_version` ([compatibility policy](../reference/inventory-schema.md#compatibility-policy)). |

### Mixed FleetRune versions

Upgrade every machine that reads results (`fleet`, `report`, `validate`, your laptop) no later than
the machines that scan. Readers before 0.4 name the first unknown field.
For 1.1 that can be `unknown field "missing_software"` in FleetRune 0.1.
For 1.2, FleetRune 0.3 can name `matched_at` on a rematch, `release_data` on
a release comparison or `composer_development_left_out` on another scan.
`fleet` skips that site. The version can change between 1.1 and 1.2
from one night to the next with the same options, so the problem can start without any change on
your side. [Troubleshooting](../troubleshooting.md#mixed-fleetrune-versions) has the messages.

With the Composer dataset, `check-sites.sh` and `nightly.sh` automatically
need at least inventory 1.2 for sites without `composer.lock`.
FleetRune 0.4 reads 1.2. It refuses [1.3](#from-04-to-05)
and names the version. FleetRune 0.5 reads through 1.3 and refuses
[1.4](#from-05-to-06).

A scan with a dataset from an earlier pre-release build stops with exit code
2 rather than run without the vulnerability check. Here the sample dataset is
changed to the old format to show the message:

```sh
jq '(.records[]) |= (.fixed_version = .fixed_versions[0] | del(.fixed_versions))' testdata/advisories/sample-advisories.json > "$HOME/fleetrune-old-format.json"
```

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan testdata/sites/standard --advisories="$HOME/fleetrune-old-format.json"
fleetrune: error: the advisory dataset is not a valid FleetRune dataset (record 1): fleetrune-old-format.json
  Copy the whole file again, or recreate it with fleetrune-advisories fetch (or convert).
  FleetRune does not fall back to a scan without the vulnerability check.
  Fetch a fresh dataset: fleetrune-advisories fetch --source=wordfence --out-dir=DIR (it writes DIR/wordfence.json)
  Inspect a dataset with: fleetrune-advisories inspect FILE; see 'fleetrune help advisories'.
```

The hint uses `--out-dir=DIR` and writes `DIR/wordfence.json`. For the folder in the guides, use
`--source=all --out-dir="$HOME/fleetrune/data"` as in [fetch the data](../guides/vulnerability-data.md#fetch-the-data),
and give `--advisories="$HOME/fleetrune/data/wordfence.json"`.

To see which saved inventories the new version still reads:

```sh
for f in testdata/inventories/*.json; do fleetrune validate "$f" || echo "scan again: $f"; done
```

`fleetrune fleet diff` also compares results of 0.1 (schema 1.0) with those of 0.2 (1.1). What only the
newer scan checked, such as Composer packages, is not compared, and the output says so.

### Scan again after 0.2.0

Results of 0.2.0 and earlier miss vulnerabilities of a WordPress version with two numbers, such as `6.9`
([why](../reference/matching.md#two-spellings-of-one-release)). `report`, `fleet summary` and `fleet brief` name such a site: scan it again.
The first `fleet diff` after the upgrade can then show new findings on a site that did not change, and says why.

## Uninstalling

Remove what you installed. Nothing else is left behind: FleetRune writes
only where you told it to. The guides set up the parts below; skip what you never did.

1. **Scheduled jobs**, if you set them up from
   [Schedule nightly scans](../guides/schedule.md):

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo systemctl disable --now fleetrune-scan.timer
   sudo rm /etc/systemd/system/fleetrune-fetch.service /etc/systemd/system/fleetrune-scan.service /etc/systemd/system/fleetrune-scan.timer
   sudo rm -rf /etc/systemd/system/fleetrune-scan.service.d /etc/systemd/system/fleetrune-fetch.service.d
   sudo rm -f /etc/systemd/system/fleetrune-alert@.service
   sudo systemctl daemon-reload
   sudo rm -rf /usr/local/lib/fleetrune
   ```

   The last line removes the scripts. Remove the lines of your own crontab with `crontab -e`. On a
   Mac with the [launchd jobs](../guides/schedule.md#with-launchd-on-a-mac):
   `launchctl bootout "gui/$(id -u)/com.fleetrune.fetch"`, the same for `com.fleetrune.nightly`, and
   delete both files from `~/Library/LaunchAgents`. Two
   files are only from the guides of older versions: the cron file of 0.1, `/etc/cron.d/fleetrune`,
   and the script `/usr/local/bin/fleetrune-nightly` of 0.1.2. If you have them:

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo rm -f /etc/cron.d/fleetrune /usr/local/bin/fleetrune-nightly
   ```

2. **The API key.** Delete the environment file `wordfence.env`, and remove
   `WORDFENCE_API_KEY` from your CI system's secrets and your password
   manager. If the **Integrations** section of your wordfence.com account,
   where you created the key, lets you delete it, do that too, so that a
   copy you forgot is worth nothing:

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo rm -r /etc/fleetrune
   ```

3. **Access to client servers.** A key that is still allowed in can still read the sites.
   - On each server, delete the line of the [read-only key](../guides/scan-a-snapshot.md#a-key-that-can-only-read)
     from the account's `authorized_keys`. Match the key itself, as the comment can be missing.
     For a [separate collector](../guides/collect.md), disable `fleetrune-snapshot.timer` or
     remove its cron entry. Remove the two services and timer, the collection key and the
     copies and inventories under `/var/lib/fleetrune-collect` and `/var/lib/fleetrune-scan`
     when you no longer need them.
   - On shared hosting, delete the key under "SSH keys" in the control panel, if you made it
     [for this](../guides/shared-hosting.md#set-up-the-login-once) only.
   - If you [brought results back](../guides/schedule.md#bring-results-back-from-client-servers) with
     `rsync` as the `fleetrune` user, remove the rule in `/etc/sudoers.d` that lets `deploy` do that.
     Edit it with `sudo visudo -f FILE`, or delete the file if it held only that rule.
   - On your own computer, delete the key and the `Host` entries for it in `~/.ssh/config`, such as
     `web1-readonly` or `bakery`:

     <!-- docs-check: skip (deletes your SSH key) -->
     ```sh
     rm -f ~/.ssh/fleetrune_readonly ~/.ssh/fleetrune_readonly.pub
     ```

     `~/.ssh/hosting` from the shared hosting guide too, if you use it for nothing else.

4. **Data.** Inventories and reports say which client runs what and what is
   vulnerable; snapshots hold whole plugin files. Delete them everywhere you
   copied them, or archive what your contracts require first. `~/fleetrune` has the data, the key
   file, your lists, inventories, copies and scripts, and `/var/lib/fleetrune` belongs to the systemd
   and cron setup:

   <!-- docs-check: skip (deletes your data) -->
   ```sh
   rm -r ~/fleetrune
   sudo rm -r /var/lib/fleetrune
   ```

   An interrupted run can leave a hidden temporary file next to its output, `.fleetrune-*.tmp` or
   `.fleetrune-advisories-*.tmp`.

5. **What the guides made for trying things out**, in your home folder: the tutorial and demo
   folders, `~/fleetrune-tutorial`, `~/fleetrune-demo`, `~/fleetrune-ai-demo`,
   `~/fleetrune-hosting-demo` and `~/fleetrune-trial`, and the example files of the guides and
   reference pages, such as `~/fleetrune-findings.csv` and `~/fleetrune-accepted.json`: their names
   all start with `fleetrune-`. This lists them; read the list before you delete anything in it:

   ```sh
   find "$HOME" -maxdepth 1 -name 'fleetrune-*'
   ```

   The clone of the repository is the folder `fleetrune` where you ran `git clone`, `fleetrune-source`
   from the AI guide, or `fleetrune-` with the version from [verify a release](../security/verify-a-release.md).

6. **The AI assistant**, if you followed [work with an AI assistant](../guides/ai-assistant.md):
   the folder `~/fleetrune-ai` with the skill and the briefs, and the skill where you copied it for
   all your work:

   <!-- docs-check: skip (deletes your files) -->
   ```sh
   rm -rf ~/fleetrune-ai ~/.claude/skills/fleetrune ~/.agents/skills/fleetrune
   ```

   If you added `web_search = "disabled"` to `~/.codex/config.toml` for this, remove that line, or keep
   it: it turns web search off in Codex for all your work.

7. **The binaries**, the data on a server, the service user and the images:

   <!-- docs-check: skip (removes system files; needs root and Docker) -->
   ```sh
   sudo rm -f /usr/local/bin/fleetrune /usr/local/bin/fleetrune-advisories /usr/local/bin/fleetrune-upload
   sudo rm -rf /usr/local/share/fleetrune
   sudo userdel fleetrune
   docker image rm fleetrune:dev fleetrune-advisories:dev
   ```

   `/usr/local/share/fleetrune` holds the data on a server where you
   [scan in place](../guides/run-on-a-server.md); delete it there, with the program, and the folder
   `fleetrune-data` in the home of the account that copied it. Installed with Homebrew: `brew uninstall
   fleetrune`. With `go install`: delete the programs from `$(go env GOPATH)/bin`. Published images:
   `docker image ls 'ghcr.io/fleetrune/*'` lists them. For FleetRune Cloud, delete the token file
   `~/.config/fleetrune/cloud-token` and [revoke the collector](../cloud/set-up.md#revoke-a-collector).

8. **CI jobs** made from `examples/github-actions.yml` or
   `examples/gitlab-ci.yml`, their cached dataset, and the variable `FLEETRUNE_ACCEPTED`.
