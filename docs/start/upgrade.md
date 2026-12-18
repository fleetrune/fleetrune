---
title: "Upgrade and uninstall"
description: "Replace an older version, what to change when you come from 0.1, what happens to saved files, and how to remove FleetRune."
weight: 40
---

# Upgrade and uninstall

FleetRune is two binaries. It has no installer, no configuration file, no
database, no cache and no background process, so an upgrade is replacing the
binaries and an uninstall is deleting them and your own files.

Read [CHANGELOG.md](../../CHANGELOG.md) first; changes to the output format are
listed there. With Homebrew, `brew upgrade fleetrune` replaces both programs on
that machine; go on with step 3. A [download](install.md#download) is upgraded
like a first install: unpack the new version in a folder of its own and continue
with step 2 in that folder.

1. Only from source: note what you have, then build the new version:

   ```sh
   fleetrune --version
   go build -trimpath -o bin/fleetrune ./cmd/fleetrune
   go build -trimpath -o bin/fleetrune-advisories ./cmd/fleetrune-advisories
   bin/fleetrune --version
   ```

   (In your clone, `git pull` comes before the build. Plain builds all say
   `0.3.0-dev`; [build](../contributing/build.md#build) shows how to embed a version, and
   `go version -m bin/fleetrune` shows the commit.)

2. Replace **both** binaries on every machine that uses them. The fetcher
   writes the dataset format that the scanner of the same version reads.
   `install` puts a new file in place of the old one, so a scan that is
   running keeps the old binary. Run this in the folder that holds the new
   programs: the one where you unpacked the download, or `bin` in your clone:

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
   `findings_unconfirmed` and `not_seen_now`.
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
site. Here a list in the old format for the sample site:

```sh
fleetrune scan testdata/sites/standard --advisories=testdata/advisories/sample-advisories.json --format=json > "$HOME/inventory.json"
echo '[{"advisory_id": "00000000-0000-4000-8000-000000000010", "reason": "Patched in our fork", "until": "2099-12-31"}]' > "$HOME/old-list.json"
```

```sh
jq -n --slurpfile old "$HOME/old-list.json" --slurpfile inventory "$HOME/inventory.json" '
  (now + 364 * 86400 | strftime("%Y-%m-%d")) as $latest
  | {format: "fleetrune-accepted", version: "1.0", accepted: ([
      $old[0][] as $entry
      | $inventory[0].findings[]
      | select(.advisory_id == $entry.advisory_id)
      | {advisory_id, component_type, slug, reason: $entry.reason,
         expires: ([$entry.until, $latest] | min)}
    ] | unique_by([.advisory_id, .component_type, .slug]))}' > "$HOME/accepted.json"
fleetrune validate "$HOME/accepted.json"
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
| Saved inventories (`scan --format=json`, `scan-all`) | Each carries `schema_version`: `1.0`, or `1.1` from a scan with `--accepted`, `--exploited` or a Composer dataset. FleetRune 0.2 reads both, 0.1 only `1.0`; 0.1 refuses a 1.1 file with `unknown field "missing_software"`. A version that FleetRune does not know is never misread. From 0.1.0 on, the version changes only when the format does ([policy](../reference/inventory-schema.md#compatibility-policy)). |
| Inventories from builds before 0.1.0 | Schema 1.0 was not frozen before the first release: required fields were added without a new number. Such files fail `fleetrune validate` and are skipped by `fleet`. Scan again. |
| Datasets (`wordfence.json`, `osv-packagist.json`; `advisories.json` in 0.1) | Format `fleetrune-advisories` 1.x. Wordfence datasets are 1.0 in every version and can be used across them. The Composer dataset is 1.1, which FleetRune 0.1 refuses. Datasets written by earlier pre-release builds (with `fixed_version` instead of `fixed_versions`) are refused. There is nothing to convert: fetch a new one. |
| Text and Markdown reports | Plain files; nothing reads them back. Their wording can change between versions. |
| Your scripts over the JSON | Ignore fields you do not know, and stop on another major `schema_version` ([compatibility policy](../reference/inventory-schema.md#compatibility-policy)). |

A scan with a dataset from an earlier pre-release build stops with exit code
2 rather than run without the vulnerability check. Here the sample dataset is
changed to the old format to show the message:

```sh
jq '(.records[]) |= (.fixed_version = .fixed_versions[0] | del(.fixed_versions))' testdata/advisories/sample-advisories.json > "$HOME/old-format.json"
```

<!-- docs-check: exit 2 -->
```console
$ fleetrune scan testdata/sites/standard --advisories="$HOME/old-format.json"
fleetrune: error: the advisory dataset is not a valid FleetRune dataset (record 1)
  Copy the whole file again, or recreate it with fleetrune-advisories fetch (or convert).
  FleetRune does not fall back to a scan without the vulnerability check.
  Fetch a fresh dataset: fleetrune-advisories fetch --source=wordfence --out=advisories.json
  Inspect a dataset with: fleetrune-advisories inspect FILE; see 'fleetrune help advisories'.
```

To see which saved inventories the new version still reads:

```sh
for f in testdata/inventories/*.json; do fleetrune validate "$f" || echo "scan again: $f"; done
```

Results of 0.2.0 and earlier miss vulnerabilities of a WordPress version with two numbers, such as `6.9`
([why](../reference/matching.md#two-spellings-of-one-release)). `report` and `fleet summary` name such a site: scan it again.
The first `fleet diff` after the upgrade can then show new findings on a site that did not change, and says why.

`fleetrune fleet diff` also compares results of 0.1 (schema 1.0) with those of 0.2 (1.1). What only the
newer scan checked, such as Composer packages, is not compared, and the output says so.

## Uninstalling

Remove what you installed. Nothing else is left behind: FleetRune writes
only where you told it to.

1. **Scheduled jobs**, if you set them up from
   [Schedule nightly scans](../guides/schedule.md):

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo systemctl disable --now fleetrune-scan.timer
   sudo rm /etc/systemd/system/fleetrune-fetch.service /etc/systemd/system/fleetrune-scan.service /etc/systemd/system/fleetrune-scan.timer
   sudo rm -rf /etc/systemd/system/fleetrune-scan.service.d /etc/systemd/system/fleetrune-fetch.service.d
   sudo rm -f /etc/systemd/system/fleetrune-alert@.service
   sudo systemctl daemon-reload
   sudo rm -f /etc/cron.d/fleetrune /usr/local/bin/fleetrune-nightly
   sudo rm -rf /usr/local/lib/fleetrune
   ```

   The last line removes the scripts. Remove the lines of your own crontab with `crontab -e`.

2. **The API key.** Delete the environment file `wordfence.env`, and remove
   `WORDFENCE_API_KEY` from your CI system's secrets and your password
   manager. If the **Integrations** section of your wordfence.com account,
   where you created the key, lets you delete it, do that too, so that a
   copy you forgot is worth nothing:

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo rm -r /etc/fleetrune
   ```

3. **Data.** Inventories and reports say which client runs what and what is
   vulnerable; snapshots hold whole plugin files. Delete them everywhere you
   copied them, or archive what your contracts require first. `~/fleetrune` has the data, the key
   file, your lists, inventories, copies and scripts, and `/var/lib/fleetrune` belongs to the systemd
   and cron setup:

   <!-- docs-check: skip (deletes your data) -->
   ```sh
   rm -r ~/fleetrune
   sudo rm -r /var/lib/fleetrune
   ```

   The tutorial and examples use `~/fleetrune-tutorial` and
   `~/fleetrune-demo`. An interrupted run can leave a hidden temporary file
   next to its output, `.fleetrune-*.tmp` or `.fleetrune-advisories-*.tmp`.
4. **The binaries**, the data on a server, the service user and the images:

   <!-- docs-check: skip (removes system files; needs root and Docker) -->
   ```sh
   sudo rm -f /usr/local/bin/fleetrune /usr/local/bin/fleetrune-advisories
   sudo rm -rf /usr/local/share/fleetrune
   sudo userdel fleetrune
   docker image rm fleetrune:dev fleetrune-advisories:dev
   ```

   Installed with Homebrew: `brew uninstall fleetrune`. Published images:
   `docker image ls ghcr.io/fleetrune/*` lists them.

   Also delete copies on client servers, the clone, and `fleetrune-upload` if you built it.
5. **CI jobs** made from `examples/github-actions.yml` or
   `examples/gitlab-ci.yml`, and their cached dataset.
