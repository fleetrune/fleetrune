---
title: "Upgrade and uninstall"
description: "Replace an older build, what happens to saved inventories and datasets, and how to remove FleetRune."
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
   `0.2.0-dev`; [build](../contributing/build.md#build) shows how to embed a version, and
   `go version -m bin/fleetrune` shows the commit.)

2. Replace **both** binaries on every machine that uses them. The fetcher
   writes the dataset format that the scanner of the same version reads.
   `install` puts a new file in place of the old one, so a scan that is
   running keeps the old binary. Run this in the folder that holds the new
   programs: the one where you unpacked the download, or `bin` in your clone:

   <!-- docs-check: skip (installs into system directories) -->
   ```sh
   sudo install -m 0755 fleetrune fleetrune-advisories /usr/local/bin/
   scp fleetrune deploy@web1.example.com:fleetrune.new   # servers that run the scanner only
   ssh deploy@web1.example.com 'mv fleetrune.new fleetrune'
   ```

   A server needs the program for its own system, usually the `linux_amd64`
   download, not the one for your Mac.

3. Fetch a fresh dataset with the new `fleetrune-advisories` and copy it to
   the machines that scan.
4. Run one scan and check it: `fleetrune scan DIR --advisories=FILE`.
5. Compare your systemd units, cron lines and CI jobs with
   [examples/](../../examples/), and run each job once: a flag that no longer
   exists stops the command with exit code 2.

To go back, put the old binaries in place again. Files written by the newer
version may be refused by the older one (below).

## What happens to saved files

| File | Across versions |
| --- | --- |
| Saved inventories (`scan --format=json`, `scan-all`) | Each carries `schema_version`: `1.0`, or `1.1` from a scan with `--accepted`, `--exploited` or a Composer dataset. FleetRune 0.2 reads both, 0.1 only `1.0`; another version is refused with "unsupported schema version", never misread. From 0.1.0 on, the version changes only when the format does ([policy](../reference/inventory-schema.md#compatibility-policy)). |
| Inventories from builds before 0.1.0 | Schema 1.0 was not frozen before the first release: required fields were added without a new number. Such files fail `fleetrune validate` and are skipped by `fleet`. Scan again. |
| Datasets (`advisories.json`) | Format `fleetrune-advisories` 1.x. Wordfence datasets are 1.0 in every version and can be used across them. The Composer dataset is 1.1, which FleetRune 0.1 refuses. Datasets written by earlier pre-release builds (with `fixed_version` instead of `fixed_versions`) are refused. There is nothing to convert: fetch a new one. |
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

Comparing with `fleetrune fleet diff` needs two inventories of the same
schema version. If an upgrade changes it, take the "before" scan again with
the new version before you update the site.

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
   ```

2. **The API key.** Delete the environment file, and remove
   `WORDFENCE_API_KEY` from your CI system's secrets and your password
   manager. If the **Integrations** section of your wordfence.com account,
   where you created the key, lets you delete it, do that too, so that a
   copy you forgot is worth nothing:

   <!-- docs-check: skip (removes system files; needs root) -->
   ```sh
   sudo rm -r /etc/fleetrune        # wordfence.env and sites.txt
   ```

3. **Data.** Inventories and reports say which client runs what and what is
   vulnerable; snapshots hold whole plugin files. Delete them everywhere you
   copied them, or archive what your contracts require first:

   <!-- docs-check: skip (deletes your data) -->
   ```sh
   rm -r ~/fleetrune                # datasets, inventories, reports, snapshots
   sudo rm -r /var/lib/fleetrune    # the systemd and cron setup
   ```

   The tutorial and examples use `~/fleetrune-tutorial` and
   `~/fleetrune-demo`. An interrupted run can leave a hidden temporary file
   next to its output, `.fleetrune-*.tmp` or `.fleetrune-advisories-*.tmp`.
4. **The binaries**, the service user and the images:

   <!-- docs-check: skip (removes system files; needs root and Docker) -->
   ```sh
   sudo rm -f /usr/local/bin/fleetrune /usr/local/bin/fleetrune-advisories /usr/local/bin/fleetrune-upload
   sudo userdel fleetrune
   docker image rm fleetrune:dev fleetrune-advisories:dev
   ```

   Installed with Homebrew: `brew uninstall fleetrune`. Published images:
   `docker image ls ghcr.io/fleetrune/*` lists them.

   Also delete copies on client servers (the recipe puts them in the
   account's home directory) and the clone.
5. **CI jobs** made from `examples/github-actions.yml` or
   `examples/gitlab-ci.yml`, and their cached dataset.
