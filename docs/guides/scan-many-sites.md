---
title: "Scan many sites"
description: "Scan a list of sites in one command, also on many servers, get a fleet summary and compare two dates."
weight: 40
---

# Scan many sites

`fleetrune scan-all` scans the sites you list one after another, saves one
inventory per site and prints a summary of them all. The saved inventories
answer later questions without another scan.

List the sites explicitly. FleetRune never discovers installations, and a
script that does (`find / -name wp-config.php`) would scan things you did not
mean to, including backups and staging copies.

## Make a list

One site per line: a label, a tab or space, and the directory; or only the
directory, and the label is
[made from its path](../reference/cli/scan-all.md#labels-and-file-names): `acme` for
`/srv/acme`, `bakery-public_html` for `/home/bakery/public_html`. Labels of your own
are better: they stay the same when the list changes, and they keep account names
out of the inventories. A line that starts with `#` is a
comment. Do not put a comment after the directory: it becomes part of the path,
and the site is not found.
[examples/sites-fixtures.txt](../../examples/sites-fixtures.txt) lists the sample sites. With `--dry-run`
you see each site's paths and file name without scanning or writing.

## Make a place for the inventories

`--out` is created if missing, but its parent must
exist and not be writable by group or others. `-m 700` sees to that, also on
systems where new directories are group-writable (umask 002, common on Debian
and Ubuntu); for a directory you already have, use `chmod go-w`:

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
```

The directory must belong to you and lie outside every site; otherwise
`scan-all` stops with exit code 2 before anything is scanned
([the exact rules](../reference/cli/scan-all.md#the-output-directory)).

## Scan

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

## Ask questions

The inventories are ordinary `scan --format=json` output, so every `fleet`
command works on the directory:

```sh
fleetrune fleet findings "$HOME/fleetrune-demo/2026-12-15" --min-severity=high
```

Keep one inventory per site in a directory, and date the directories
(`--out="$HOME/fleetrune/$(date +%F)"`); otherwise the summary counts a site
twice.

## Sites with an unusual layout

A site whose layout needs `--core-dir` or `--content-dir` cannot be given
those per site in the list; scan it on its own into the same directory:

```sh
fleetrune scan testdata/sites/subdir --core-dir=wp --content-dir=content --label=subdir \
  --advisories=testdata/advisories/sample-advisories.json --format=json > "$HOME/fleetrune-demo/2026-12-15/subdir.json"
```

## Sites on many servers

Copy a [snapshot](scan-a-snapshot.md) of each site to your own machine and scan
the snapshots together. FleetRune does not run on the servers. You need SSH
access, `rsync` on both sides and
[examples/snapshot-rsync.sh](../../examples/snapshot-rsync.sh). It is not in the
release archives: run the commands from a clone, or download the file and change
its path in the loop.

Make a list, `servers.txt`: a label, a space, then `HOST:PATH`.

```text
# LABEL            HOST:PATH
www.example.com    deploy@web1.example.com:/var/www/www.example.com
shop.example.com   deploy@web2.example.com:/var/www/shop.example.com
```

The label becomes a directory name and a file name: use letters, digits, `.`,
`_` and `-`, and use each label once. A second site with the same label would
replace the first.

To try the loop without a server, use local directories. Here the last one does
not exist:

```sh
base="$HOME/fleetrune-demo"
mkdir -p -m 700 "$base" "$base/snapshots" "$base/inventories"
printf '%s\n' 'www.example.com testdata/sites/standard' 'shop.example.com testdata/sites/bedrock' 'old.example.com testdata/sites/moved-away' > "$base/servers.txt"
```

The loop copies every site and writes the list for `scan-all`. For your own
sites set `base="$HOME/fleetrune"`, and use your own `advisories.json` in the
scan after it:

```sh
export RSYNC_RSH='ssh -i ~/.ssh/fleetrune_readonly -o BatchMode=yes -o ConnectTimeout=20'
out="$base/inventories/$(date +%F)"
: > "$base/sites.txt"
while read -r label src || [ -n "$label" ]; do
  case "$label" in '' | '#'*) continue ;; esac
  snapshot="$base/snapshots/$label"
  if [ -z "$src" ] || ! examples/snapshot-rsync.sh "${src%/}/" "$snapshot"; then
    echo "$label: SNAPSHOT FAILED" >&2
    snapshot="$base/snapshots/FAILED/$label"
    rm -f "$out/$label.json"
  fi
  printf '%s\t%s\n' "$label" "$snapshot" >> "$base/sites.txt"
done < "$base/servers.txt"
```

Then one scan of them all:

<!-- docs-check: exit 4 (one snapshot failed on purpose) -->
```console
$ fleetrune scan-all --out="$out" --advisories=testdata/advisories/sample-advisories.json --sites-file="$base/sites.txt"
[...]
shop.example.com: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> shop.example.com.json
fleetrune: error: old.example.com: the scan directory does not exist
[...]
old.example.com: not scanned (see the error above)

Wrote 2 inventories to the output directory; 1 site was not scanned or not written.
[...]
```

The snapshot script returns a non-zero exit code when `rsync` or `ssh` fails,
also when only some files were copied. The loop then puts a path that does not
exist in the list, and removes the inventory of an earlier run on the same day.
So the site is reported as not scanned and the exit code is 4. The old snapshot
is still on disk, but it is not scanned as if it were new.

`BatchMode=yes` makes a connection that asks for a password fail instead of
waiting. Load the key into `ssh-agent`, or use a key without a passphrase that
the server [restricts to reading](scan-a-snapshot.md). With such a key the paths in
`servers.txt` start at the allowed directory.

## Compare two dates

`fleetrune fleet diff` compares two files, not two directories. To compare the
whole fleet, run it once per site. This uses the directory from
[Scan](#scan) and a second one, where one site is new and two are gone:

```sh
printf '%s\n' 'standard testdata/sites/standard' 'bedrock testdata/sites/bedrock' 'new-shop testdata/sites/bedrock' > "$HOME/fleetrune-demo/sites-new.txt"
fleetrune scan-all --out="$HOME/fleetrune-demo/2026-12-16" --advisories=testdata/advisories/sample-advisories.json --sites-file="$HOME/fleetrune-demo/sites-new.txt"
```

```sh
old="$HOME/fleetrune-demo/2026-12-15"
new="$HOME/fleetrune-demo/2026-12-16"
for f in "$new"/*.json; do
  name=$(basename "$f")
  if [ -f "$old/$name" ]; then
    fleetrune fleet diff "$old/$name" "$f"
  else
    echo "NEW SITE: ${name%.json} (no inventory in $old)"
  fi
done
for f in "$old"/*.json; do
  name=$(basename "$f")
  [ -f "$new/$name" ] || echo "MISSING: ${name%.json} (no inventory in $new)"
done
```

"Missing" means that the site was taken off the list, its label changed, or it
could not be scanned that day. Check which.

To see only new findings rated high or critical, one line each:

```sh
for f in "$new"/*.json; do
  name=$(basename "$f")
  [ -f "$old/$name" ] || { echo "${name%.json}: new site, not compared"; continue; }
  fleetrune fleet diff "$old/$name" "$f" --format=json | jq -r '
    .site as $site
    | if .findings_compared then
        .findings_new[] | select(.severity == "high" or .severity == "critical")
        | [$site, .severity, .slug, .installed_version, (.cve // .advisory_id)] | @tsv
      else "\($site): not compared, a scan had no advisory data" end'
done
```

A finding can be new because the site changed or because the advisory was
published between the two scans. A site without an old inventory has nothing to
compare with: look at it with `fleetrune fleet findings`. The new findings of a
[scheduled scan](schedule.md#get-an-alert) can be mailed this way.

## Next

- [Schedule nightly scans](schedule.md) with cron or systemd, and get an alert.
- [Find affected sites](find-affected-sites.md) from the saved inventories.
- [`fleetrune scan-all`](../reference/cli/scan-all.md) and [`fleetrune fleet`](../reference/cli/fleet.md) in the reference.
