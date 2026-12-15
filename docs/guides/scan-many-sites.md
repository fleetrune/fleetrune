---
title: "Scan many sites"
description: "Scan a list of sites in one command, save one inventory per site and get a fleet summary."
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
directory, and the label is its base name. `#` starts a comment.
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

## Next

- [Schedule nightly scans](schedule.md) with cron or systemd.
- [Find affected sites](find-affected-sites.md) from the saved inventories.
- [`fleetrune scan-all`](../reference/cli/scan-all.md) and [`fleetrune fleet`](../reference/cli/fleet.md) in the reference.
