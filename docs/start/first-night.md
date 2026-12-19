---
title: "First night"
description: "Try the nightly job twice on local folders, change one site and read the alert."
weight: 25
---

# First night

Run `examples/nightly.sh DIR` from the repository on Linux or macOS.
`DIR` is a private folder for the lists, data and results. Without it
both `nightly.sh` and `check-sites.sh` use `$HOME/fleetrune`. Keep it
outside every site. Put the [programs built from the same checkout](install.md#build-from-source)
on your `PATH`.

## What goes in DIR

`nightly.sh` calls `check-sites.sh DIR` for the scan. Use one or both
lists. Put one label and one absolute directory per line in `sites.txt`,
separated by a tab. Relative paths start where you run the script.

| File under DIR | When you need it |
| --- | --- |
| `sites.txt` | [Local site folders](../guides/scan-many-sites.md#make-a-list) |
| `hosting.txt` | [Copies from other servers](../guides/scan-many-sites.md#sites-on-many-servers) |
| `data/wordfence.json` | Required for every scan. Covers core, plugins and themes. [Another name](#if-the-data-has-another-name) works too |
| `data/osv-packagist.json` | If present, check Composer packages where there is a lockfile |
| `data/cisa-kev.json` | If present, mark findings known to be exploited |
| `data/releases.json` | If present, compare public releases. Required for `ALERT_ON=updates` |
| `accepted.json` | If present, apply your [accepted findings](../guides/accept-findings.md) |

Older folders can have `advisories.json` and `cisa-kev.json` directly
under `DIR`. The files under `data/` take precedence. For [core checksums](../guides/schedule.md#core-file-alerts)
give the path on the site's line. The scripts do not look for a default file.

For real data, [fetch the three vulnerability files](../guides/vulnerability-data.md#fetch-the-data)
with `--source=all` and [the release file](../guides/find-updates.md)
with `--source=releases`. Give both commands `--out-dir="$dir/data"` with
`dir` set to your folder. The scheduled `examples/fetch-data.sh` takes
no argument. It reads `$HOME/fleetrune/wordfence.env` and writes only to
`$HOME/fleetrune/data`. The scan needs no key.
The optional [upload job](../guides/upload-to-cloud.md#6-run-it-every-night)
uses the same folder and also needs `DIR/upload-list.txt`.

## Try two local sites

Use a fresh folder and the two sample sites. This needs `jq`. Give the
made-up data today's date so an old file does not cause a warning on
every run. Never change the dates of real data.

```sh
dir=$(mktemp -d "$HOME/first-night.XXXXXXXX")
mkdir "$dir/data"
cp -R testdata/sites/bedrock "$dir/shop"
printf '%s\t%s\n' news "$PWD/testdata/sites/standard" shop "$dir/shop" > "$dir/sites.txt"
jq '.fetched_at = (now | todate) | .feed_updated_at = .fetched_at' testdata/advisories/sample-advisories.json > "$dir/data/wordfence.json"
```

The first run lists all findings at the alert level. By default these
are high, critical or known to be exploited. This trial has no exploited
list. The two vulnerabilities on `news` give exit 5. Read the exit code with
`echo $?` immediately after the command. Here and below `[...]` marks
lines left out.

<!-- docs-check: exit 5 -->
```console
$ examples/nightly.sh "$dir"
FleetRune: 2026-12-19 18:16, the first run for high,exploited

FINDINGS
  2 possible known vulnerabilities at high or above on 1 site: 1 critical, 1 high.
  4 other open findings are not shown because of the alert level.
[...]
```

Add one plugin header to the **copy** of the shop. The second run
reports the new critical finding and exits 5 again.

```sh
printf 'Plugin Name: Sample\nVersion: 1.2.0\n' > "$dir/shop/web/app/plugins/acme-forms.php"
```

<!-- docs-check: exit 5 -->
```console
$ examples/nightly.sh "$dir"
FleetRune: 2026-12-19 17:46, compared with the run of 2026-12-19 17:46
[...]
  2 sites compared. 1 new finding (1 critical)
[...]
NEW FINDINGS (1)

  critical      acme-forms (plugin) · fixed in 1.5.0
[...]
  1 site: shop 1.2.0
[...]
```

Run it once more without changing anything. It prints nothing and exits
0. You also get this result on the second run if you skip the change.

<!-- docs-check: exit 0 -->
```sh
examples/nightly.sh "$dir" > "$dir/quiet.txt" 2>&1
test ! -s "$dir/quiet.txt"
```

A quiet run still replaces today's files in `inventories/DATE/`.
`reported/` keeps the comparison for each alert level. Read `last-run.log`
for the latest scan and `last-report.txt` for the last alert.
Old data and failed sites can cause repeat alerts. See [exit codes](../reference/exit-codes.md#which-code-wins)
and [schedule the two jobs](../guides/schedule.md).

Use [`fleet findings --by=site`](../guides/scan-many-sites.md#ask-questions)
on today's folder to see the work for each site. Add
[`--advisory`](../guides/find-affected-sites.md#find-one-advisory)
to look up one advisory ID or CVE number.

## If the data has another name

Set `FLEETRUNE_WORDFENCE` for either script. This example starts with
a second folder and no default dataset. Keep the file outside every site.

```sh
trial=$(mktemp -d "$HOME/another-name.XXXXXXXX")
printf 'shop\t%s\n' "$PWD/testdata/sites/bedrock" > "$trial/sites.txt"
```

<!-- docs-check: exit 2 (no dataset in this folder) -->
```console
$ examples/check-sites.sh "$trial"
check-sites.sh: [...]/data/wordfence.json is missing. Fetch it with fleetrune-advisories or set FLEETRUNE_WORDFENCE=/path/to/file.json
```

<!-- docs-check: exit 0 -->
```console
$ FLEETRUNE_WORDFENCE=testdata/advisories/sample-advisories.json examples/check-sites.sh "$trial"
shop: complete, WordPress 6.6.2
```

An explicit path wins even if the default file exists. A wrong path
stops the job before the scan.

```sh
mkdir "$trial/data"
cp testdata/advisories/sample-advisories.json "$trial/data/wordfence.json"
```

<!-- docs-check: exit 2 -->
```console
$ FLEETRUNE_WORDFENCE="$trial/missing.json" examples/check-sites.sh "$trial"
check-sites.sh: [...]/missing.json is missing. Check FLEETRUNE_WORDFENCE
```
