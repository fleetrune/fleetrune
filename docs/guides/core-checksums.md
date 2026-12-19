---
title: "Compare core files"
description: "Check listed WordPress core files against a file or directory of local checksums."
weight: 26
---

# Compare core files

Use `--core-checksums=FILE` or `--core-checksums=DIR` on a site or a copy that includes the core files.
The [snapshot scripts](scan-a-snapshot.md) copy only the version file of core.
On such a copy most paths will be missing.

Try it with a made-up response for the standard fixture. It lists one core file
and one file in `wp-content/`, which counts as not compared.

```console
$ fleetrune scan testdata/sites/standard --core-checksums=testdata/checksums/checksums-6.7.1-en_US.json
[...]
CORE FILES
  WordPress 6.7.1. Compared 1 of 2 listed files. Different: 0. Missing: 0. Too large: 0. Not read:
    0.
  1 listed file was not compared: themes, plugins and other files FleetRune does not read.
[...]
```

## Get the file

Check the installed release and the locale of the distribution. A language
chosen in the dashboard can differ from the one used to install core.
On a machine with network access, set `WP_API_HOST` to the WordPress API host
(the `api` subdomain of the project's official site). Set the version and locale
below to yours. The request tells the server both. The advisory fetcher downloads
the same feeds for every site and sends no software list, so this request is
separate. The scanner never downloads anything.

<!-- docs-check: skip (network, requires the API host) -->
```sh
version=6.9
locale=en_US
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/data"
file="$HOME/fleetrune/data/checksums-$version-$locale.json"
curl -q --proto '=https' --fail --silent --show-error --max-time 60 \
  --max-filesize 2097152 --output "$file.part" \
  "https://${WP_API_HOST:?}/core/checksums/1.0/?version=$version&locale=$locale" &&
  mv "$file.part" "$file"
```

Copy the file to the scanning machine. Keep it outside every site, in a
directory only you can write to. Keep the name. The usual response does
not say which version you asked for. Renaming a file can give a wrong result.

<!-- docs-check: skip (needs the site and its checksum file) -->
```sh
fleetrune scan /var/www/example.com --core-checksums="$HOME/fleetrune/data/checksums-6.9-en_US.json"
```

For [many sites](scan-many-sites.md) give the file to `scan-all` or name it
after a tab in the sites file. A file on a site's line takes precedence.
Relative names start at the current directory. Here is a list for one site.

```sh
mkdir -p -m 700 "$HOME/check-demo"
printf 'demo\ttestdata/sites/standard\t--core-checksums=testdata/checksums/checksums-6.7.1-en_US.json\n' > "$HOME/check-demo/sites.txt"
fleetrune scan-all --sites-file="$HOME/check-demo/sites.txt" --out="$HOME/check-demo/reports"
fleetrune report "$HOME/check-demo/reports/demo.json"
```

## Several releases

In a directory `scan-all` reads only `checksums-*.json` before scanning the
first site. Other names are ignored. Each file must list at least one core
path that FleetRune compares. A file or directory on a site's line still takes precedence.
This example lists the numbered releases in a saved fleet summary. Review them
before downloading. The inventory does not keep the package locale.

```sh
fleetrune fleet summary testdata/inventories --format=json |
  jq -r '.core_versions[].version | strings | select(test("^[0-9]+([.][0-9]+)+$"))' |
  sort -u
```

On the machine with network access, use your own inventories and set `WP_API_HOST`
as above. This loop assumes the packages all use `en_US`. Repeat it with the other
locales you need. A run takes up to 256 responses and 32 MiB in total.
The parentheses keep the shell options inside the loop's subshell.

<!-- docs-check: skip (network, requires the API host and your own inventories) -->
```sh
(
  set -eo pipefail
  dir="$HOME/fleetrune/checksums"
  mkdir -p -m 700 "$dir"
  locale=en_US
  fleetrune fleet summary "$HOME/fleetrune/inventories" --format=json |
    jq -r '.core_versions[].version | strings | select(test("^[0-9]+([.][0-9]+)+$"))' |
    sort -u |
    while IFS= read -r version; do
      file="$dir/checksums-$version-$locale.json"
      curl -q --proto '=https' --fail --silent --show-error --max-time 60 \
        --max-filesize 2097152 --output "$file.part" \
        "https://${WP_API_HOST:?}/core/checksums/1.0/?version=$version&locale=$locale"
      mv "$file.part" "$file"
    done
)
```

Try a directory with a synthetic release list. The standard fixture has only
a few core files. The other site has a different release, so its scan is
partial (exit 1).

<!-- docs-check: exit 1 -->
```sh
fleetrune scan-all testdata/sites/standard testdata/sites/bedrock \
  --out="$HOME/check-demo/mixed" --core-checksums=testdata/checksums/release
```

```sh
fleetrune fleet summary "$HOME/check-demo/mixed" --format=json |
  jq '.totals.sites_with_core_differences'
```

## Read the result

- **Core files** shows how many listed files were compared, differ, are missing,
  were too large or were left unread. Text and Markdown show the first 20 paths
  of each kind in natural order and say how many more there are. Use
  `--format=json` for the full lists. `ok` means the comparison finished.
  A difference or missing file alone leaves the scan complete. Add
  `--fail-on=checksums` for exit 5, also with a severity as in `--fail-on=high,checksums`.
- **No comparison** makes the scan partial (exit 1). Fetch the file for the
  installed release and package locale. The scanner reads the literal
  `$wp_local_package` in `version.php`. An absent assignment means `en_US`.
  Only a check you did not ask for is `skipped`.
- **Release mismatch** means `wp-includes/version.php` differs. Either the file
  is for another release or locale, or `version.php` was changed. The scanner
  compares the rest. Verify the release and locale
  before trusting them. The scan is partial and `--fail-on=checksums` gives 5.
- A link, read error or [limit](../reference/limits-and-platforms.md#limits)
  also makes a scan partial. `too_large` counts files over 16 MiB (64 KiB for
  `version.php`). If a file within that limit would take the comparison past
  128 MiB, the scanner stops. That file and the rest count as `not_read`.
  Files left at the deadline also count as `not_read`.
- Themes, plugins and other expected exclusions count together. Check any
  paths listed as not compared under `wp-admin/` or `wp-includes/`.

Compare with a clean copy of the same version and locale. Check for local edits
and files left out at deployment. If needed, reinstall core and scan again.
These results are separate from vulnerability findings. MD5 is the algorithm in
the supplied list. A match proves neither the source of the files nor that the
site is secure. Extra files outside the list are never compared.

`fleet diff` reports a file as resolved only if it was different or missing
and now matches. If a file already differed and someone edits it again,
`fleet diff` cannot report the second change while the file still differs.
The inventory keeps no hashes of file contents.

See the [input format](../reference/cli/scan.md#core-checksums) and
[what the JSON keeps](../reference/inventory-schema.md#what-12-adds).
[Read the core file results](../start/read-a-report.md#core-files) and
check the [exit codes](../reference/exit-codes.md) before using the
comparison in [CI](ci.md) or [nightly scans](schedule.md).
