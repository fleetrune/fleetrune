---
title: "Compare core files"
description: "Check listed WordPress core files against a local copy of the published checksums for one release and locale."
weight: 65
---

# Compare core files

Use `--core-checksums=FILE` on a site or a copy that includes the core files.
The [snapshot scripts](scan-a-snapshot.md) copy only the version file of core.
On such a copy most paths will be missing.

Try it with a made-up response for the standard fixture. It lists one core file
and one file in `wp-content/`, which is left out.

```sh
fleetrune scan testdata/sites/standard --core-checksums=testdata/checksums/checksums-6.7.1-en_US.json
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

## Read the result

- **ok** means that every listed core file compared equal.
- **failed** means a listed file differs from the published checksum or is
  missing. Compare with a clean copy of the same version and locale. Check
  for local edits or files left out at deployment. If needed, reinstall core
  and scan again. With `version_mismatch` or `unknown_version`, no comparison
  ran. Check the version first.
- **partial** means files remain unchecked, for example because of a link,
  a read error or a [limit](../reference/limits-and-platforms.md#limits).
  Any differences already seen stay in the report.

The last two give [exit code 1](../reference/exit-codes.md#fleetrune-scan).
These are separate from vulnerability findings. A difference does not tell
you why a file changed. A match proves neither the source of the files nor
that the site is secure. MD5 is used because the published list uses it.
Files absent from the list, including extra PHP files, are never compared.

See the [input format](../reference/cli/scan.md#core-checksums) and
[what the JSON keeps](../reference/inventory-schema.md#what-12-adds).
