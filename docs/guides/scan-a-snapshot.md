---
title: "Scan a snapshot"
description: "Copy only the files the scanner needs from a remote site and scan the copy, without touching production or copying secrets."
weight: 120
---

# Scan a snapshot

The scanner needs only a few files. Copying just those to your machine
keeps `wp-config.php`, `.env`, uploads and logs where they are, and lets you
scan without running FleetRune on the server.

This page shows what is copied, and how to do it for one site. For a list of sites, one command
copies and scans them all: [sites on many servers](scan-many-sites.md#sites-on-many-servers).

You need `rsync` on both sides and
[snapshot-rsync.sh](../../examples/snapshot-rsync.sh), one of the
[example scripts](../start/install.md#get-the-example-scripts). Where the server has only
SFTP, use [snapshot-sftp.sh](../../examples/snapshot-sftp.sh) with the same two
arguments; [Sites on shared hosting](shared-hosting.md) shows how.

<!-- docs-check: skip (real server) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/snapshots"
RSYNC_RSH='ssh -i ~/.ssh/fleetrune_readonly' \
  "$HOME/fleetrune/scripts/snapshot-rsync.sh" --composer \
  deploy@web1.example.com:/var/www/example.com/ "$HOME/fleetrune/snapshots/example.com"
fleetrune scan "$HOME/fleetrune/snapshots/example.com" --label=example.com --include-composer \
  --advisories="$HOME/fleetrune/data/wordfence.json" \
  --advisories="$HOME/fleetrune/data/osv-packagist.json" \
  --exploited="$HOME/fleetrune/data/cisa-kev.json"
```

`--composer` also copies `composer.lock`, for the check of
[Composer packages](check-composer-packages.md). A site without one is fine. Without the option, the
script says when the site has one.

Use an SSH key that is restricted on the server, for example with rsync's
`rrsync` helper in read-only mode (`-ro`) as the `command=` of that key in
`authorized_keys`. An unrestricted SSH key is not read-only just because this
script only reads.

With `rrsync` the path in the command starts at the directory you allowed, not
at the root of the server. With `command="rrsync -ro /var/www"`, write
`deploy@web1.example.com:/example.com/` instead of
`deploy@web1.example.com:/var/www/example.com/`.

## What is copied

The script builds its rsync include list from the same patterns `fleetrune scan DIR --dry-run`
prints:

| `--dry-run` line | rsync rule |
| --- | --- |
| `wp-includes/version.php` (and `web/wp/...`) | `+ /wp-includes/version.php` |
| `wp-content/plugins/` list, `plugins/*.php` | `+ /wp-content/plugins/*/`, `+ /wp-content/plugins/*.php` |
| `wp-content/plugins/*/*.php` | `+ /wp-content/plugins/*/*.php` |
| `wp-content/mu-plugins/*.php`, `mu-plugins/*/*.php` | `+ /wp-content/mu-plugins/*/`, `+ /wp-content/mu-plugins/*.php`, `+ /wp-content/mu-plugins/*/*.php` |
| `wp-content/themes/*/style.css` | `+ /wp-content/themes/*/`, `+ /wp-content/themes/*/style.css` |
| `wp-content/themes/*/*/style.css` | `+ /wp-content/themes/*/*/`, `+ /wp-content/themes/*/*/style.css` |
| `composer.lock` (with `--include-composer`) | `+ /composer.lock` (script option `--composer`) |
| everything else | `- *` |

A folder is copied whatever its name is: one called `uploads` directly under `plugins` counts as a
plugin folder. Of its content, only the files above are copied. Files named `wp-config.php` in
those folders hold passwords; they are left out, and the script names them. Same for Bedrock
(`web/wp`, `web/app`), and `--core-dir` / `--content-dir` work like the scanner's flags.

The script lists the folders first and compares the copy with that list. If something is missing
or cannot be read, it fails, and the earlier snapshot stays as it was. Otherwise the new copy takes
the place of the old one: keep no files of your own in it.

**What the scan skips on the site, it also skips in the copy.** A symbolic link, a pipe, or a name
that FleetRune does not accept gets a stand-in without content: a link that leads nowhere, an empty
pipe, or an empty entry called `unsafe name 1`. So the copy gives the same report as the site, with
the same number of skipped entries, and a comparison with the day before shows no change when the site
has none. Do not delete the stand-ins.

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

## Things to know

- A snapshot holds complete plugin entry files and `style.css` files, not
  just their first 8 KiB (rsync cannot truncate). Some premium plugins put
  licence keys in those files. Treat the snapshot as confidential and keep
  it on an encrypted disk.
- `RSYNC_LINKS=drop` adds `--no-links`. The snapshot then has no symlinks
  (the strongest setup for [an isolated run](../security/isolation.md)), but a symlinked
  plugin silently disappears from the result instead of being reported as
  `symlink_skipped`.
- The snapshot has fewer directory entries than the live site, so a live
  scan that hits the 10,000-entry limit might not hit it on the snapshot.
- The fixtures of the repository, sites with planted secrets among them, gave the same
  report from the copy as from the original, and no secret file was copied
  ([how it was tested](../contributing/build.md#how-snapshots-were-tested)).
- FleetRune itself never connects anywhere; the script runs your local `rsync`.
- `fleetrune help snapshots` shows a plain rsync command. It copies more (all plugin and theme
  files) and does not check that nothing is missing.

## Next

- [Isolation](../security/isolation.md): scan the snapshot in a container with no network and no
  write access.
- [Client maintenance report](client-report.md) from the results, or
  [export them](export-data.md).
