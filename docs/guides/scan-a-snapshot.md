---
title: "Scan a snapshot"
description: "Copy only the files the scanner needs from a remote site and scan the copy, without touching production or copying secrets."
weight: 50
---

# Scan a snapshot

The scanner needs only a few files. Copying just those to your machine
keeps `wp-config.php`, `.env`, uploads and logs where they are, and lets you
scan without running FleetRune on the server.

The script, [examples/snapshot-rsync.sh](../../examples/snapshot-rsync.sh), is not
in the release archives. Run the commands from a clone, or download that one
file, make it executable (`chmod +x snapshot-rsync.sh`) and change its path below.
You need `rsync` on both sides. Where the server has only SFTP, use
[examples/snapshot-sftp.sh](../../examples/snapshot-sftp.sh) with the same two
arguments; [Sites on shared hosting](shared-hosting.md) shows how.

<!-- docs-check: skip (real server) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/inventories" "$HOME/fleetrune/snapshots"
RSYNC_RSH='ssh -i ~/.ssh/fleetrune_readonly' \
  examples/snapshot-rsync.sh deploy@web1.example.com:/var/www/example.com/ "$HOME/fleetrune/snapshots/example.com"
fleetrune scan "$HOME/fleetrune/snapshots/example.com" --label=example.com \
  --advisories="$HOME/fleetrune/advisories.json" --format=json > "$HOME/fleetrune/inventories/example.com.json"
```

Use an SSH key that is restricted on the server, for example with rsync's
`rrsync` helper in read-only mode (`-ro`) as the `command=` of that key in
`authorized_keys`. An unrestricted SSH key is not read-only just because this
script only reads.

With `rrsync` the path in the command starts at the directory you allowed, not
at the root of the server. With `command="rrsync -ro /var/www"`, write
`deploy@web1.example.com:/example.com/` instead of
`deploy@web1.example.com:/var/www/example.com/`.

For sites on many servers, use a list and a loop:
[sites on many servers](scan-many-sites.md#sites-on-many-servers).

## What is copied

The script builds its rsync include list from the same patterns `fleetrune scan DIR --dry-run`
prints:

| `--dry-run` line | rsync rule |
| --- | --- |
| `wp-includes/version.php` (and `web/wp/...`) | `+ /wp-includes/version.php` |
| `wp-content/plugins/` list, `plugins/*.php` | `+ /wp-content/plugins/*` (every entry, so symlinks there are copied as links and still reported) |
| `wp-content/plugins/*/*.php` | `+ /wp-content/plugins/*/*.php` |
| `wp-content/mu-plugins/*.php`, `mu-plugins/*/*.php` | `+ /wp-content/mu-plugins/*` (every entry), `+ /wp-content/mu-plugins/*/*.php` |
| `wp-content/themes/*/style.css` | `+ /wp-content/themes/*`, `+ /wp-content/themes/*/style.css` |
| `wp-content/themes/*/*/style.css` | `+ /wp-content/themes/*/*/`, `+ /wp-content/themes/*/*/style.css` |
| `composer.lock` (with `--include-composer`) | `+ /composer.lock` (script option `--composer`) |
| everything else | `- *` |

A folder is copied whatever its name is: one called `uploads` directly under `plugins` counts as a
plugin folder. Of its content, only the files above are copied. Files named `wp-config.php` in
those folders hold passwords; they are left out, and the script names them. Same for Bedrock
(`web/wp`, `web/app`), and `--core-dir` / `--content-dir` work like the scanner's flags.

The script lists the folders first and compares the copy with that list. If something is missing
or cannot be read, it fails, and the earlier snapshot stays as it was.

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
- FleetRune itself never connects anywhere; the script runs your local `rsync`.
- `fleetrune help snapshots` shows a simpler exclude-only rsync command. It
  copies more (all plugin and theme files) and uses `--no-links`.

## How it was tested

The script was run on local copies of every fixture, with macOS's bundled
`openrsync` (protocol 29). It was also run once over SSH against a live
WordPress 7.2 site on Linux: the versions in the report matched the files on
the server.
The scan JSON of each snapshot was compared with the scan JSON of the original,
without `collected_at` (`jq -S 'del(.collected_at)'`, then `cmp`). Results for
0.1.0:

```text
standard: IDENTICAL (exit live=0 snapshot=0; files live=31 snapshot=18; snapshot files with secret canary: 0)
bedrock: IDENTICAL (exit live=0 snapshot=0; files live=25 snapshot=11; snapshot files with secret canary: 0)
hostile: IDENTICAL (exit live=1 snapshot=1; files live=18 snapshot=15; snapshot files with secret canary: 1)
subdir: IDENTICAL (exit live=0 snapshot=0; files live=9 snapshot=4; snapshot files with secret canary: 0)
ambiguous: IDENTICAL (exit live=0 snapshot=0; files live=12 snapshot=3; snapshot files with secret canary: 0)
withlinks: IDENTICAL (exit live=1 snapshot=1; files live=31 snapshot=18; snapshot files with secret canary: 0)
plugins check, live:     {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot: {"id":"plugins","reason":"symlink_skipped","skipped":[{"count":1,"reason":"symlink_skipped"}],"status":"partial"}
plugins check, snapshot with RSYNC_LINKS=drop: {"id":"plugins","reason":null,"skipped":[],"status":"ok"}
```

(`bedrock` with `--composer` / `--include-composer`; `subdir` with
`--core-dir=wp --content-dir=content`; `ambiguous` scanned with
`--core-dir=web/wp`; `withlinks` is the standard fixture plus a symlinked
plugin folder and theme.) The fixtures plant a canary string in
`wp-config.php`, `.env`, `auth.json`, `vendor/`, uploads and `debug.log`;
none of those reached a snapshot. The one hit in `hostile` is a plugin entry
file whose `Update URI` header contains the canary: entry files are copied
whole because the scanner reads their headers.

## Next

- [Isolation](../security/isolation.md): scan the snapshot in a container with no network and no
  write access.
- [Client maintenance report](client-report.md) from the results.
