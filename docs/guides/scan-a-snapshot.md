---
title: "Scan a snapshot"
description: "Copy only the files the scanner needs from a remote site and scan the copy, without touching production or copying secrets."
weight: 127
---

# Scan a snapshot

The scanner needs only a few files. Copying just those to your machine
keeps `wp-config.php`, `.env`, uploads and logs where they are, and lets you
scan without running FleetRune on the server.

This page shows what is copied, and how to do it for one site. For a list of sites, one command
copies and scans them all: [sites on many servers](scan-many-sites.md#sites-on-many-servers).

For [core checksums](core-checksums.md), use a copy that includes the listed core files.
The scripts here leave most of them out, so the comparison would report missing files.

You need `rsync` on both sides and
[snapshot-rsync.sh](../../examples/snapshot-rsync.sh), one of the
[example scripts](../start/install.md#get-the-example-scripts). Where the server has only
SFTP, use [snapshot-sftp.sh](../../examples/snapshot-sftp.sh) with the same two
arguments; [Sites on shared hosting](shared-hosting.md) shows how.

<!-- docs-check: skip (real server) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/snapshots"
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

## Plugin and theme activation

Save a list when you make the copy. The files alone cannot
tell which plugins or themes WordPress uses. The scanner reads the saved
list and never runs WP-CLI or reads the database.

Use a separate, trusted login that can run WP-CLI. Keep the restricted
copy key as it is. Use `--skip-plugins --skip-themes` on both commands
so regular plugins and themes do not run during the export. This also
avoids errors or extra output from them that can spoil the JSON.
WP-CLI still loads WordPress and can run site code, including must-use
plugins. Use a read-only copy and read-only database access where possible.
Skip this step on an untrusted site.
For multisite, choose the site with `--url` on both commands.

<!-- docs-check: skip (your SSH login, WP-CLI and local copy) -->
```sh
set -e
umask 077
cd "$HOME/fleetrune"
mkdir -p lists
ssh example.com 'wp plugin list --format=json --skip-plugins --skip-themes --path=/var/www/example.com' > lists/plugins.json
ssh example.com 'wp theme list --format=json --skip-plugins --skip-themes --path=/var/www/example.com' > lists/themes.json
jq -s '{plugins: .[0], themes: .[1]}' lists/plugins.json lists/themes.json > lists/shop.json
fleetrune scan snapshots/example.com --wp-cli=lists/shop.json --advisories=data/wordfence.json
```

For just one list, pass `--wp-cli=lists/plugins.json` or
`--wp-cli=lists/themes.json` directly. Keep each site's list private and
separate. Refresh it with the copy. If the export fails, stop the job or
leave the option out. FleetRune cannot check which site it came from.

The inventory keeps the file name without its directories. Use a name
you can share. The scan measures age from the file's modification time.
Copy with `cp -p` or `rsync -t` to keep it. The scan compares whole
seconds. A list from the same second is current. If the report says
“after the scan”, check both clocks. Even one second ahead counts.
A report can say
“activation list from 2026-12-07 (8 days old, over the age limit).
All names matched.” If it says “2 names did not match a plugin or theme”,
check the site and slug spelling. Only stderr lists the unmatched names,
up to five. A list older than seven days at the scan is marked stale.
Use `--max-wp-cli-age=2d` on `scan` or `scan-all` for a two-day limit.
A rematch keeps the age at the scan.

Try a [made-up list](../../testdata/wp-cli.json) in a source checkout.

<!-- docs-check: exit 1 (one must-use plugin has no version) -->
```sh
fleetrune scan testdata/sites/standard --wp-cli=testdata/wp-cli.json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
```

The work list marks `acme-premium` inactive. Check the site before you
delete it. If you need the plugin, update it. An inactive plugin can
still have files that someone can reach directly. Its severity and
`--fail-on` result stay the same. See the [input rules](../reference/cli/scan.md#wp-cli-lists)
and [fleet filters](../reference/cli/fleet.md#activation).

## A moved content directory

Without `--content-dir`, the rsync script stops if the copy lacks the
[usual content directory](../reference/layouts.md) for that core. It leaves
the earlier copy in place. Neither the script nor the scanner reads
`wp-config.php`. If `WP_CONTENT_DIR` points to `app`, give `--content-dir=app`
to both the script and the scan. Use the path relative to the site root.
Give it even if an old `wp-content` folder is still there.

For a list, put the option before the source in
[hosting.txt](scan-many-sites.md#sites-on-many-servers). The script passes it
to both steps.

<!-- docs-check: skip (hosting.txt entry) -->
```text
shop rsync --content-dir=app reader@example.com:./
```

## A key that can only read

For scheduled copies, [collect with a restricted key](collect.md). The guide shows how to
make the key, print the line for each server and check that the server refuses writes, a
parent listing, a shell command, forwarding to `127.0.0.1:22` and a terminal.
For a different port or a jump host, give `--port=N` or `--ssh-config=FILE`
with `--identity=KEY` on the copy. This login runs without an SSH agent.
Set `FLEETRUNE_RSYNC` to use a [particular rsync program](collect.md#prepare-the-machine).

| Login | Source for the copying script |
| --- | --- |
| Your usual SSH login | `deploy@example.com:/srv/shop/` |
| `rrsync -ro '/srv/shop'` with `--identity=/keys/read` | `reader@example.com:./` |
| SFTP in a jail with the site mounted at `/site` | `shop-copy:/site` |

A stolen key can read every file the login can read in the allowed directory. That can
include passwords and uploads. Links can give access outside it too. On shared hosting without a server restriction, the key
has all the rights of the account. Keep a passphrase and run the copy by hand.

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
those folders hold passwords, whatever capital letters the name has; they are left out, and the
script names them. Same for Bedrock
(`web/wp`, `web/app`), and `--core-dir` / `--content-dir` work like the scanner's flags.

The script lists the folders first and compares the copy with that list. If something is missing
or cannot be read, it fails, and the earlier snapshot stays as it was. Otherwise the new copy takes
the place of the old one: keep no files of your own in it.

**What the scan skips on the site, it also skips in the copy.** A symbolic link, a pipe, or a name
that FleetRune does not accept gets a stand-in without content: a link that leads nowhere, an empty
pipe, an empty file in place of a folder, or an empty entry called `unsafe name 1`. So the copy gives the same report as the site, with
the same number of skipped entries, and a comparison with the day before shows no change when the site
has none. Do not delete the stand-ins.

**Names with other capital letters are not copied, and the scripts name them.** WordPress opens
`style.css`, `mu-plugins` and the other files and folders in the table by exactly these names. Whether it
finds `Style.css` or `MU-Plugins` depends on the server: not on most of them (Linux), but on one that
takes capital and small letters for the same (Windows, macOS). The scanner does as the disk does, and the
scripts cannot see which kind of server it is:

```sh
demo=$(mktemp -d)
cp -R testdata/sites/standard "$demo/site"
mkdir "$demo/site/wp-content/themes/bakery"
touch "$demo/site/wp-content/themes/bakery/Style.css"
```

```console
$ examples/snapshot-rsync.sh "$demo/site/" "$demo/copy"
[...]
snapshot-rsync.sh: note: these are not in this copy, because their names have other capital letters than the ones that WordPress looks for:
    wp-content/themes/bakery/Style.css (not style.css)
```

The scan of the copy does not mention such a theme. If the site uses it, rename the file on the server to
the name in brackets and copy again. Plugin files that end in `.PHP` are not named: WordPress takes only
`.php` for a plugin, on every server.

After copying, the script lists on stderr any symbolic link in the top two
levels of the snapshot (`find -maxdepth 2 -type l`). A symlinked
`wp-content` or `web/app` (some deploy tools do this) arrives as a link, and
FleetRune does not follow links, so everything behind it would be missing
from the scan:

```sh
cp -R testdata/sites/bedrock "$demo/shop"
mv "$demo/shop/web/app" "$demo/shared"
ln -s "$demo/shared" "$demo/shop/web/app"
```

```console
$ examples/snapshot-rsync.sh "$demo/shop/" "$demo/shop-copy"
[...]
snapshot-rsync.sh: warning: the snapshot has symbolic links near the top;
  fleetrune does not follow them, so what is behind them is not scanned:
    web/app
  Copy the target directory instead (or use --content-dir), then rescan.
```

**Over SFTP, only what the server shows can be copied.** Your account needs the right to read and to
enter each folder (`r` and `x`, such as mode 755). A folder that it may read but not enter looks empty
over SFTP. `snapshot-sftp.sh` notices that, makes no copy and names the folder. It also stops at a
name with a line end in it, and at one that is too long for the disk of your computer (the most is usually
255 characters). Three things it cannot notice:

- A server can leave names out of a list without saying so, because it may not look at one file or
  folder, or because its disk had an error. The copy is then without them. `rsync` reports that, so use
  `snapshot-rsync.sh` where you can.
- A server that follows symbolic links itself shows them as files and folders. The copy then has what
  the scan of the site would skip.
- The site can change while it is copied. A file that has another length than in the list is copied
  again; other changes are seen by the next run.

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
