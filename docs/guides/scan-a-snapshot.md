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

## A key that can only read

An ordinary SSH key can also change the site. The scripts only read, but whoever has the key can do
more. Let the server restrict it.

A check that runs [every night without you](schedule.md) needs a key of its own without a
passphrase: nobody is there to type one, and cron does not see your `ssh-agent`. Never leave an
unrestricted key without a passphrase.

1. Make the key. Use it for nothing else:

   <!-- docs-check: skip (writes to ~/.ssh) -->
   ```sh
   ssh-keygen -t ed25519 -N '' -f ~/.ssh/fleetrune_readonly
   ```

2. Add one line to `~/.ssh/authorized_keys` on the server, in the account that can read the site. It
   is the content of `fleetrune_readonly.pub` with the restriction in front of it. For
   `snapshot-rsync.sh`:

   ```text
   restrict,command="/usr/bin/rrsync -ro /var/www/example.com" ssh-ed25519 AAAA...
   ```

   For `snapshot-sftp.sh`:

   ```text
   restrict,command="internal-sftp -R" ssh-ed25519 AAAA...
   ```

   `rrsync` comes with `rsync`; `command -v rrsync` prints its path. Where it is missing, use the SFTP
   line. Such a key works with only one of the two scripts.
3. Give the key a name of its own in `~/.ssh/config`. Without `IdentitiesOnly`, SSH can offer another
   key from your `ssh-agent` first, and then nothing is restricted:

   ```text
   Host web1-readonly
     HostName web1.example.com
     User deploy
     IdentityFile ~/.ssh/fleetrune_readonly
     IdentitiesOnly yes
     ConnectTimeout 20
   ```

4. Use that name as the host. With `rrsync` the path starts at the directory in the restriction; with
   SFTP it stays as it was:

   | Restriction | In `hosting.txt` | As the first argument of the script |
   | --- | --- | --- |
   | `rrsync -ro /var/www/example.com` | `web1-readonly:/` | `web1-readonly:/` |
   | `rrsync -ro /var/www`, for several sites | `web1-readonly:/example.com` | `web1-readonly:/example.com/` |
   | `internal-sftp -R` | `web1-readonly:/var/www/example.com` | `web1-readonly:/var/www/example.com/` |

5. Check that it cannot write. Both commands must fail, the first with
   `sending to read-only server is not allowed`, the second with `Permission denied`:

   <!-- docs-check: skip (real server) -->
   ```sh
   # With rrsync
   rsync ~/.ssh/fleetrune_readonly.pub web1-readonly:/fleetrune-test
   # With internal-sftp
   echo 'mkdir fleetrune-test' | sftp -b - web1-readonly
   ```

**What a stolen key can do.** It cannot change files or run commands, but it can read more than the
scripts copy: everything in the allowed directory, and with SFTP everything that the account can read.
That includes `wp-config.php` with the database password, uploads and backups. So:

- allow the smallest directory that holds the sites;
- keep the key only on the computer that runs the check, on an encrypted disk, not in a shared folder or
  a repository;
- if that computer has a fixed address, add it: `from="203.0.113.7",restrict,command=...`;
- if the key may have been copied, delete its line from `authorized_keys` and change the passwords and
  keys in `wp-config.php`.

**If your host allows neither**, because you cannot edit `authorized_keys` or the test in step 5 writes a
file, do not make a key without a passphrase. Use your ordinary key with its passphrase and run
[nightly.sh](schedule.md) by hand, for example once a week: `ssh-add` asks for the passphrase once, and
the output is what the mail would say.

How this was tested: `snapshot-sftp.sh` against an OpenSSH 10.3 server with the SFTP line, and
`snapshot-rsync.sh`, with rsync 3.5 and with the rsync of macOS, against the `rrsync` of rsync 3.5 without
SSH in between. Your host can differ, so do step 5.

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

```text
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

```text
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
