---
title: "Collect with a restricted key"
description: "Let one machine copy a site over SSH, check what the server refuses and schedule a scan of the copy."
weight: 125
---

# Collect with a restricted key

Give each machine that makes copies its own SSH key. On each server, let that key read one
site per login. The [copying script](scan-a-snapshot.md) runs `rsync` over SSH. The scanner
opens a local directory and needs neither the network nor the key.

**The key can read more than the script copies.** Anyone with it can ask for every file the
account can read under that directory, including `wp-config.php`, uploads, backups and any
second site there. Where possible, expose a read-only export with just
[the files needed](scan-a-snapshot.md#what-is-copied). Keep the key and the copies on an
encrypted disk, out of shared folders and repositories.

These examples are in development. Run them from a checkout that has
[setup-collector.sh](../../examples/setup-collector.sh). Keep
[collector.inc](../../examples/collector.inc) beside the scripts. Use a current, patched
`rsync` on both machines and OpenSSH with support for `restrict` on the server.

## Make the key

On the machine that makes the copies, as the user that will run the job, once:

<!-- docs-check: skip (makes a private key) -->
```sh
mkdir -p -m 700 "$HOME/.ssh"
key="$HOME/.ssh/fleetrune_readonly"
examples/setup-collector.sh keygen "$key"
```

This runs `ssh-keygen -t ed25519` without a passphrase. It refuses to replace either file.
The key is ready after a restart, and a stolen copy works at once. Keep the directory mode
0700 and the private key mode 0600. A passphrase protects a stolen file. For a job you start
yourself, use these commands **instead of** the last line above, with an agent running:

<!-- docs-check: skip (asks for a passphrase and needs an agent) -->
```sh
ssh-keygen -t ed25519 -C fleetrune-collector -f "$key"
ssh-add "$key"
```

The agent can sign for you until you remove the key or stop the agent. Cron and systemd
normally have no access to it. Never put a passphrase in a job or forward the agent.

## Restrict the login on the server

Ask the administrator to create a login such as `reader` with read and directory search
rights for this site and no write access to it. It needs a working shell for the forced
command. Keep its home, shell startup files, SSH settings, the site root and its parents
out of the site's control. Use the real directory, without links on the way. Check for
links out of it, hard links and other mounts inside it. `rrsync` checks arguments and paths.
It is no substitute for filesystem permissions or a jail on a hostile, changing tree.

On the server, `command -v rrsync` should print `/usr/bin/rrsync`. It ships with rsync 3.2
and later, sometimes in a separate package or examples directory. Have the administrator
install it there or substitute its trusted absolute path in the printed line.
[Without it](#older-servers-and-sftp-only-hosts), use a separate SFTP account.

On your machine, print the line for each site. Leave out `--from=203.0.113.7` unless you
have a fixed address. Replace it with the IPv4 address the server sees.

<!-- docs-check: skip (uses your public key) -->
```sh
examples/setup-collector.sh authorize --from=203.0.113.7 "$key.pub" '/srv/my site' /srv/shop
```

The first line looks like this, with the whole public key in place of `AAAA...`:

```text
from="203.0.113.7",restrict,command="/usr/bin/rrsync -ro '/srv/my site'" ssh-ed25519 AAAA...
```

Put **only that line** in the first login's `~/.ssh/authorized_keys` on the server. Give the
second line to another login or server. Two lines for the same key on one account do not
let the client pick a site. Remove any unrestricted entry for that key. Never send the
private file. Check that the server honours the options. `restrict` disables forwarding,
a terminal and user rc files. The forced command permits only rsync reads under that root.

Site paths start with `/` and use letters a to z in either case, digits, dots, underscores,
hyphens and spaces inside names. No trailing slash, empty part, `.` or `..`. The script
checks all paths before printing anything. Key paths use the same characters without spaces.

## Check the restriction

Install the server's verified host key in `~/.ssh/known_hosts` of the user running the job.
Get it from the administrator over a separate trusted channel. Run this for each login:

<!-- docs-check: skip (needs the configured server) -->
```sh
examples/setup-collector.sh verify "$key" reader@example.com
```

For Bedrock add `--core-dir=web/wp` after `verify`. For another layout give the directory
above `wp-includes`, relative to the restricted root.

1. Copy `wp-includes/version.php` to a private temporary directory and check that bytes arrived.
2. Ask rsync to receive an empty file with `--dry-run`. The server must refuse the write
   request before the transfer. Even a login that allows uploads gets no file.
3. Ask rsync to list `../`. The server must refuse the path.
4. Ask SSH to run `true`. The forced command must refuse it.

Exit 0 means all four checks passed. An unexpected success, an unrecognised refusal or a
broken connection gives 1. Wrong arguments give 2. These checks cover those requests only.
Check the directory in the installed line too. Another site can also have a `version.php`.
[If a check fails](../troubleshooting.md#the-collection-key).

## Copy the site

<!-- docs-check: skip (needs the configured server) -->
```sh
examples/snapshot-rsync.sh --identity="$key" reader@example.com:./ "$HOME/fleetrune/snapshots/shop"
```

Or put the following line in [hosting.txt](scan-many-sites.md#sites-on-many-servers).
Write out the full key path on your machine. Add `--core-dir` and `--content-dir` as usual
if the layout needs them.

```text
shop rsync --identity=/var/lib/fleetrune-collect/.ssh/read reader@example.com:./
```

The `./` means the directory in the forced command. With `--identity` this is the only
source form. Give the real user and host, port 22. Like `verify`, the copy uses
`IdentityFile`, `IdentitiesOnly=yes`, `BatchMode=yes`, `StrictHostKeyChecking=yes` and a
20-second connection timeout. It ignores SSH configuration files and any `RSYNC_RSH` you
set, so an alias, a shared connection or another configured key cannot select another login.
Old lines without the option still use your usual settings.

## With systemd

On a Linux machine you control, use these three files for one site. They save the latest
inventory. The [ordinary scan timer](schedule.md#with-systemd-on-a-server) is for local
sites and stays separate.

| File | What it does |
| --- | --- |
| [fleetrune-snapshot.timer](../../examples/systemd/fleetrune-snapshot.timer) | Starts the scan job at 03:30 plus up to 30 minutes |
| [fleetrune-collect.service](../../examples/systemd/fleetrune-collect.service) | Copies the site as `fleetrune-collect` and lets the scan user read the finished copy |
| [fleetrune-snapshot.service](../../examples/systemd/fleetrune-snapshot.service) | Requires a successful copy first. Runs `scan-all` as `fleetrune-scan` without network or access to the key |

Install `fleetrune` in `/usr/local/bin`. From the checkout, make two system users and their
directories. The scan user gets the collection group only during the scan.

<!-- docs-check: skip (Linux administration as root) -->
```sh
c=/var/lib/fleetrune-collect
s=/var/lib/fleetrune-scan
sudo useradd --system --user-group --home-dir "$c" --shell /usr/sbin/nologin fleetrune-collect
sudo useradd --system --user-group --home-dir "$s" --shell /usr/sbin/nologin fleetrune-scan
sudo install -d -m 0750 -g fleetrune-collect "$c"
sudo install -d -m 0700 -o fleetrune-collect -g fleetrune-collect "$c/.ssh"
sudo install -d -m 0750 -o fleetrune-collect -g fleetrune-collect "$c/snapshots"
sudo install -d -m 0750 -g fleetrune-scan "$s" "$s/data"
sudo install -d -m 0700 -o fleetrune-scan -g fleetrune-scan "$s/inventories"
sudo install -d -m 0755 /usr/local/lib/fleetrune
sudo install -m 0755 examples/snapshot-rsync.sh examples/setup-collector.sh /usr/local/lib/fleetrune/
sudo install -m 0644 examples/collector.inc /usr/local/lib/fleetrune/
sudo install -m 0644 examples/systemd/fleetrune-collect.service examples/systemd/fleetrune-snapshot.service examples/systemd/fleetrune-snapshot.timer /etc/systemd/system/
```

Change `reader@example.com` and the snapshot name in the installed units to suit your site.
Use the steps above as the collection user. For example, on a new machine:

<!-- docs-check: skip (system accounts and a configured server) -->
```sh
setup=/usr/local/lib/fleetrune/setup-collector.sh
sudo -u fleetrune-collect "$setup" keygen "$c/.ssh/read"
sudo -u fleetrune-collect "$setup" authorize "$c/.ssh/read.pub" /srv/shop
```

Install the printed line on the server and the verified host key in `$c/.ssh/known_hosts`.
[Fetch the data](vulnerability-data.md) in a separate job. Renew the file in `$s/data`
after each fetch, with the same permissions as here. Neither unit needs the API key.

<!-- docs-check: skip (system accounts, your data and a configured server) -->
```sh
sudo -u fleetrune-collect "$setup" verify "$c/.ssh/read" reader@example.com
sudo install -m 0640 -g fleetrune-scan "$HOME/fleetrune/data/wordfence.json" "$s/data/"
sudo systemctl daemon-reload
sudo systemctl start fleetrune-snapshot.service
sudo journalctl -u fleetrune-collect -u fleetrune-snapshot --since today
sudo systemctl enable --now fleetrune-snapshot.timer
```

Check the journal before enabling the timer. Monitor both units. A partial scan also makes
the scan unit fail. If collection fails the scan never starts and an older inventory may
still be there. Check `collected_at`. These units have not been run on a live server.

## With cron

Use [collector.cron](../../examples/collector.cron) in a dedicated user's crontab. Install
`nightly.sh`, `check-sites.sh`, `snapshot-rsync.sh` and `collector.inc` together in
`~/fleetrune/scripts`. Use that user's key path in `~/fleetrune/hosting.txt`, put the
data in `~/fleetrune/data` and run `~/fleetrune/scripts/nightly.sh` once by hand.
[Schedule the fetch separately](schedule.md#with-cron-on-your-own-computer).

Cron gives you the [nightly comparison](schedule.md) for all listed sites. Both steps run
as the same account. Cron gives the scanner no operating system barrier against reading
the key or using the network. The scanner code does neither.

## Older servers and SFTP-only hosts

Ask a server administrator for a separate account per site and a read-only SFTP jail.
For example, in `sshd_config`:

```text
Match User sitecopy
    ChrootDirectory /srv/jails/sitecopy
    ForceCommand internal-sftp -R -d /site
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
    AuthenticationMethods publickey
Match all
```

Root must own every part of the jail path and nobody else may write to it. Put only a
read-only mount of the one site at `/srv/jails/sitecopy/site`. Set the account's home to
a directory that exists inside the jail and arrange a root-managed `AuthorizedKeysFile`
outside it. Install the public key with `restrict` and optionally `from="203.0.113.7"`
before it. The Match block supplies the forced command. Have the administrator check the
configuration with `sshd -t` before reloading it.

Use [an SSH alias](shared-hosting.md#set-up-the-login-once) with that account, its
`IdentityFile`, `IdentitiesOnly yes` and `StrictHostKeyChecking yes`. For an alias named
`shop-copy`, write `shop sftp shop-copy:/site` in `hosting.txt`. Only the standard layout
works. The setup script checks rsync only. With the administrator, check that SFTP can
read the version file, sees only the jail at `/`, refuses a write and allows no shell.

On shared hosting, `internal-sftp -R` alone prevents writes but leaves **everything the
account can read** in reach. Without a forced command or equivalent host restriction the
key has the account's full rights, often including writes and a shell. The copy script's
filters place no limit on a stolen key. Keep a passphrase and run the check by hand.

## If you lose the key

Remove its entry on **every** server, end open sessions and check the login logs. Change
any passwords, salts and other keys the login could read. Make a new key and verify each
site again. A source address limit helps only outside the allowed address.
