---
title: "Collect with a restricted key"
description: "Copy sites over SSH, check what each login can do and run the same list every night with cron or systemd."
weight: 125
---

# Collect with a restricted key

Give the machine that makes the copies its own SSH key. Give it one login per site.
For 30 sites on five servers, make one key, arrange 30 logins and put 30 lines in
`hosting.txt`. A server with six sites needs six logins. The [copying scripts](scan-a-snapshot.md)
run outside FleetRune. The scanner opens local directories and needs neither SSH nor the key.

**The key can read more than the script copies.** Anyone with it can ask for every file the
account can read under that directory, including `wp-config.php`, uploads, backups and any
second site there. A link can give access outside the directory too. Where possible,
expose a read-only export with just
[the files needed](scan-a-snapshot.md#what-is-copied). Keep keys, copies and reports on
an encrypted disk, out of shared folders and repositories.

## Prepare the machine

[Build FleetRune](../start/install.md#build-from-source) from `v0.5.0`.
Use [setup-collector.sh](../../examples/setup-collector.sh) from the same checkout.
Use Bash, OpenSSH and a current, patched
`rsync` on the copying machine. For `--from` with IPv6, a network or a list of addresses,
you need Python 3 there too. A single IPv4 address works without it.

Use a patched **OpenSSH 8.5 or later** client for all the SSH protections below.
The minimum supported client is 8.0. Versions 8.0 to 8.4 work with the settings
they know. `SecurityKeyProvider` needs 8.2 and `KnownHostsCommand` needs 8.5.
The scripts put `-oIgnoreUnknown=knownhostscommand,securitykeyprovider` first.
As `ssh_config(5)` explains, it only covers unknown options that come after it.
The dedicated config file cannot set any of these three options on any version.

On a Mac the system `rsync` can be `openrsync`. It can send options that the
server's `rrsync` refuses. Install rsync 3.x with Homebrew and point both
`verify` and `snapshot-rsync.sh` at it:

<!-- docs-check: skip (installs software on a Mac) -->
```sh
brew install rsync
export FLEETRUNE_RSYNC="$(brew --prefix rsync)/bin/rsync"
"$FLEETRUNE_RSYNC" --version
```

Give the program path alone, without options. Put the same absolute path in
the crontab on a line of its own, for example `FLEETRUNE_RSYNC=/opt/homebrew/bin/rsync`.
Without `FLEETRUNE_RSYNC` the scripts use the first `rsync` on `PATH`.

Pick **one** setup below. Keep the shell open for the rest of the steps. Replace the
example names, ports, addresses and directories with your own.

### By hand or with cron on macOS or Linux

As the dedicated user who will run the job, make a private folder. Keep
[collector.inc](../../examples/collector.inc) beside the scripts.

<!-- docs-check: skip (installs scripts in the job account) -->
```sh
umask 077
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts" "$HOME/fleetrune/data"
base="$HOME/fleetrune"
scripts="$base/scripts"
cp examples/fetch-data.sh examples/setup-collector.sh examples/collector.inc examples/snapshot-rsync.sh examples/snapshot-sftp.sh examples/check-sites.sh examples/nightly.sh "$scripts/"
chmod 700 "$scripts"/*.sh
```

[Fetch the data](vulnerability-data.md) into `$base/data` or copy it there from a separate
fetch job. You need `wordfence.json`. With `osv-packagist.json` the scripts also copy
`composer.lock` and check the packages. Add `cisa-kev.json` for known exploitation.
For [available updates](find-updates.md), fetch `releases.json` separately
with `--source=releases --timeout=30m`. Keep the API key out of the scan job.

### With two accounts on Linux

For systemd, install `fleetrune` in `/usr/local/bin`. As administrator on a new machine,
make two users. Only the collector needs network access. The scan user joins its group
for the duration of the service. The two links give the scan the same data and the list
of fresh copies. These commands use Linux with `useradd` and systemd.

<!-- docs-check: skip (Linux administration as root) -->
```sh
c=/var/lib/fleetrune-collect
s=/var/lib/fleetrune-scan
sudo useradd --system --user-group --home-dir "$c" --shell /usr/sbin/nologin fleetrune-collect
sudo useradd --system --user-group --home-dir "$s" --shell /usr/sbin/nologin fleetrune-scan
sudo install -d -m 0750 -g fleetrune-collect "$c" "$c/data"
sudo install -d -m 0700 -o fleetrune-collect -g fleetrune-collect "$c/.ssh"
sudo install -d -m 0750 -o fleetrune-collect -g fleetrune-collect "$c/snapshots"
sudo install -m 0600 -o fleetrune-collect -g fleetrune-collect /dev/null "$c/hosting.txt"
sudo install -d -m 0750 -g fleetrune-scan "$s"
sudo install -d -m 0700 -o fleetrune-scan -g fleetrune-scan "$s/run"
sudo ln -s "$c/data" "$s/run/data"
sudo ln -s "$c/snapshots/.sites.txt" "$s/run/sites.txt"
sudo install -d -m 0755 /usr/local/lib/fleetrune
sudo install -m 0755 examples/setup-collector.sh examples/snapshot-rsync.sh examples/snapshot-sftp.sh examples/check-sites.sh examples/nightly.sh /usr/local/lib/fleetrune/
sudo install -m 0644 examples/collector.inc /usr/local/lib/fleetrune/
sudo install -m 0644 examples/systemd/fleetrune-collect.service examples/systemd/fleetrune-snapshot.service examples/systemd/fleetrune-snapshot.timer /etc/systemd/system/
```

[Fetch the data](vulnerability-data.md) separately. After each fetch, install the files
before collection starts. Only `wordfence.json` is required. The example
includes `releases.json` from the [separate release fetch](schedule.md#fetch-releases-once-a-day).

<!-- docs-check: skip (Linux accounts and a separate fetch) -->
```sh
sudo install -m 0640 -g fleetrune-collect "$HOME/fleetrune/data/wordfence.json" "$HOME/fleetrune/data/osv-packagist.json" "$HOME/fleetrune/data/cisa-kev.json" "$HOME/fleetrune/data/releases.json" "$c/data/"
```

Open a shell as the collector. Set the two variables in that shell.

<!-- docs-check: skip (Linux system account) -->
```sh
sudo -H -u fleetrune-collect /bin/sh
```

<!-- docs-check: skip (inside the collector shell) -->
```sh
cd "$HOME"
umask 077
base="$HOME"
scripts=/usr/local/lib/fleetrune
```

## Make the key

As the collector, once per machine, for either setup. If `$HOME` contains a space,
use a private directory with no spaces in the full path for the key and any SSH
config. For example, have the administrator give your account `/var/lib/collector-keys`
with mode 0700 and use `key=/var/lib/collector-keys/read` below. Quoting the path
alone does not work because rsync splits the SSH command into words.

<!-- docs-check: skip (makes a private key) -->
```sh
mkdir -p -m 700 "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
key="$HOME/.ssh/read"
"$scripts/setup-collector.sh" keygen "$key"
```

This makes an Ed25519 key without a passphrase. It refuses to replace either file.
Keep the private key mode 0600. A stolen copy works at once. Both `verify` and copies
with `--identity` unset `SSH_AUTH_SOCK` before starting SSH. This also keeps the
agent out of the jump login. Neither login can ask for a passphrase. Never put
one in a job or forward the agent.

## Restrict the login on the server

Ask the administrator for each site's real directory and an account with read and directory
search rights there and no write access. For rsync it needs a working shell for the forced
command and OpenSSH with `restrict`. Keep the home, shell startup files, SSH settings, site
root and its parents out of the site's control. Check for links on the way, links out of
the tree, hard links and other mounts inside it.

`rrsync -ro` checks the command and paths. It does not put the account in a jail.
If the server accepts `-L` or `-k`, someone with the key can ask rsync to follow
links a compromised site plants, even to files outside the site. The copying
script does not ask for that. Limit what the account can read with filesystem
permissions, a jail or a separate export the site cannot change.

On **each server** have the administrator check the installed, patched rsync package:

<!-- docs-check: skip (on the server) -->
```sh
command -v rsync
command -v rrsync
```

Many packages of rsync 3.2.3 and later install `/usr/bin/rrsync`. Packaging varies.
Older distributions may ship only a script under `/usr/share/doc/rsync/scripts/`,
sometimes compressed. Have the administrator unpack it if needed, copy it to a
root-owned directory and make it executable. For an uncompressed, maintained copy:

<!-- docs-check: skip (server administrator, package-specific path) -->
```sh
sudo install -m 0755 /usr/share/doc/rsync/scripts/rrsync /usr/local/bin/rrsync
```

Keep a copied script patched when the package changes. If the host cannot provide
`rrsync`, use [the SFTP steps](#older-servers-and-sftp-only-hosts) for that site.

On the **collector**, print one line per site. Give one Ed25519 public key,
with a Unix or Windows line ending. Use the server's executable path.
Omit `--rrsync` for `/usr/bin/rrsync`. The SSH port belongs to the connection,
so `authorize` needs no port and makes no connection.

<!-- docs-check: skip (uses your public key) -->
```sh
"$scripts/setup-collector.sh" authorize "$key.pub" /srv/shop '/srv/my site'
"$scripts/setup-collector.sh" authorize --rrsync=/usr/local/bin/rrsync --from=192.0.2.7,2001:db8:1::/64 "$key.pub" /srv/news
```

Use `--from` only for fixed sources. Give the addresses the **server sees**, often the
outgoing address of a router or the jump host. Separate IPv4 and IPv6 addresses or CIDR
networks with commas. No spaces, hostnames, wildcards, brackets or empty entries.
Use a network address with its host bits zero, such as `192.0.2.0/24`. Every address
in the network qualifies. A prefix of zero allows the whole address family.

The last line looks like this, with the whole public key in place of `AAAA...`:

<!-- docs-check: skip (requires a public key and server paths) -->
```text
from="192.0.2.7,2001:db8:1::/64",restrict,command="/usr/local/bin/rrsync -ro '/srv/news'" ssh-ed25519 AAAA...
```

Have the administrator install each complete line in the corresponding login's
`~/.ssh/authorized_keys` (directory mode 0700, file 0600). Remove any unrestricted entry
for this key. Never send the private file. Two lines for the same key on one account
do not let the client choose the site. `restrict` disables forwarding, a terminal and
user rc files. The forced command starts read-only rsync at the named directory.

Site paths start with `/` and use letters a to z in either case, digits, dots, underscores,
hyphens and spaces inside names. No trailing slash, empty part, `.` or `..`. The script
checks all paths before printing anything. Key, SSH config and executable paths use the
same characters without spaces.

## Set up SSH

Get verified host keys from the administrator over a separate trusted channel, including
the key of any jump host. As the collector, put the lines in `~/.ssh/known_hosts`.
For port 22 use the real host name. For port 2222 use `[example.com]:2222`.
Check that the entries are there:

<!-- docs-check: skip (your verified host keys) -->
```sh
ssh-keygen -F example.org
ssh-keygen -F '[example.com]:2222'
```

With `--identity`, the copy and `verify` ignore your usual SSH config and `RSYNC_RSH`.
Use `--port=2222` for a different port. Give a decimal number from 1 to 65535 without
leading zeros. Without it SSH uses the port in the dedicated file, otherwise 22.
Old lines without the login options still use your usual settings.

For IPv6 use an alias such as `Host news` with `HostName 2001:db8::7` in the
file below. Use `reader@news` for `verify` and `reader@news:./` for the copy.
The scripts refuse literal addresses with colons in `USER@HOST`. Some rsync
clients split even `reader@[::1]:./` at the first colon.

### A jump host or an alias

Skip this step for direct logins. For a jump host make a separate key. Have its
administrator allow that public key only to forward to the site's SSH port, with no
shell, agent, remote forwarding or other destinations. The site key stays on the collector.

<!-- docs-check: skip (makes a separate jump key and config) -->
```sh
"$scripts/setup-collector.sh" keygen "$HOME/.ssh/jump"
cfg="$HOME/.ssh/collector.conf"
cat > "$cfg" <<'CONFIG'
Host gateway
    HostName example.org
    User relay
    IdentityFile ~/.ssh/jump
    IdentitiesOnly yes
    PreferredAuthentications publickey
    BatchMode yes
    StrictHostKeyChecking yes
    ConnectTimeout 20
    ForwardAgent no

Host news
    HostName example.com
    Port 2222
    ProxyJump gateway
    UserKnownHostsFile ~/.ssh/collector_hosts
CONFIG
chmod 600 "$cfg"
```

Put the verified `[example.com]:2222` line in `~/.ssh/collector_hosts` too. The gateway
uses the ordinary `known_hosts`. For a direct alias, leave out `ProxyJump` and the
gateway setup. Use `--ssh-config="$cfg"` on every connection to the alias.

**Trust this file like a script.** Keep it and both host key files outside copies and
writable only by the collector or administrator. Keep `hosting.txt` private too. It chooses
the file and the destination. Use simple `Host` sections.

Before calling `ssh -G` the scripts check every section, including the jump.
Even `ssh -G` can run a program in a `Match exec` rule. A `Match command` rule can
choose a different key for the copy. No `Match`, `Include`, command hooks, providers,
agent sockets or connection sharing settings are allowed, even with quoted keywords.
These are all the settings you can give:

- `Host`, `HostName` (a name or address), `Port`, `User`, `ProxyJump` (one alias),
  `UserKnownHostsFile`, `HostKeyAlias`, `ConnectTimeout`, `ServerAliveInterval` and
  `ServerAliveCountMax`. Use plain names without quotes or substitutions for
  `HostName`, `User` and `ProxyJump`.
- `IdentityFile` for the jump, and the five login settings in the gateway example
  with those values only (`IdentitiesOnly yes`, `PreferredAuthentications publickey`,
  `BatchMode yes`, `StrictHostKeyChecking yes` and `ForwardAgent no`).

Check which settings apply to each login:

- OpenSSH reads command-line options first. For most options the first value wins.
  The scripts force public key authentication, `IdentitiesOnly yes`, batch mode, strict
  host key checks and a 20-second connection timeout. They disable agent, X11 and port
  forwarding, local commands and connection sharing. `ControlMaster no` alone can still
  use somebody else's connection. The scripts also set `ControlPath none`,
  `PKCS11Provider none`, `KnownHostsCommand none` and `SecurityKeyProvider internal`.
- `IdentityFile` **adds** entries. Leave it out for the site, also under `Host *`.
  The scripts check the destination with `ssh -G` before connecting and refuse
  extra identities or certificates.
- The jump runs its own SSH process with its own settings. Give each `ProxyJump`
  alias a `Host` line of its own, spelled exactly the same way, with the jump
  key's `IdentityFile`: without one SSH offers your default keys to the gateway.
  In that section and every section with `IdentityFile`, set both
  `IdentitiesOnly yes` and `BatchMode yes`. Settings in another section do not count. Leave `ForwardAgent`
  out or set it to `no`. Check which server and host key file each alias selects.

## Check the restriction

Run `verify` for each rsync login. Use the same user, port and config as for the copy.
For Bedrock add `--core-dir=web/wp`. For another layout give the directory above
`wp-includes`, relative to the restricted root.

<!-- docs-check: skip (configured servers) -->
```sh
"$scripts/setup-collector.sh" verify --port=2222 "$key" shop@example.com
"$scripts/setup-collector.sh" verify --port=2222 --core-dir=web/wp "$key" blog@example.com
"$scripts/setup-collector.sh" verify --ssh-config="$cfg" "$key" reader@news
```

1. Copy `wp-includes/version.php` to a private temporary directory and check that bytes arrived.
2. Ask rsync to receive an empty file with `--dry-run`. Even a login that allows uploads gets no file.
3. Ask rsync to list `../`.
4. Ask SSH to run `true`.
5. Ask SSH to forward a connection to `127.0.0.1:22` on the server.
6. Ask SSH for a terminal with `true`.

Steps 2 to 4 need explicit refusals from Perl or Python `rrsync`. The last two
need SSH to report `administratively prohibited` and a failed terminal request.
Even on a custom SSH port, the forwarding test asks for port 22. A closed port
proves nothing. Each check has 30 seconds. Exit 0 means all six passed. An
unexpected success, an unfamiliar reply, a broken connection or a timeout gives 1.
Wrong arguments give 2. [If a check fails](../troubleshooting.md#the-collection-key).

**Use the printed `restrict` line unchanged.** A pass shows it works for these
requests. It cannot prove every restriction on a hand-edited line. The forwarding
probe uses only `-W 127.0.0.1:22`. A `permitopen` rule could allow other destinations.
The checks do not test remote forwarding, agent forwarding or user rc files.
They cannot prove which directory is served. Another site can also have a `version.php`.

## Older servers and SFTP-only hosts

For a site without `rrsync`, ask for a separate account and a read-only SFTP jail.
Only the standard layout works. For example, in the server's `sshd_config`:

<!-- docs-check: skip (server SSH configuration) -->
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
outside it. Give the administrator the following line. The Match block supplies the
forced command. Have the administrator check with `sshd -t` before reloading it.

<!-- docs-check: skip (uses your public key) -->
```sh
printf 'restrict %s\n' "$(cat "$key.pub")"
```

SFTP uses the collector's ordinary `~/.ssh/config`. Add this section before any defaults.
Use the real host, port and key path. Install the verified host key as above.

<!-- docs-check: skip (client SSH configuration) -->
```text
Host shop-copy
    HostName example.org
    User sitecopy
    IdentityFile ~/.ssh/read
    IdentitiesOnly yes
    PreferredAuthentications publickey
    StrictHostKeyChecking yes
    ForwardAgent no
    ControlMaster no
    ControlPath none
    ConnectTimeout 20
```

Test the alias. Check with the administrator that the account sees only the jail at
`/`, can read the version file, refuses writes and allows no shell. `verify` checks
rsync only.

<!-- docs-check: skip (configured SFTP account) -->
```sh
sftp -b - shop-copy <<'SFTP'
ls /
get /site/wp-includes/version.php /dev/null
SFTP
```

On shared hosting, `internal-sftp -R` alone prevents writes but leaves **everything the
account can read** in reach. Without a forced command or equivalent restriction the key
often has writes and a shell too. Leave that site out of the scheduled list. Use a
separate key with a passphrase and [check by hand](shared-hosting.md).

## Copy the site

Try one copy of each kind. The `./` means the root in the forced command. With
`--identity` only `USER@HOST:./` works. Use a new destination outside any site.

<!-- docs-check: skip (configured servers) -->
```sh
"$scripts/snapshot-rsync.sh" --identity="$key" --port=2222 shop@example.com:./ "$base/snapshots/shop"
"$scripts/snapshot-rsync.sh" --identity="$key" --ssh-config="$cfg" reader@news:./ "$base/snapshots/news"
"$scripts/snapshot-sftp.sh" shop-copy:/site "$base/snapshots/shared"
```

## List all the sites

To [group sites by client](scan-many-sites.md#group-sites-by-client),
put `--client=ID` before the source in `hosting.txt`. It works with
rsync and SFTP. A successful copy passes the name to the scan, also
when `--copy-only` writes the list for a separate scan service.

For [local advisory data](schedule.md#local-advisories), put
`--advisories=/srv/data/local.json` before the source. Repeat for more
files. Use absolute paths on the scanning machine, outside every site.
Use letters, digits, dots, underscores, hyphens and slashes. If a copy
fails, the nightly job uses the files for the rematch too.

For a [saved WP-CLI list](scan-a-snapshot.md#plugin-and-theme-activation),
use a line like `shop rsync --client=north --wp-cli=/srv/lists/shop.json example.com:public_html`.
Give an absolute path **on the scanning machine**, outside every site.
Use letters, digits, dots, underscores, hyphens and slashes. The option
also works with SFTP. Only a successful copy passes the option to the
scan. The restricted copy login cannot run WP-CLI. Keep the export separate.

For a **new list**, keep just the lines you have set up. This writes out the absolute
paths. In an existing [hosting.txt](scan-many-sites.md#sites-on-many-servers) add lines
with an editor. The scripts do not expand variables or quotes in the file.

<!-- docs-check: skip (writes the job's site list) -->
```sh
cat > "$base/hosting.txt" <<SITES
shop rsync --identity=$key --port=2222 shop@example.com:./
blog rsync --identity=$key --port=2222 blog@example.com:./
news rsync --identity=$key --ssh-config=$cfg reader@news:./
shared sftp shop-copy:/site
SITES
```

Use a different label for every site. Add the other servers and logins the same way.
For custom layouts add `--core-dir=wp --content-dir=content` between `rsync` and the
source. Layout options go to both steps. Login options stay with the copy.
Bedrock is detected automatically for the copy and scan.

Both schedules run the same [nightly comparison](schedule.md) at 03:30.
The cron example runs `fetch-data.sh` at 02:00. With systemd, schedule the
separate fetch and install the files as [above](#with-two-accounts-on-linux)
before 03:30. A failed transfer gives a missing result,
even if yesterday's copy is on disk. Other sites are still checked. Read the first
report and check the number of inventories before enabling the schedule. Later runs
are quiet when nothing gets worse. [Exit codes](../reference/exit-codes.md#the-example-scripts)
include 4 for a missing check and 5 for new findings. With
`FAIL_ON_INCOMPLETE=1`, the first gaps and later changes in the set of gaps
give 6 unless 5 or 4 applies.

## With cron

As the dedicated user, run once with the path in [collector.cron](../../examples/collector.cron).
Check that it finds your installed programs. Change the path in both places if needed.

<!-- docs-check: skip (runs the job against your servers) -->
```sh
env -i HOME="$HOME" PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin FLEETRUNE_RSYNC="${FLEETRUNE_RSYNC:-rsync}" "$scripts/nightly.sh" "$base" < /dev/null
fleetrune scan-all --missing --sites-file="$base/hosting.txt" --out="$base/inventories/$(date +%F)"
```

Read `$base/last-run.log` for the copy and scan output. On your own machine,
[set up the key file](schedule.md#with-cron-on-your-own-computer) and test
`"$scripts/fetch-data.sh"` first. Omit the fetch line if another machine
supplies the files. Add the lines from
`collector.cron` with `crontab -e`. Check [mail delivery](schedule.md#with-cron-on-your-own-computer).
A sleeping Mac can miss the job. Both steps run as the same user. Cron gives the
scanner no operating system barrier against reading the key or using the network.
The scanner code does neither.

## With systemd

Leave the collector shell with `exit`. As administrator, start the **scan** service.
It starts the collector first. Use the same command for a manual run later.

<!-- docs-check: skip (Linux systemd and configured servers) -->
```sh
sudo systemctl daemon-reload
sudo systemctl start fleetrune-snapshot.service
sudo journalctl -u fleetrune-collect -u fleetrune-snapshot --since today
sudo -u fleetrune-scan /usr/local/bin/fleetrune scan-all --missing --sites-file=/var/lib/fleetrune-scan/run/scan-list.txt --out="/var/lib/fleetrune-scan/run/inventories/$(date +%F)"
```

| File | What it does |
| --- | --- |
| [fleetrune-collect.service](../../examples/systemd/fleetrune-collect.service) | Runs `check-sites.sh --copy-only` as `fleetrune-collect`. Writes only under `snapshots`. Gives the scan group read access to the copies and the finished list |
| [fleetrune-snapshot.service](../../examples/systemd/fleetrune-snapshot.service) | Requires that list. Runs `nightly.sh` as `fleetrune-scan` without network or access to the key. Writes in `/var/lib/fleetrune-scan/run` |
| [fleetrune-snapshot.timer](../../examples/systemd/fleetrune-snapshot.timer) | Starts the scan job at 03:30 local time. Catches up after downtime |

Both services protect kernel settings, modules and control groups. Each limits
system calls to `@system-service`, memory to 512 MiB and tasks to 64.
A nonzero nightly code makes the service show as failed, also for new findings.
Check the journal for both services. A bad list or a failed service before the list
is ready stops the scan. Previous inventories may still be there. Check `collected_at`.
For a single failed site, look in the collector's journal for the transfer error.
The list carries [copy warnings](schedule.md#copy-warnings) as comments. The
scan job gets the site label and the kinds of warning. Folder names stay in
the collector's journal.

After checking the first run, enable the timer and monitor both services:

<!-- docs-check: skip (Linux systemd) -->
```sh
sudo systemctl enable --now fleetrune-snapshot.timer
sudo systemctl list-timers fleetrune-snapshot.timer
```

These units have not been run on a live server. The
[ordinary scan timer](schedule.md#with-systemd-on-a-server) is for local sites.

## If you lose the key

Remove its entry on **every** server, end open sessions and check the login logs. Change
any passwords, salts and other keys the login could read. Replace a lost jump key too.
Make a new key and verify each site again. A source address limit helps only outside
the allowed addresses.
