---
title: "Sites on shared hosting"
description: "For freelancers and small agencies: check client sites on ordinary web hosting from your own computer, over SSH, SFTP or from a backup."
weight: 45
---

# Sites on shared hosting

This guide is for one person, or a small agency, who looks after a handful of
WordPress sites on ordinary web hosting. You do not need a server of your own,
root access or anything installed at the host.

FleetRune runs on your computer. You copy a few files from each site, the ones
that say which versions are installed, and scan the copies. In the end one
command checks every site and tells you what needs an update.

You need:

- a Mac or Linux computer with [both programs installed](../start/install.md).
  On Windows use WSL and follow the Linux steps;
- the [vulnerability data](vulnerability-data.md), saved as
  `~/fleetrune/advisories.json`. The key for it is free;
- the hosting account's SSH or SFTP login, or a backup of the site.

## Find out what your host allows

Look for "SSH", "SFTP" or "Terminal" in the control panel or the host's help
pages. Some hosts have it only in larger plans, or switched off until you turn
it on.

| Your host gives you | Use |
| --- | --- |
| SSH, and `rsync` works | `snapshot-rsync.sh`, the fastest |
| SFTP, or SSH without `rsync` | `snapshot-sftp.sh` |
| only a control panel, or FTP | [a backup](#only-a-control-panel) |

If you do not know, try `rsync` first and change to `sftp` if it fails. Plain
FTP sends your password unencrypted: use a backup instead.

## Get the scripts

Three small scripts do the copying. They are not in the release archives:

<!-- docs-check: skip (downloads from GitHub) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts"
cd "$HOME/fleetrune/scripts"
curl -fL --remote-name-all https://raw.githubusercontent.com/fleetrune/fleetrune/main/examples/{check-sites,snapshot-rsync,snapshot-sftp}.sh
chmod +x ./*.sh
```

They are short, so read them before you run them:
[check-sites.sh](../../examples/check-sites.sh),
[snapshot-rsync.sh](../../examples/snapshot-rsync.sh) and
[snapshot-sftp.sh](../../examples/snapshot-sftp.sh).

## Set up the login once

Give each hosting account a short name in the file `~/.ssh/config`. Here it is
`bakery`. The server, port and user name are in the control panel; the port is
often not 22.

```text
Host bakery
  HostName server12.example.net
  Port 2222
  User bakeryfi
  IdentityFile ~/.ssh/hosting
```

A key saves you from typing passwords. Make one, with a passphrase, and add the
content of `hosting.pub` under "SSH keys" in the control panel:

<!-- docs-check: skip (asks for a passphrase) -->
```sh
ssh-keygen -t ed25519 -f ~/.ssh/hosting
```

Before every check, `ssh-add ~/.ssh/hosting` asks for the passphrase once and
remembers it until you log out. Without a key the scripts ask for the password, several
times for each site.

Then connect once by hand:

<!-- docs-check: skip (real hosting account) -->
```sh
sftp bakery
```

The first time, it shows the server's fingerprint. Compare it with the one your
host publishes, or ask them. Then type `ls` to look around, `cd` to enter a
folder and `exit` to leave. You are looking for the folder that contains
`wp-includes` and `wp-content`. It is usually `public_html`, and for a second
site in the same account often `public_html/second-site.example` or
`domains/second-site.example/public_html`.

## Check one site

<!-- docs-check: skip (real hosting account) -->
```sh
cd "$HOME/fleetrune"
scripts/snapshot-rsync.sh bakery:public_html/ snapshots/bakery.example
fleetrune scan snapshots/bakery.example --label=bakery.example --advisories=advisories.json
```

If `rsync` does not work, write `scripts/snapshot-sftp.sh` instead. The rest is
the same. The report lists the site's WordPress version, plugins, themes and
possible known vulnerabilities, with the version that fixes each one.
[Read a report](../start/read-a-report.md) explains every part.

The scripts copy `version.php`, the PHP files directly in each plugin's folder
and the `style.css` of each theme. They do not copy `wp-config.php`, the database,
uploads or backups.

A hosting account often has more sites in folders of the first one, such as
`public_html/blog`. They are separate WordPress sites with their own plugins,
and the copy does not include them. The scripts name the ones directly under the
folder you gave; add each to the list below. Old copies count too: a forgotten
test site can be attacked like any other. Delete the ones nobody uses.

## Check all your sites

Write the list `~/fleetrune/hosting.txt`, one site per line: a label, how to
copy, and where from.

```text
# LABEL             HOW     FROM
bakery.example      rsync   bakery:public_html
shop.example        rsync   bakery:domains/shop.example/public_html
florist.example     sftp    florist:public_html
```

From now on this is the whole check:

<!-- docs-check: skip (real hosting accounts) -->
```sh
"$HOME/fleetrune/scripts/check-sites.sh"
```

To see what it does before you have a login, try it with the sample sites from
a clone of the repository. The last site does not exist:

```sh
demo="$HOME/fleetrune-hosting-demo"
mkdir -p -m 700 "$demo"
cp testdata/advisories/sample-advisories.json "$demo/advisories.json"
printf '%s\n' 'bakery.example rsync testdata/sites/standard' 'shop.example rsync testdata/sites/bedrock' 'old.example rsync testdata/sites/moved-away' > "$demo/hosting.txt"
```

<!-- docs-check: exit 4 (one site cannot be copied on purpose) -->
```console
$ examples/check-sites.sh "$demo"
[...]
old.example: COPY FAILED
[...]
bakery.example: partial, WordPress 6.7.1, 9 plugins, 3 themes, 6 possible known vulnerabilities -> bakery.example.json
shop.example: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> shop.example.json
[...]
old.example: not scanned (see the error above)

Wrote 2 inventories to the output directory; 1 site was not scanned or not written.
[...]
```

Read the line "not scanned" as "unknown", not as "fine". The script never scans
an old copy in place of one it could not fetch.

**To see which findings attackers are known to use**, save the [list of known exploited
vulnerabilities](known-exploited.md) next to the vulnerability data. It needs no key:

<!-- docs-check: skip (needs network) -->
```sh
fleetrune-advisories fetch --source=cisa-kev --out-dir="$HOME/fleetrune"
```

`check-sites.sh` uses the file `~/fleetrune/cisa-kev.json` when it exists, and the findings
that are on the list come first. Deal with those today.

The results are in `~/fleetrune/inventories`, in a folder for each day. To list
only the serious findings of today, from all sites:

<!-- docs-check: skip (needs your own results) -->
```sh
fleetrune fleet findings "$HOME/fleetrune/inventories/$(date +%F)" --min-severity=high
```

## Only a control panel

Make a backup of the files in the control panel or with a backup plugin, and
download it. Then take out only what the scan needs:
[Can I scan a zip file or a backup?](../faq.md#can-i-scan-a-zip-file-or-a-backup)
has the command. Scan the folder as above, and delete the backup from your
computer when you are done: it can contain passwords and customer data.

This is fine for a site or two each month. For more, ask the host about SFTP.

## A routine that works for one person

**Once a week**

1. [Fetch new vulnerability data](vulnerability-data.md#fetch-the-dataset), and the list of
   known exploited vulnerabilities if you use it.
2. Run `check-sites.sh`.
3. Look at the findings that are known to be exploited, then at critical and high ones.

**When there is a finding**

1. Take a backup.
2. Update the plugin, theme or WordPress in the site's admin, and look at the
   site afterwards: front page, contact form, checkout.
3. Run the check again. The finding is gone when the copy shows the new version.

If no fixed version exists, remove or replace the plugin, or ask its maker when
the fix is due. A deactivated plugin still has its files on the server, so
delete the ones you do not use. [Findings without a
fix](../reference/matching.md#findings-without-a-fix) has more.

One finding appears on every site: CVE-2017-14990, medium, in WordPress itself.
The data lists it for all versions with no fix, so no update removes it. Read its
page once, decide what it means for your sites, and then [accept
it](accept-findings.md) with a reason and an end date, in the file
`~/fleetrune/accepted.json`. `check-sites.sh` uses that file when it exists. The
finding stays in the report, in a section of its own, and new findings are easier to
notice.

**When you read about a vulnerable plugin**, you do not need to connect to
anything: [search the results you already have](find-affected-sites.md).

**Once a month**, the same results make a
[maintenance report for the client](client-report.md).

## Send the results to FleetRune Cloud

Optional, and **not publicly available yet**: FleetRune Cloud is a hosted service, for
now only for people who have been given access. It needs a third program,
[`fleetrune-upload`](upload-to-cloud.md), which sends the results you already have.

1. Add your clients, the sites and a token in the service:
   [step by step](upload-to-cloud.md#1-set-up-fleetrune-cloud).
2. Once, make the list that says which result belongs to which site. The labels are
   those of `hosting.txt`. With the sample sites from above:

   ```console
   $ fleetrune-upload "$demo/inventories/$(date +%F)" --sites-template > "$demo/upload-list.txt"
   $ grep -v '^#' "$demo/upload-list.txt"
   bakery.example.json	SITE-ID	bakery.example
   shop.example.json	SITE-ID	shop.example
   ```

   Replace each `SITE-ID`. A site that could not be copied that day is missing: add
   its line by hand. For your own sites the list is `~/fleetrune/upload-list.txt`.
3. After each check, look at what would be sent. Nothing leaves your computer before
   you add `--send`:

   <!-- docs-check: skip (needs your own results and the service) -->
   ```sh
   fleetrune-upload "$HOME/fleetrune/inventories/$(date +%F)" --url=https://cloud.example.com \
     --sites="$HOME/fleetrune/upload-list.txt" --token-file="$HOME/.config/fleetrune/cloud-token"
   ```

If you have an `accepted.json` or a `cisa-kev.json`, the service refuses the results for now
([why](upload-to-cloud.md#reports-that-the-service-does-not-take-yet)). Scan the copies once
more without them and give `fleetrune-upload` that folder instead. This does not connect to your hosts:

<!-- docs-check: skip (needs your own copies) -->
```sh
mkdir -p -m 700 "$HOME/fleetrune/for-cloud"
fleetrune scan-all --out="$HOME/fleetrune/for-cloud/$(date +%F)" \
  --sites-file="$HOME/fleetrune/scan-list.txt" --advisories="$HOME/fleetrune/advisories.json"
```

## What this does not cover

Cheap hosting leaves work to you that managed WordPress hosting often includes.
FleetRune tells you which known vulnerabilities your versions may have. Today it
does not:

- install updates or test them;
- make backups. Check what your host keeps, for how long, and that you can
  restore it;
- notice that a site is down, has been broken into or has changed files;
- check the server. PHP versions and server software are the host's job, and the
  PHP version is usually a setting in your control panel.

No findings means that nothing installed matched the vulnerability data on that
day. It does not prove that a site is secure.

## Keep the copies private

- The results list the exact plugins and versions of your clients' sites. Keep
  `~/fleetrune` out of shared folders, and use disk encryption (FileVault on a
  Mac).
- Ask the client before you start, for example in the maintenance agreement.
- An SSH or SFTP login can usually also change the site. The scripts only read,
  but the key can do more: protect it with a passphrase.
- The Wordfence key belongs to your account. It stays on your computer and
  is never needed at the host.

## If it does not work

| You see | Try |
| --- | --- |
| `Permission denied` | The user name, port or key. Connect with `sftp bakery` until that works |
| `rsync: command not found`, or a message about the protocol | The host has no `rsync` for you: write `sftp` in the list |
| `cannot connect, or no WordPress in` | The lines above it say which. If you can connect, the path is wrong: it must be the folder that contains `wp-includes` |
| `no supported WordPress layout found` after `rsync` | The path is wrong, as above |
| A plugin is missing, and the scan says `partial` | It is a symbolic link or cannot be read: [troubleshooting](../troubleshooting.md) |

`snapshot-sftp.sh` supports the standard WordPress layout only. For Bedrock use
`rsync`.

`check-sites.sh` does not check [Composer packages](check-composer-packages.md). Most sites on
shared hosting have no `composer.lock`, and the copies do not include it. For a site that
has one, copy with `snapshot-rsync.sh --composer` and scan that copy by itself with
`--include-composer` and the dataset for packages.

## Next

- [Scan a snapshot](scan-a-snapshot.md): exactly what is copied, and how that was
  tested.
- [Compare two dates](scan-many-sites.md#compare-two-dates): only what is new
  since last week.
- [Run it on a server](run-on-a-server.md): when you move to a VPS of your own.
