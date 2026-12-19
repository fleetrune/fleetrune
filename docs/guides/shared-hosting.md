---
title: "Sites on shared hosting"
description: "For freelancers and small agencies: check client sites on ordinary web hosting from your own computer, over SSH, SFTP or from a backup."
weight: 40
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
- the [vulnerability data](vulnerability-data.md) in the folder `~/fleetrune/data`. The key
  for it is free;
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

Small scripts do the copying. They are not in the release archives. Download them once
into `~/fleetrune/scripts`:
[get the example scripts](../start/install.md#get-the-example-scripts).

## Set up the login once

Give each hosting account a short name in the file `~/.ssh/config`. Here it is
`bakery`. The server, port and user name are in the control panel; the port is
often not 22.

<!-- docs-check: skip (SSH configuration) -->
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

This is for a check that you start yourself. A check that runs at night without you cannot use
this key, because nobody types the passphrase. It needs
[a second key that can only read](scan-a-snapshot.md#a-key-that-can-only-read). Without [server restrictions](collect.md#older-servers-and-sftp-only-hosts)
a second key still has all the rights of the account. Then run the check by hand [once a week](#a-routine-that-works-for-one-person).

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
fleetrune scan snapshots/bakery.example --label=bakery.example --advisories=data/wordfence.json
```

If `rsync` does not work, write `scripts/snapshot-sftp.sh` instead. The rest is
the same. The report lists the site's WordPress version, plugins, themes and
possible known vulnerabilities, with the version that fixes each one.
[Read a report](../start/read-a-report.md) explains every part.

The scripts copy `version.php`, the PHP files directly in each plugin's folder
and the `style.css` of each theme. They do not copy `wp-config.php`, the database,
uploads or backups. When something they need cannot be read, they fail instead of leaving it out.
When they leave out a file because of capital letters in its name, such as `Style.css`, they
[say so](scan-a-snapshot.md#what-is-copied).

A hosting account often has more sites in folders of the first one, such as
`public_html/blog`. They are separate WordPress sites with their own plugins,
and the copy does not include them. The scripts name the ones directly under the
folder you gave; add each to the list below. Old copies count too: a forgotten
test site can be attacked like any other. Delete the ones nobody uses.

## Check all your sites

Write the list `~/fleetrune/hosting.txt`, one site per line: a label, how to
copy, and where from. A label has only the letters a to z, digits, `.`, `_` and `-`. `Shop` and
`shop` count as the same label.

<!-- docs-check: skip (hosting.txt entries) -->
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
a clone of the repository. Use `jq` to give only the made-up data today's date.
The last site does not exist.

```sh
demo="$HOME/fleetrune-hosting-demo"
mkdir -p -m 700 "$demo" "$demo/data"
jq '.fetched_at = (now | todate) | .feed_updated_at = .fetched_at' testdata/advisories/sample-advisories.json > "$demo/data/wordfence.json"
printf '%s\n' 'bakery.example rsync testdata/sites/standard' 'shop.example rsync testdata/sites/bedrock' 'old.example rsync testdata/sites/moved-away' > "$demo/hosting.txt"
```

<!-- docs-check: exit 4 (one site cannot be copied on purpose) -->
```console
$ examples/check-sites.sh "$demo"
[...]
old.example: COPY FAILED
[...]
bakery.example: partial, WordPress 6.7.1, 9 plugins, 3 themes, 5 possible known vulnerabilities -> bakery.example.json
shop.example: complete, WordPress 6.6.2, 6 plugins, 1 theme, 1 possible known vulnerability -> shop.example.json
[...]
old.example: not scanned (see the error above)

Wrote 2 inventories to the output directory; 1 site was not scanned or not written.
[...]
```

Read the line "not scanned" as "unknown", not as "fine". The script never scans
an old copy in place of one it could not fetch.

If you fetched the data with `--source=all`, as the guide says, the folder also has the
list of vulnerabilities that attackers are [known to use](known-exploited.md). The script
uses it, and those findings come first. Deal with them today.

The results are in `~/fleetrune/inventories`, in a folder for each day. To list
only the serious findings of today, from all sites:

<!-- docs-check: skip (needs your own results) -->
```sh
fleetrune fleet findings "$HOME/fleetrune/inventories/$(date +%F)" --min-severity=high,exploited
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

1. [Fetch new vulnerability data](vulnerability-data.md#fetch-the-data).
2. Run `nightly.sh` from the same folder as `check-sites.sh`. It checks all sites and
   prints only what is [new since the last time](scan-many-sites.md#see-what-is-new) and
   high, critical or known to be exploited. The first time it prints all of them. It
   also says when something [could not be checked](schedule.md#when-less-is-checked) that was
   checked before. No output means that neither happened.

**When there is a finding**

1. Take a backup.
2. Update the plugin, theme or WordPress in the site's admin, and look at the
   site afterwards: front page, contact form, checkout.
3. Run the check again. The finding is gone when the copy shows the new version.

If no fixed version exists, remove or replace the plugin, or ask its maker when
the fix is due. A deactivated plugin still has its files on the server, so
delete the ones you do not use. [Findings without a
fix](../reference/matching.md#findings-without-a-fix) has more.

### The finding that every site has

One finding appears on every site: CVE-2017-14990, medium, in WordPress itself. The data lists it for
all versions with no fix, so no update removes it. Read its page once (the link is in the report). Then
you can [accept it](accept-findings.md): it stays in the report, in a section of its own, and
new findings are easier to notice.

This writes the entry into `accepted.json`, where `check-sites.sh` looks for it. It takes the
advisory from your results of today, so run the check first. You need `jq`. The entry is written to
`accepted.new` first, and becomes `accepted.json` only when it is valid. Say where your results are:

<!-- docs-check: skip (your own results) -->
```sh
dir="$HOME/fleetrune"
```

Or try it with the sample sites from above:

<!-- docs-check: exit 4 (one site cannot be copied on purpose) -->
```sh
dir="$demo" && jq '.fetched_at = (now | todate) | .feed_updated_at = .fetched_at' testdata/advisories/sample-no-fix.json > "$dir/data/wordfence.json" && examples/check-sites.sh "$dir"
```

```sh
jq -n '{format: "fleetrune-accepted", version: "1.0", accepted: ([inputs.findings[]?
  | select(.cve == "CVE-2017-14990")
  | {advisory_id, component_type, slug,
     reason: "It concerns every WordPress site, and the data lists no fix.",
     expires: (now + 364 * 86400 | strftime("%Y-%m-%d"))}] | unique
  | if . == [] then error("no result of today has CVE-2017-14990") else . end)}' \
  "$dir/inventories/$(date +%F)"/*.json > "$dir/accepted.new" &&
  fleetrune validate "$dir/accepted.new" &&
  ln "$dir/accepted.new" "$dir/accepted.json" && rm "$dir/accepted.new"
```

```console
$ fleetrune validate "$dir/accepted.json"
accepted.json: valid accepted vulnerabilities file (1 entry: 1 current)
```

The reason is true for every site; change it if you have a
better one, because clients can read it in reports. After a year the finding counts again, and you look
whether there is a fix by then. If you already have an `accepted.json`, the command says that it exists
and does not change it: add the entry to your file [by hand](accept-findings.md#write-the-file).

**When you read about a vulnerable plugin**, you do not need to connect to
anything: [search the results you already have](find-affected-sites.md).

**Once a month**, the same results make a
[maintenance report for the client](client-report.md).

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
  but the key can do more: protect it with a passphrase. A key without one must be
  [restricted to reading](scan-a-snapshot.md#a-key-that-can-only-read) on the server.
- The Wordfence key belongs to your account. It stays on your computer and
  is never needed at the host.

## If it does not work

| You see | Try |
| --- | --- |
| `Permission denied` | The user name, port or key. Connect with `sftp bakery` until that works |
| `rsync: command not found`, or a message about the protocol | The host has no `rsync` for you: write `sftp` in the list |
| `cannot connect` | The line above it says why |
| `cannot open the folder`, or `cannot list 'wp-includes'` | The path is wrong: it must be the folder that contains `wp-includes` |
| `no wp-includes/version.php in` | The path is wrong, as above |
| `sending to read-only server is not allowed`, or a path that `rrsync` does not find | The key is [restricted](scan-a-snapshot.md#a-key-that-can-only-read): the path starts at the allowed directory |
| `cannot list` with the name of another folder, or `not everything could be copied` | Your login cannot read a file or folder there, or the connection broke. The lines above it say which. The site is not scanned until this is solved |
| `because their names have other capital letters` | Look whether the site uses that theme or plugin. If it does, rename the file or folder on the server to the name in brackets: [why](scan-a-snapshot.md#what-is-copied) |
| `characters long` | A name on the server is too long for the disk of your computer. No plugin or theme needs such a name: look at what it is, and rename or delete it |
| A plugin is missing, and the scan says `partial` | It is a symbolic link, or its name has characters that FleetRune does not accept: [troubleshooting](../troubleshooting.md) |

`snapshot-sftp.sh` supports the standard WordPress layout only. For Bedrock use
`rsync`.

A site with a `composer.lock` next to `wp-content` also gets its
[Composer packages](check-composer-packages.md) checked, if you fetched the data for them
(`--source=all` does). Most sites on shared hosting have none, and their reports say so.

## Next

- [Scan a snapshot](scan-a-snapshot.md): exactly what is copied.
- [Schedule it](schedule.md), and get a mail only when something is new.
- [Export data](export-data.md) to a spreadsheet.
- [Run it on a server](run-on-a-server.md): when you move to a VPS of your own.
