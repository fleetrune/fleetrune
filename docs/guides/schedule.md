---
title: "Schedule nightly scans"
description: "Fetch the dataset and scan every site each night with a systemd timer or cron, read the results and get an alert."
weight: 70
---

# Schedule nightly scans

Every night: fetch a fresh dataset, scan the listed sites, keep the inventories
in a dated directory. Pick systemd if you can: it makes sure that the scan has
no network and writes only to its own directory. Cron does not.

## With systemd

Three systemd units in [examples/systemd/](../../examples/systemd/) run the
whole job with independent enforcement:

| Unit | Does | Enforced by systemd |
| --- | --- | --- |
| `fleetrune-fetch.service` | Fetches the dataset to `/var/lib/fleetrune/advisories.json` | Only unit with network and the API key (`EnvironmentFile`, root-only); writes only `/var/lib/fleetrune` |
| `fleetrune-scan.service` | Runs `fleetrune scan-all --sites-file=/etc/fleetrune/sites.txt` into `/var/lib/fleetrune/inventories/YYYY-MM-DD/` | `PrivateNetwork=yes`, `ProtectSystem=strict`, writable only `/var/lib/fleetrune`, no capabilities, memory and task limits |
| `fleetrune-scan.timer` | Starts the scan nightly at 03:30 (+ up to 30 min random delay); the scan pulls in the fetch first | |

Install the fetch unit, and the key, only on a machine you control. On a
client's server install just the scan unit and its timer: the scan unit asks
for the fetch unit with `Wants=`, which systemd ignores when it is not
installed. Then send `advisories.json` there from your own machine, for
example every night before the scan. `/var/lib/fleetrune` belongs to the
`fleetrune` user, so copy to your own account first and let root install it:

<!-- docs-check: skip (real server) -->
```sh
scp "$HOME/fleetrune/advisories.json" deploy@web1.example.com:advisories.json
ssh deploy@web1.example.com 'sudo install -o fleetrune -g fleetrune -m 0600 advisories.json /var/lib/fleetrune/advisories.json'
```

All three pass `systemd-analyze verify` (systemd 257, Debian 13 container);
they have not been run on a production host.

### Install the units

Install the programs in `/usr/local/bin` first ([install](../start/install.md)):
both of them on your own machine, only `fleetrune` on a client's server. The unit
files are not in the release archives. Run the commands from a clone, or download
[fleetrune-scan.service](../../examples/systemd/fleetrune-scan.service),
[fleetrune-scan.timer](../../examples/systemd/fleetrune-scan.timer) and
[fleetrune-fetch.service](../../examples/systemd/fleetrune-fetch.service), and
change the paths in the last `install` line. On a client's server leave out the
two `wordfence.env` lines and the fetch unit.

<!-- docs-check: skip (installs system files; needs root and a Linux host) -->
```sh
sudo useradd --system --home-dir /var/lib/fleetrune --create-home --shell /usr/sbin/nologin fleetrune
sudo usermod -aG www-data fleetrune          # or whichever group can read your sites
sudo install -d -m 0750 -g fleetrune /etc/fleetrune   # the fleetrune user reads sites.txt here
sudo install -m 0600 /dev/null /etc/fleetrune/wordfence.env
sudoedit /etc/fleetrune/wordfence.env       # WORDFENCE_API_KEY=...
sudoedit /etc/fleetrune/sites.txt           # LABEL DIR, one site per line
sudo install -m 0644 examples/systemd/fleetrune-*.service examples/systemd/fleetrune-scan.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

### Before you enable it

Two settings in `fleetrune-scan.service` depend on your server:

- **The group.** The unit has `SupplementaryGroups=www-data`. If your sites
  belong to another group, set that one. If the server has no group `www-data`
  (`getent group www-data` prints nothing), the unit does not start.
- **Sites under `/home`.** The unit has `ProtectHome=yes`, which hides `/home`.
  Sites there are reported as not scanned.

Do not edit the unit file. Run `sudo systemctl edit fleetrune-scan.service`,
which opens an override file, and add only the lines you need:

```ini
[Service]
# The empty line removes www-data from the list.
SupplementaryGroups=
SupplementaryGroups=nginx
# An empty /home with only these directories in it, read-only.
ProtectHome=tmpfs
BindReadOnlyPaths=/home/example/public_html
BindReadOnlyPaths=/home/shop/public_html
```

`ProtectHome=tmpfs` with one `BindReadOnlyPaths=` line per site is the tightest
setting that works: the scan sees those directories and nothing else in `/home`.
A listed directory that does not exist stops the unit from starting. With many
sites, `ProtectHome=read-only` is shorter. It shows all of `/home` to the scan,
limited only by file permissions, and the `fleetrune` user must then be able to
enter every directory on the way to a site.

Then run it once, read the log, and enable the timer when every site was scanned:

<!-- docs-check: skip (needs root and systemd) -->
```sh
sudo systemctl start fleetrune-scan.service
sudo journalctl -u fleetrune-fetch -u fleetrune-scan --since today
sudo systemctl enable --now fleetrune-scan.timer
```

The override and the alert below have not been run on a real systemd. In a
container, a scan as the `fleetrune` user worked with an empty `/home` and one
site mounted read-only in it, which is what these two settings set up.

### Composer packages and known exploited vulnerabilities

The fetch unit gets the Wordfence dataset only. To fetch every source in the same step, for
[Composer packages](check-composer-packages.md) and for
[known exploited vulnerabilities](known-exploited.md), add this with `sudo systemctl edit
fleetrune-fetch.service`. The empty `ExecStart=` removes the original commands:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/fleetrune-advisories fetch --source=all --out-dir=/var/lib/fleetrune --timeout=15m
```

And this with `sudo systemctl edit fleetrune-scan.service`:

```ini
[Service]
ExecStart=
ExecStart=/bin/sh -c 'exec /usr/local/bin/fleetrune scan-all --include-composer --out=/var/lib/fleetrune/inventories/$$(date +%%F) --advisories=/var/lib/fleetrune/wordfence.json --advisories=/var/lib/fleetrune/osv-packagist.json --exploited=/var/lib/fleetrune/cisa-kev.json --sites-file=/etc/fleetrune/sites.txt'
```

When one source cannot be fetched, the unit fails, the other files are still renewed, and
the scan goes on with the old file. After 7 days every report calls that file stale. These
two overrides have not been run on a real systemd.

Old inventory directories are not deleted automatically; keep as many months as
your contracts require.

## With cron

No sandboxing; the key file is sourced only for the fetch line:

<!-- docs-check: skip (crontab entries) -->
```text
# /etc/cron.d/fleetrune
0 3 * * *  fleetrune  sh -c '. /etc/fleetrune/wordfence.env && export WORDFENCE_API_KEY && exec /usr/local/bin/fleetrune-advisories fetch --source=wordfence --out=/var/lib/fleetrune/advisories.json --timeout=15m'
30 3 * * * fleetrune  mkdir -p -m 700 /var/lib/fleetrune/inventories && /usr/local/bin/fleetrune scan-all --out=/var/lib/fleetrune/inventories/$(date +\%F) --advisories=/var/lib/fleetrune/advisories.json --sites-file=/etc/fleetrune/sites.txt
```

For Composer packages and known exploited vulnerabilities, use `--source=all
--out-dir=/var/lib/fleetrune` in the first line, and the options of the scan unit
[above](#composer-packages-and-known-exploited-vulnerabilities) in the second.

The key file must be readable by the `fleetrune` user (`chown root:fleetrune`,
mode 0640), and so must the directory, as created above. `%` must be written `\%` in a crontab.

## Read the results

The inventories are private to the `fleetrune` user. Read them as that user:

<!-- docs-check: skip (needs sudo and the scheduled scans) -->
```sh
sudo ls /var/lib/fleetrune/inventories
sudo -u fleetrune /usr/local/bin/fleetrune fleet summary "/var/lib/fleetrune/inventories/$(date +%F)"
sudo -u fleetrune /usr/local/bin/fleetrune fleet findings "/var/lib/fleetrune/inventories/$(date +%F)" --min-severity=high
```

Look at the `DATA` column of the summary. It is the age of the advisory data,
and `stale` means older than 7 days: the fetch, or your copy to this server, has
stopped working.

### Bring results back from client servers

Collect the day's inventories on your own machine, in one directory per server.
Two servers can then use the same label:

<!-- docs-check: skip (real servers) -->
```sh
day=$(date +%F)
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/collected" "$HOME/fleetrune/collected/$day"
for server in web1.example.com web2.example.com; do
  rsync -rt --rsync-path='sudo -n -u fleetrune rsync' \
    "deploy@$server:/var/lib/fleetrune/inventories/$day/" "$HOME/fleetrune/collected/$day/$server" ||
    echo "$server: NO RESULTS FOR $day" >&2
done
fleetrune fleet summary "$HOME/fleetrune/collected/$day"/*
```

`rsync` must be installed on the servers, and `deploy` must be allowed to run it
as `fleetrune` without a password. The loop was tested with local directories in
place of the servers. If you do not need a scan on the server itself,
[snapshots](scan-many-sites.md#sites-on-many-servers) are simpler: everything
then happens on your machine.

## Get an alert

Let the scan fail, and have the failure sent to you. The exit code of `scan-all`
decides:

| Exit code | Meaning | The systemd unit |
| --- | --- | --- |
| 0 | every site scanned completely | succeeds |
| 1 | some scan was partial | succeeds (`SuccessExitStatus=1`) |
| 2 | wrong options, or a dataset, the exploited list or the accepted file is missing or invalid | fails |
| 4 | a site could not be scanned, or its inventory not written | fails |
| 5 | a finding that `--fail-on` counts | fails |

Neither the unit nor the cron line has `--fail-on`, so findings alone do not make
them fail. With `--fail-on=high` they fail every night until the last high or
critical finding is gone or [accepted](accept-findings.md): add
`--accepted=/etc/fleetrune/accepted.json`, a file the scanning user can read and the
sites cannot write. To hear only about what is new, compare the last two
dates instead: [new findings only](scan-many-sites.md#compare-two-dates).

Old advisory data does not change the exit code. Alert on the fetch too.

### With systemd

Create `/etc/systemd/system/fleetrune-alert@.service`. It needs a working `mail`
command; replace it with whatever your monitoring uses. The log it sends names
sites and what is vulnerable there.

```ini
[Unit]
Description=FleetRune: report that %i failed

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'journalctl -u %i -n 100 --no-pager | mail -s "%i failed on %H" admin@example.com'
```

Add this with `sudo systemctl edit`, once for `fleetrune-scan.service` and once
for `fleetrune-fetch.service`:

```ini
[Unit]
OnFailure=fleetrune-alert@%n.service
```

To fail on findings, also add this to the override of the scan unit. The empty
`ExecStart=` removes the original command:

```ini
[Service]
ExecStart=
ExecStart=/bin/sh -c 'exec /usr/local/bin/fleetrune scan-all --fail-on=high --out=/var/lib/fleetrune/inventories/$$(date +%%F) --advisories=/var/lib/fleetrune/advisories.json --sites-file=/etc/fleetrune/sites.txt'
```

Send yourself a test: `sudo systemctl start fleetrune-alert@fleetrune-scan.service`.

### With cron

Cron looks at output, not at exit codes. It mails what a job prints to `MAILTO`,
if the machine can send mail. The two lines above print every night, so
`MAILTO=admin@example.com` above them gives you a mail every night. For a mail
only when something needs attention, save this as
`/usr/local/bin/fleetrune-nightly` (mode 0755) and call it from the second line
in place of `/usr/local/bin/fleetrune scan-all ...`:

<!-- docs-check: skip (uses the scheduled setup in /var/lib/fleetrune) -->
```sh
#!/bin/sh
out=$(/usr/local/bin/fleetrune scan-all --fail-on=high \
  --out="/var/lib/fleetrune/inventories/$(date +%F)" \
  --advisories=/var/lib/fleetrune/advisories.json \
  --sites-file=/etc/fleetrune/sites.txt 2>&1)
code=$?
[ "$code" -le 1 ] || printf 'fleetrune scan-all: exit code %s\n%s\n' "$code" "$out"
exit "$code"
```

The fetch prints a line every night too. This version of its crontab line prints
only when the fetch fails:

<!-- docs-check: skip (crontab entry) -->
```text
0 3 * * *  fleetrune  sh -c '. /etc/fleetrune/wordfence.env && export WORDFENCE_API_KEY && out=$(/usr/local/bin/fleetrune-advisories fetch --source=wordfence --out=/var/lib/fleetrune/advisories.json --timeout=15m 2>&1) || echo "fetch failed: $out"'
```

The script and this line were run in a shell in a container, the fetch with a
stand-in program, but not by a cron daemon.

## Next

- [`fleetrune fleet`](../reference/cli/fleet.md): questions across the saved inventories.
- [Compare two dates](scan-many-sites.md#compare-two-dates) for the whole fleet.
- [Uninstall](../start/upgrade.md#uninstalling): removing the jobs, the key and the data.
