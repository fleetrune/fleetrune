---
title: "Schedule nightly scans"
description: "Fetch the dataset and scan every site each night with a systemd timer or cron."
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

<!-- docs-check: skip (installs system files; needs root and a Linux host) -->
```sh
sudo useradd --system --home-dir /var/lib/fleetrune --create-home --shell /usr/sbin/nologin fleetrune
sudo usermod -aG www-data fleetrune          # or whichever group can read your sites
sudo install -m 0755 bin/fleetrune bin/fleetrune-advisories /usr/local/bin/
sudo install -d -m 0750 -g fleetrune /etc/fleetrune   # the fleetrune user reads sites.txt here
sudo install -m 0600 /dev/null /etc/fleetrune/wordfence.env
sudoedit /etc/fleetrune/wordfence.env       # WORDFENCE_API_KEY=...
sudoedit /etc/fleetrune/sites.txt           # LABEL DIR, one site per line
sudo install -m 0644 examples/systemd/fleetrune-*.service examples/systemd/fleetrune-scan.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fleetrune-scan.timer
sudo systemctl start fleetrune-scan.service  # run once now
journalctl -u fleetrune-fetch -u fleetrune-scan --since today
```

The scan unit treats exit code 1 (some scan partial) as success
(`SuccessExitStatus=1`); 4 (a site could not be scanned) and 5 (a
`--fail-on` hit, if you add it) make the unit fail, which is what monitoring
should see. Old inventory directories are not deleted automatically; keep as
many months as your contracts require.

## With cron

No sandboxing; the key file is sourced only for the fetch line:

<!-- docs-check: skip (crontab entries) -->
```text
# /etc/cron.d/fleetrune
0 3 * * *  fleetrune  sh -c '. /etc/fleetrune/wordfence.env && export WORDFENCE_API_KEY && exec /usr/local/bin/fleetrune-advisories fetch --source=wordfence --out=/var/lib/fleetrune/advisories.json --timeout=15m'
30 3 * * * fleetrune  mkdir -p -m 700 /var/lib/fleetrune/inventories && /usr/local/bin/fleetrune scan-all --out=/var/lib/fleetrune/inventories/$(date +\%F) --advisories=/var/lib/fleetrune/advisories.json --sites-file=/etc/fleetrune/sites.txt
```

The key file must be readable by the `fleetrune` user (`chown root:fleetrune`,
mode 0640), and so must the directory, as created above. `%` must be written `\%` in a crontab.

## Next

- [`fleetrune fleet`](../reference/cli/fleet.md): questions across the saved inventories.
- [Uninstall](../start/upgrade.md#uninstalling): removing the jobs, the key and the data.
