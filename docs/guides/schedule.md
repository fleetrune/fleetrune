---
title: "Schedule nightly scans"
description: "Fetch the data and check every site each night with cron or a systemd timer, and get a mail only when something is new or could not be checked."
weight: 50
---

# Schedule nightly scans

Every night: fetch new data, check every site on your list, compare the result with the
last one, and send a mail only when something needs you. Two jobs do it:

1. **[fetch-data.sh](../../examples/fetch-data.sh)** gets the [vulnerability data](vulnerability-data.md)
   and the [public releases](find-updates.md). Only Wordfence needs the key.
   The script never reads a site.
2. **[nightly.sh](../../examples/nightly.sh)** runs
   [check-sites.sh](scan-many-sites.md#sites-on-many-servers) and
   [compares](scan-many-sites.md#see-what-is-new) the result with the last one that it
   reported. It needs no API key. For sites on other servers it needs an SSH login.

Run `nightly.sh DIR` with the folder that holds your lists and data.
Without a folder it uses `$HOME/fleetrune`. Try the [first night](../start/first-night.md)
by hand with two local sites. It shows the file names, the first report
and what changes on the second run.

The heading and the `inventories/DATE` folder use local time.
`FLEET CHANGES` labels the scan dates in UTC. Near midnight the dates
can differ by a day.

If a new advisory arrives between nightly runs, use `fleetrune rematch` to
[check the saved inventories](vulnerability-data.md#between-nightly-runs)
with fresh data. It does not read the sites again.

For unattended copies [collect with a restricted key](collect.md). That guide has
[a cron file](../../examples/collector.cron) and [separate systemd jobs](collect.md#with-systemd)
for copying and scanning on your own Linux machine.

`nightly.sh` prints nothing when there is no change or warning to report. Otherwise it prints what to look at, and the exit code says what kind of thing it is:

| Exit code | Meaning |
| --- | --- |
| 0 | nothing new at your level, nothing is checked less than the last time and no warning needs a mail |
| 5 | something is new: a finding that is high, critical or [known to be exploited](known-exploited.md), an older one that attackers are now known to use or that is rated higher now, an [acceptance](accept-findings.md) that ended, a core file difference with `checksums`, or a new update from fresh data with `ALERT_ON=updates` |
| 4 | less was checked than the last time ([below](#when-less-is-checked)), a site on your list could not be copied or scanned, or only copy warnings with `ALERT_COPY_WARNINGS=1` |
| 6 | a gap appeared or went away with `FAIL_ON_INCOMPLETE=1` |
| 3 | stale or wrongly dated vulnerability data, or stale release data with `ALERT_ON=updates`. Check the fetch and the clock on the machine that ran it |
| 2 | the check could not run or could not be compared: a program is missing, or a list, the data, the accepted file or a saved result is missing or invalid. Or the report or log could not be written, or [delivery failed](#without-mail) |

With `FAIL_ON_INCOMPLETE=1`, the script also checks every current inventory
with [`fleet findings --fail-on=incomplete`](../reference/exit-codes.md#incomplete-coverage).
The first run lists every gap. Later runs compare the warnings by site.
If a different plugin has an unknown version, you hear about it even if
the count stayed the same. The warning names the unreadable folder
when the inventory has `reason_detail`, for example `wp-content/themes`.
A change of that path changes the alert. For individual skipped entries
the inventory gives only counts by reason.

If a site with gaps has no new inventory, the report lists it under
“Not checked tonight”. This also covers a site taken off the list.
Only sites with a new inventory can have gaps listed as gone.
The usual comparison still runs. Keep `ALERT_ON` for the findings and
core differences you want. The default is `FAIL_ON_INCOMPLETE=0`.

Use the scripts and scanner from the same checkout. When the data directory
includes the Composer dataset, `check-sites.sh` uses `--include-composer=if-present`.
A refused or broken lockfile still counts. An absent one leaves no gap
and needs at least inventory 1.2. A client ID or known activation state
needs [1.3](../reference/inventory-schema.md#what-13-adds).
A WP-CLI list needs [1.4](../reference/inventory-schema.md#what-14-adds).
Upgrade [inventory readers](../start/upgrade.md#from-05-to-06) to
FleetRune 0.6.0 or later before using these lists.

If the coverage step fails, the report includes a warning and the other
results. The next run uses the last successful list of gaps for this
alert level. The failure alone gives 2.

When several apply, the order is 5, 4, 6, 3, 2. The first run has
nothing to compare with and prints every finding of your level. To choose another level, set
`ALERT_ON`, for example to `critical,exploited`. Each level has its own memory, so the first run
for another level prints every finding again.

The first alert counts one advisory on one component on one site once,
even if several plugin files match. Informational notices count separately,
including those left out by the alert level. The work list gives the version
checked against all open findings when the scan saved one. A finding
below the alert level can call for a later version.

## Client sections

[Tag each site](scan-many-sites.md#group-sites-by-client)
in `sites.txt` or `hosting.txt`. Set `BY_CLIENT=1` to add the current fleet summary
by client to a mail. The default is `0`.

<!-- docs-check: skip (your nightly job and local data) -->
```sh
BY_CLIENT=1 examples/nightly.sh "$HOME/fleetrune"
```

The sections include all levels. The script passes `--sites` with
this run's `scan-list.txt`. A site without a fresh inventory appears
as “not scanned”, even if every copy failed. Sites without
a client ID appear under “No client ID”. The table key and each source's full
attribution appear once at the end. The alert level, the comparison with the
last run and quiet nights stay the same. Keep this mail within your team.
For separate files use [client reports](client-report.md).

## Fetch releases once a day

`--source=all` fetches the three vulnerability files. For
[available releases](find-updates.md), the fetch job runs a second command.
Allow up to 15 minutes per vulnerability source and 30 minutes for releases.

<!-- docs-check: skip (network and API key) -->
```sh
fleetrune-advisories fetch --source=all --out-dir="$HOME/fleetrune/data" --timeout=15m
fleetrune-advisories fetch --source=releases --out-dir="$HOME/fleetrune/data" --timeout=30m
```

- In cron, one line runs both commands at 05:00,
  `0 5 * * * "$HOME/fleetrune/scripts/fetch-data.sh"`.
- On a Mac, [launchd](#with-launchd-on-a-mac) runs the same script at 05:00.
- On Linux, [systemd](#with-systemd-on-a-server) runs both commands in
  `fleetrune-fetch.service` with `--out-dir=/var/lib/fleetrune/data`.
  If the first command fails, systemd skips the second. The script tries
  both and reports each failure.

Check the counts with `fleetrune-advisories inspect "$HOME/fleetrune/data/releases.json"`.
`check-sites.sh` uses that file whenever it exists. Keep the vulnerability
files too. `ALERT_ON=updates` selects only release alerts. For both kinds
of mail, run `nightly.sh` twice in the same folder. It keeps a separate
comparison in `reported/` for each value of `ALERT_ON`.

Only `update_available` from data fresh at scan time counts.
On the first run, any such release triggers a report (exit 5).
Later runs alert when a site and component have a newer release that
was not already reported for that entry. The report lists only sites
behind. A `*` after a site means “new since the previous run” for that component.
The script keeps the last fresh comparison for each site through a
missed night or a night with stale release data.
The same release stays quiet while the site remains behind.
To see the other entries, run `fleetrune fleet updates DIR --all`.
Replace `DIR` with the folder of inventories for that run.
With `ALERT_ON=updates`, a missing release file gives 2. The script uses
`fleet updates --since`. It lists stale sites and their updates separately
with the date and age of the release file. The headline separates
confirmed updates from updates seen only in stale data.
Stale data alone gives 3.
A new update on a site with fresh data still gives 5. Scans have no
update threshold.

## Local advisories

Set `FLEETRUNE_EXTRA_ADVISORIES` to add
[local WordPress files](premium-and-custom-plugins.md#keep-a-local-advisory-file)
after the regular dataset. Give one path per line. Spaces in a path
are allowed. Use absolute paths outside every site. For example, in
the shell that starts the job, set
`export FLEETRUNE_EXTRA_ADVISORIES="$HOME/data/local.json"`.
After a failed copy the job passes those files and any listed for the
site to `rematch`. It checks only the WordPress sources in the last
scan. A missing source stops the comparison for that site.

An old file can trigger an alert even when the regular file is fresh.
For a file with source `local` reviewed monthly, set
`export FLEETRUNE_ADVISORY_AGES=local:30d`. Give one `SOURCE:AGE` per
line. The limits apply to scans and rematches, including site files
listed in `sites.txt`. Other sources keep the seven-day limit.

## Activation in the nightly report

Refresh each [WP-CLI list](scan-a-snapshot.md#plugin-and-theme-activation)
separately. In [sites.txt](scan-many-sites.md#add-a-saved-wp-cli-list) put
`--wp-cli=FILE` after the directory and a tab. For a remote copy, put it
before the source in [hosting.txt](collect.md#list-all-the-sites).
The scripts pass the local file name to the scanner. They never run WP-CLI.
An invalid list stops the run with exit 2. A change of activation alone
does not trigger mail. A rematch keeps the state from the earlier scan.

## Core file alerts

To include [core files](core-checksums.md), add `--core-checksums=DIR` after
a tab on each local site's line in `sites.txt`. Use a copy with the full core.
When any site asks for core checksums, the default `ALERT_ON` becomes
`high,exploited,checksums`. An explicit value still decides what counts.
For core files alone set `ALERT_ON=checksums`. A newly
different or missing listed file gives 5. The first run counts every such file.
A file that still differs does not alert again, even if it changed again.
The inventories keep no file checksums. If the next run cannot find the
right file for a site, the script reports less checked (exit 4).

## Running more than one job

Two levels can have the same time in cron. Only one run works in the folder at a time; the other one
waits for it, at most three hours (`WAIT_MINUTES`), and then ends with a message and exit code 2. Each run copies and
scans all sites again. A run that was killed stops nobody. Do not start `check-sites.sh` by hand for the
same folder while `nightly.sh` runs: it does not wait.

The last report that `nightly.sh` printed is in `last-report.txt`, and the complete output of the
last run in `last-run.log`. Read it after the first run.

### Copy warnings

A copy can succeed and leave something out, such as another WordPress site in a
subfolder. Every report includes any `COPY WARNINGS`, one line per site for up
to 20 sites, then a count of the rest. Look in `last-run.log` for the names.
With [separate services](collect.md#with-systemd) the details are in the collector's journal.

By default a warning alone sends no mail. Set `ALERT_COPY_WARNINGS=1` to get
a mail every night it happens (exit 4 on an otherwise quiet night). A failed
copy always gives `NOT CHECKED`. No setting hides it.

When a report includes findings, keep the advisory links and the full
[attribution](vulnerability-data.md#licence-and-attribution) with them, also in a webhook.

### When a copy fails

`nightly.sh` checks the last inventory of that site against
tonight's advisory data. It never opens the old copy. The mail says
which copy the findings concern.

<!-- docs-check: skip (example of a failed copy in the nightly mail) -->
```text
COVERAGE: Not checked tonight:
  shop: copy failed, rematched copy of 2026-12-13

[...]

shop: copy failed tonight; findings below are from the copy of 2026-12-13 (2 days old), checked against tonight's advisory data.
```

The script looks for the latest complete or partial scan with that label
in the dated inventories and in `reported/`. Keep a distinct label for each
site. The date comes from `collected_at` in UTC. A previous rematch never
counts as a scan. If there is no scan or it is more than seven days old,
the mail says why the script skipped the comparison.

The script runs [rematch](find-affected-sites.md#a-new-advisory-arrived-which-sites-does-it-hit)
with the same advisory files, exploited list and accepted findings as the
scan. It compares the result with that scan at your alert level. A new
finding gives 5. The failed copy alone gives 4, even if every copy failed.
Fix the copy and check the site again. It may have changed since that scan.

Each report goes to a new `DIR/rematch.XXXXXXXX/LABEL.json`. The mail
gives the path. Only scans go into the daily inventories, the next
comparison. The unreleased [upload job](upload-to-cloud.md#6-run-it-every-night)
on `next` also skips rematches.
Until a new scan, the same advisory can therefore appear again.
Set `REMATCH_FAILED=0` to report the failed copy alone. The default is
`1`. With `ALERT_ON=updates`, the script saves the rematch but leaves it
out of `fleet updates --since`. Only a fresh scan can give a new update alert.

On each run, `nightly.sh` removes rematch folders older than seven days.
It uses the folder's modification time. Set `REMATCH_KEEP_DAYS=30` to
keep them for 30 days or `REMATCH_KEEP_DAYS=0` to keep them all. This
also applies with `REMATCH_FAILED=0`. It never changes the seven-day
limit on the original scan. Keep these folders for rematches only.
The script skips links and folders with extra files.

### When a mail comes

**A finding.** Do one of these:

1. **Update** to the version after "fixed in", with a backup first, and look at the site afterwards. Then
   run `nightly.sh` again.
2. **Accept** it when you cannot update or the problem does not concern you:
   [an entry in `accepted.json`](accept-findings.md) with a reason and an end date.
3. **Remove** the plugin or theme, or replace it. A deactivated one still has its files on the server.

**`NOT CHECKED`.** The lines under the site say why, for example that the server did not let you in. The
site is unknown until that is solved. `last-run.log` has the complete output.

**Less is checked than before.** [Below](#when-less-is-checked) is what that means.

What you will not get a mail about:

- **A fix.** After an update the finding is gone without a word. `fleetrune fleet findings` on
  [today's results](#read-the-results) shows what is still open.
- **A finding that you leave.** With successful scans it is in one mail, and then not again until something about it changes: it is
  rated higher, attackers are known to use it, or it was gone and came back. Silence does not mean that it is solved.
- **An acceptance that ends soon.** `fleetrune fleet summary` names those that end within 30 days. The mail
  comes when one has ended.

### When less is checked

A finding that can no longer be checked looks like one that is gone. So you get a mail when

- a site of the last run was not scanned now. This is also so when you took it off the list: a list
  that was cut short by mistake looks just the same;
- a scan is [partial](../reference/output.md#partial-results-and-reason-codes) and was complete the
  last time, or is partial for another plugin, theme, package or reason. When a scan skips a symbolic
  link every night, you also get one mail about a plugin that you removed: the scan cannot tell
  that from a plugin that has become a link;
- a finding disappears for an unchanged version after a change of advisory
  data. Compare the datasets before closing the issue.
- a finding of the last run could not be checked again, for example because the plugin has no
  version any more. The mail says how severe it was;
- `composer.lock` names a plugin or theme that was not found in the folders, and the last time it did not.
  It was not checked as a plugin or theme ([what to do](check-composer-packages.md#what-the-report-means));
- the Composer packages of a site were checked the last time and are not now, because the data for them or the
  site's `composer.lock` is gone, or the list of known exploited
  vulnerabilities when your level has `exploited`.

Each of these is said once. A site that is partial in the same way every night, for example because
of a must-use plugin without a version, is named in the first mail and not again. The exceptions are
said every night until you solve them: a site on the list that cannot be copied or scanned, data
that is too old or has a date in the future, and everything with exit code 2.

What is not new is not repeated. Look at the whole list once a week:
[read the results](#read-the-results). It also names the sites that are only partly checked or have a plugin or theme only in `composer.lock`.

### What it compares with

`nightly.sh` keeps the last result of every site in `reported/`, apart from the results of each day:

- A site that was missing for some days is compared with its last result when it is back. What was
  found before is not new again, and not called resolved.
- A second run on the same day compares with the first one. What the first one printed is not
  repeated.
- A run that stops halfway, or that cannot print its result, does not change `reported/`. The next
  run compares with the last one that told you its result.

To start again with a first run, delete `reported/`.

Use cron on your own computer. On Linux, systemd can keep the scan offline and limit
where it writes. For sites on other servers use [the collection timer](collect.md#with-systemd).
It runs the same list and comparison as cron, with a separate user for SSH. The scan
timer below is for local sites.

## With cron on your own computer

You need the [folder](../start/install.md#one-folder-for-everything) `~/fleetrune` with your
list and the [scripts](../start/install.md#get-the-example-scripts).
Copy all the scripts from the same `v0.6.0` checkout as the programs.

```sh
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/scripts" "$HOME/fleetrune/data"
cp examples/fetch-data.sh examples/nightly.sh examples/check-sites.sh \
  examples/snapshot-rsync.sh examples/snapshot-sftp.sh examples/collector.inc "$HOME/fleetrune/scripts/"
```

Keep the key in a file that only you can read.

<!-- docs-check: skip (opens an editor) -->
```sh
install -m 0600 /dev/null "$HOME/fleetrune/wordfence.env"
# One line: WORDFENCE_API_KEY=your-key
"${EDITOR:-vi}" "$HOME/fleetrune/wordfence.env"
```

Run `~/fleetrune/scripts/fetch-data.sh` and then `~/fleetrune/scripts/nightly.sh` once by hand. Then add three lines with `crontab -e`:

<!-- docs-check: skip (crontab entries) -->
```text
MAILTO=you@example.com
0 5 * * *   "$HOME/fleetrune/scripts/fetch-data.sh"
30 6 * * *  "$HOME/fleetrune/scripts/nightly.sh"
```

- Cron mails what a job prints, if the machine can send mail. Many laptops cannot: then open
  `~/fleetrune/last-report.txt` yourself, set up [chat alerts](#without-mail), or run the jobs on a
  small server. Its first line has the day it is
  from; a later run that had nothing to say leaves it as it is. Both jobs print only when
  something needs you.
- The computer must be on at that time. Cron does not make up for a run it missed.
- For sites on other servers the SSH login must work without you, and cron does not see your
  `ssh-agent`. Use a separate key without a passphrase that
  [the server restricts to reading](scan-a-snapshot.md#a-key-that-can-only-read). If your host does not
  allow that, run `nightly.sh` by hand, for example once a week.

For mail about gaps and separate mail about updates, replace the
`nightly.sh` line with these two. Each run copies and scans the sites.
The second run shares the day's inventories and logs with the first.

<!-- docs-check: skip (crontab entries) -->
```text
30 6 * * * FAIL_ON_INCOMPLETE=1 "$HOME/fleetrune/scripts/nightly.sh"
45 6 * * * ALERT_ON=updates "$HOME/fleetrune/scripts/nightly.sh"
```

See [script variables](../reference/cli/_index.md#script-variables) for the defaults.

### Programs on PATH

Cron often searches only `/usr/bin` and `/bin`. Both jobs also look in
`/usr/local/bin` and `/opt/homebrew/bin`. The fetch checks for
`fleetrune-advisories` before reading the key. The scan checks for `fleetrune`
and the programs your list needs before the first copy. That includes
`rsync` or `sftp` and, for a remote login, `ssh`.

Use `command -v fleetrune` and `command -v fleetrune-advisories` in your
usual shell to find the paths. If needed, put lines like these above the
jobs in your crontab. Give paths without arguments. Include the directory
of `ssh` and `sftp` in `PATH`.

<!-- docs-check: skip (crontab variables) -->
```text
FLEETRUNE=/opt/tools/bin/fleetrune
FLEETRUNE_ADVISORIES=/opt/tools/bin/fleetrune-advisories
FLEETRUNE_RSYNC=/opt/tools/bin/rsync
PATH=/opt/tools/bin:/usr/bin:/bin
```

### Push data or results to a client server with cron

You do not need `NOPASSWD` sudo. Do not grant it to the job. Ask the administrator
for a dedicated user with write access only to a private inbox outside the site.
Use a separate key with [the collector's restrictions](collect.md#restrict-the-login-on-the-server)
and a forced command for uploads, for example `restrict,command="/usr/bin/rrsync -wo /srv/inbox"`.
The collector's own `-ro` key cannot upload.

Run the push after a successful refresh, for example with
`"$HOME/fleetrune/scripts/fetch-data.sh" && "$HOME/fleetrune/scripts/push.sh"`,
where `push.sh` is your own job. Send just the dataset files to `user@example.com:./`.
Keep the API key on your machine. Give the scan user read access and start the
scan after the transfer finishes. For results, send only that client's files
after the scan.

### Without mail

Use `nightly.sh --notify=SERVICE DIR`. It calls
[notify.sh](../../examples/notify.sh) when it prints a report. A quiet
night sends nothing. The scanner stays offline. The script needs Bash
and curl on a machine that can reach the receiver. Use the scripts from
the same checkout. Copy `notify.sh` beside `nightly.sh`.

**Webhook URLs are secrets.** Anyone with the URL may be able to post.
Use a private channel and check who can read its history. Keep the URL
out of commands, shell history, cron, logs and site folders. Revoke a
leaked URL and make another. Prefer a file in a directory only you can
write. Use a new file here. The install command empties an existing one.

<!-- docs-check: skip (creates a private credential file and opens an editor) -->
```sh
install -m 0755 examples/notify.sh examples/nightly.sh "$HOME/fleetrune/scripts/"
install -m 0600 /dev/null "$HOME/fleetrune/hook"
vi "$HOME/fleetrune/hook"
```

Paste the complete HTTPS URL on one line, without quotes or a variable
name. Use a regular file, no symbolic link. It must belong to the job
user or root. The script refuses any group or other permissions, even
read access. Use `chmod 600`. Set `FLEETRUNE_NOTIFY_URL_FILE`
to its path. A job that injects secrets can instead set
`FLEETRUNE_NOTIFY_URL`. Give only one. The account and administrators can
read the environment. Keep tracing off. The sender passes the URL to
curl on standard input, ignores curl's startup file and proxy settings,
discards replies and follows no redirects. Plain HTTP works only on
`127.0.0.1` for local tests.

Replace `slack` below with the service you chose. Check the settings
without sending anything. With `--notify`, `nightly.sh` runs this check
before copying or scanning, even on quiet nights. Bad settings give 2.

<!-- docs-check: skip (your private URL file) -->
```sh
export FLEETRUNE_NOTIFY_URL_FILE="$HOME/fleetrune/hook"
"$HOME/fleetrune/scripts/notify.sh" slack --check
```

Then try a made-up report from the machine that will send it. Check the destination.

<!-- docs-check: skip (posts to your service) -->
```sh
printf 'FINDINGS\n  1 possible known vulnerability on 1 site.\n  high          sample (plugin)\n' |
  "$HOME/fleetrune/scripts/notify.sh" slack 5
```

In cron replace the scan line. The report still goes to stdout. This
example keeps it in a private file and leaves errors for cron.

<!-- docs-check: skip (crontab entry with a real destination) -->
```text
30 6 * * * umask 077; FLEETRUNE_NOTIFY_URL_FILE="$HOME/fleetrune/hook" "$HOME/fleetrune/scripts/nightly.sh" --notify=slack > "$HOME/fleetrune/nightly-out.txt"
```

The headline counts sites with new findings. A site with a failed copy
still counts as unchecked when the job checks an earlier copy again.
For example, “FleetRune: 1 new finding on 1 site and 1 site not checked
(copy failed, last good copy checked again).” Check the date of the
earlier copy in the full report.

The message includes up to five component rows in report order. It reads the first 64 KiB for
those lines. Long reports can omit items. A name with a dot or other
unsupported character is left out. A name can still identify a client.
Read `last-report.txt` for sites, advisory details, links and attribution.
If you share findings, keep the [links and attribution](vulnerability-data.md#licence-and-attribution)
with them. The alert has no links by default. Set
`FLEETRUNE_NOTIFY_BASE_URL=https://example.com/reports` to include that
exact link. Give a page with access controls and no credentials or query
string. The script publishes no report.

Site labels and client IDs are private by default. They can identify
a customer to the service and everyone with access to the channel
history. To include them, set `NOTIFY_SITES=1` for `nightly.sh`.

<!-- docs-check: skip (posts to your private receiver) -->
```sh
NOTIFY_SITES=1 examples/nightly.sh --notify=webhook "$HOME/fleetrune"
```

The alert can name up to five sites across failed copies, stale data
and new findings. For example, `copy failed: rose (florist)` names the
site and its client. Use short labels with ASCII letters, digits,
underscores, hyphens, dots or spaces. Start with a letter, digit or
underscore. Dots appear as `[.]` to avoid links. Other labels are left
out. Long names can leave room for fewer rows. Read the full report
before acting. This option is independent of `BY_CLIENT`.

The webhook URL can be up to 8,192 bytes. The report link can be up to
512 bytes. Use an ASCII host name and percent-encode spaces. Component
names are shortened to 100 bytes each.

The body is at most 2,000 bytes. Chat messages use Markdown for the
heading. On HTTP 400, 415 or 422 the script tries plain text in the
same message format. It retries transfer failures, 408, 429 and 5xx
after one second, then two. At most three attempts in all, five seconds
to connect and 15 seconds total per attempt. A timeout can mean the
post arrived but the answer did not. Duplicates are possible.

| `notify.sh SERVICE CODE` exit | Meaning |
| --- | --- |
| 0 | HTTP 2xx, nightly code 0 or a successful `--check` |
| 1 | Delivery unconfirmed |
| 2 | Bad arguments, URL settings or missing curl |

On success `nightly.sh` keeps its own code. A failed notification gives
**2** even for a new finding. It leaves `reported/` at the last successful
comparison. Check stderr and run the job again. The fetch job and errors
before a report, such as a lock timeout, need separate monitoring.
The [isolated scan service](../security/isolation.md#separate-the-copy-from-the-scan)
cannot post. Keep its network off. Use a separate sender for its output.

#### Slack

1. In the app dashboard choose **Create New App**, **From scratch**.
   Give it a name, select the workspace and choose **Create App**.
2. Open **Incoming Webhooks** and switch **Activate Incoming Webhooks**
   on. Choose **Add New Webhook to Workspace**.
3. Select the private channel, choose **Allow** and copy its webhook URL
   into the file. Use `--notify=slack`. The JSON field is `text`.

#### Microsoft Teams

1. In the destination channel open **More options**, **Workflows**.
   Choose **Post to a channel when a webhook request is received**.
2. Name the workflow. Choose **Anyone** for who can trigger it if your
   organisation allows a secret URL. The script cannot sign in as a user.
   Confirm the connection and choose **Next**.
3. Select the team and channel, choose **Add workflow** and copy the
   HTTP POST URL to the file. Use `--notify=teams`. The workflow receives
   a `message` with one Adaptive Card attachment. A 2xx can mean the
   workflow started. Check its run history if no card appears.

#### Google Chat

1. In a browser open the space. Click its name and choose
   **Apps & integrations**, then **Add webhooks**.
2. Give the webhook a name, choose **Save**, then open the webhook menu
   and choose **Copy link**. Keep the key and token in the URL.
3. Paste it in the file. Use `--notify=chat` for a JSON `text` message.
   If the option is missing, check space permissions and the administrator's
   webhook setting.

#### Discord

1. Open **Edit Channel**, **Integrations**, **Webhooks**. You need
   **Manage Webhooks** permission.
2. Choose **New Webhook**, name it, check the channel and save changes.
3. Choose **Copy Webhook URL** and paste it in the file. Use
   `--notify=discord`. The JSON has `content` and an empty
   `allowed_mentions.parse` list.

#### Generic JSON webhook

1. Create an HTTPS POST endpoint in your receiver. Require a secret in
   the path or query. Exclude it from access logs.
2. Accept `application/json` and read the plain string `text`, for
   example `{"text":"FleetRune: check failed."}`. Return 2xx after
   accepting the message.
3. Save the endpoint URL in the file. Use `--notify=webhook`.

#### ntfy

1. Choose a server and create a private topic. Limit who can subscribe.
   The sender needs permission to publish by URL alone. A public topic
   name can give anyone who knows it access to the messages.
2. In the app choose **Subscribe to topic**, set the server and topic
   name and subscribe.
3. Save the full topic URL, including the topic path, in the file.
   Use `--notify=ntfy`. The POST body is plain text.

## With launchd on a Mac

On a Mac, launchd is the better choice than cron: a job whose time came while the Mac was asleep
runs when it wakes. Two files in [examples/launchd/](../../examples/launchd/) do what the two cron
lines above do, at 05:00 and 06:30. Set up the folder, the key file and the scripts as
[for cron](#with-cron-on-your-own-computer) first, and run `nightly.sh` once by hand. Then, from a
clone of the repository:

<!-- docs-check: skip (changes your launchd jobs) -->
```sh
mkdir -p ~/Library/LaunchAgents
cp examples/launchd/com.fleetrune.fetch.plist examples/launchd/com.fleetrune.nightly.plist "$HOME/Library/LaunchAgents/"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.fleetrune.fetch.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.fleetrune.nightly.plist"
```

To report gaps, put this inside the outer `<dict>` of
`com.fleetrune.nightly.plist` before loading it. If it is already loaded,
use `bootout` and `bootstrap` again after editing.

```xml
<key>EnvironmentVariables</key>
<dict>
  <key>FAIL_ON_INCOMPLETE</key>
  <string>1</string>
</dict>
```

For updates alone, use `ALERT_ON` and `updates` as the key and string.
For a second job, give the copy its own file name, `Label` and output
file and set its time to 06:45.

Run each once now, and see how it ended (`last exit code`):

<!-- docs-check: skip (runs your launchd jobs) -->
```sh
launchctl kickstart "gui/$(id -u)/com.fleetrune.fetch"
launchctl print "gui/$(id -u)/com.fleetrune.fetch" | grep 'last exit code'
```

- They run as you, and only while you are logged in. A Mac that is switched off misses the run;
  one that sleeps makes it up when it wakes.
- launchd sends no mail. What the fetch printed is in `~/fleetrune/fetch-out.txt`, what
  `nightly.sh` printed in `~/fleetrune/nightly-out.txt`, and when `nightly.sh` has something to say,
  a notification tells you to read it. For a chat, add `--notify=slack` after the script name and set
  `FLEETRUNE_NOTIFY_URL_FILE` to the absolute path in `EnvironmentVariables`
  ([without mail](#without-mail)).
- launchd gives a job only `/usr/bin:/bin:/usr/sbin:/sbin` as `PATH`. The fetch file adds
  `/opt/homebrew/bin` and `/usr/local/bin`; `nightly.sh` adds them itself. Elsewhere, change the
  `PATH` in the file.
- launchd expands neither `~` nor `$HOME` in the file, so each job runs its command with `sh`, which
  does.
- For sites on other servers, use a key of its own without a passphrase, as
  [for cron](#with-cron-on-your-own-computer).
- To change a time, edit `StartCalendarInterval`, then `launchctl bootout "gui/$(id -u)/com.fleetrune.nightly"`
  and `bootstrap` again. To stop: `bootout` both and delete the two files.

The files pass `plutil -lint`, and their commands were run with `sh` and a stand-in for `nightly.sh`
and the fetch. They were not run by launchd.

## With systemd on a server

Three systemd units in [examples/systemd/](../../examples/systemd/) run the
same two jobs, each with only the access it needs:

| Unit | Does | Enforced by systemd |
| --- | --- | --- |
| `fleetrune-fetch.service` | Fetches the data to `/var/lib/fleetrune/data` | Only one of these units with network access and the API key (`EnvironmentFile`, root-only); writes only that directory |
| `fleetrune-scan.service` | Runs `nightly.sh` for the sites in `/var/lib/fleetrune/sites.txt` | `PrivateNetwork=yes`, `ProtectSystem=strict`, writable only `/var/lib/fleetrune`, no capabilities, memory and task limits |
| `fleetrune-scan.timer` | Starts the scan nightly at 03:30 (+ up to 30 min random delay); the scan pulls in the fetch first | |

### Install the units

Install the programs in `/usr/local/bin` first ([install](../start/install.md)). The unit
files and scripts are not in the release archives: run this in a
[clone of the repository](../start/install.md#build-from-source) on `v0.6.0`. On a client's server, see
[below](#on-a-clients-server) what to leave out.

<!-- docs-check: skip (installs system files; needs root and a Linux host) -->
```sh
sudo useradd --system --home-dir /var/lib/fleetrune --create-home --shell /usr/sbin/nologin fleetrune
# Or whichever group can read your sites
sudo usermod -aG www-data fleetrune
sudo install -d -m 0700 -o fleetrune -g fleetrune /var/lib/fleetrune /var/lib/fleetrune/data
# One site per line: LABEL DIR
sudoedit /var/lib/fleetrune/sites.txt
sudo install -d -m 0755 /usr/local/lib/fleetrune
sudo install -m 0755 examples/check-sites.sh examples/nightly.sh /usr/local/lib/fleetrune/
sudo install -m 0644 examples/systemd/fleetrune-scan.service examples/systemd/fleetrune-scan.timer /etc/systemd/system/

# Only on a machine you control: the fetch and the key.
sudo install -d -m 0755 /etc/fleetrune
sudo install -m 0600 /dev/null /etc/fleetrune/wordfence.env
# One line: WORDFENCE_API_KEY=your-key
sudoedit /etc/fleetrune/wordfence.env
sudo install -m 0644 examples/systemd/fleetrune-fetch.service /etc/systemd/system/

sudo systemctl daemon-reload
```

The lists (`sites.txt` and, if you use it, `accepted.json`) must be readable by the
`fleetrune` user. `sudo -u fleetrune cat /var/lib/fleetrune/sites.txt` shows whether they are.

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
# Optional: another level than high,exploited.
Environment=ALERT_ON=critical,exploited
# Optional: report gaps that appear or go away.
Environment=FAIL_ON_INCOMPLETE=1
```

`ProtectHome=tmpfs` with one `BindReadOnlyPaths=` line per site is the tightest
setting that works: the scan sees those directories and nothing else in `/home`.
A listed directory that does not exist stops the unit from starting. With many
sites, `ProtectHome=read-only` is shorter. It shows all of `/home` to the scan,
limited only by file permissions, and the `fleetrune` user must then be able to
enter every directory on the way to a site.

Then run it once, read the log, and enable the timer when every site was checked:

<!-- docs-check: skip (needs root and systemd) -->
```sh
sudo systemctl start fleetrune-scan.service
sudo journalctl -u fleetrune-fetch -u fleetrune-scan --since today
sudo cat /var/lib/fleetrune/last-run.log
sudo systemctl enable --now fleetrune-scan.timer
```

`systemctl` says that the unit failed whenever `nightly.sh` has something to report. After
the first run that is normal when there are findings or partly checked sites: all of them are new.

### Get the mail

A unit that ends with another exit code than 0 counts as failed, and systemd can start
another unit then. Create `/etc/systemd/system/fleetrune-alert@.service`. It needs a working
`mail` command; replace it with whatever your monitoring uses. The mail names sites and what
is vulnerable there.

```ini
[Unit]
Description=FleetRune: send what %i reported

[Service]
Type=oneshot
# Only what the program printed in its last run.
ExecStart=/bin/sh -c 'journalctl _SYSTEMD_INVOCATION_ID=$$(systemctl show -p InvocationID --value %i) -o cat --no-pager | mail -s "%i on %H" admin@example.com'
```

Add this with `sudo systemctl edit`, once for `fleetrune-scan.service` and once
for `fleetrune-fetch.service`:

```ini
[Unit]
OnFailure=fleetrune-alert@%n.service
```

Send yourself a test: `sudo systemctl start fleetrune-alert@fleetrune-scan.service`.

### On a client's server

The API key is [yours alone](vulnerability-data.md#licence-and-attribution) and must not be
put there. Install only the program `fleetrune`, the two scripts, the scan unit and its timer. The
scan unit asks for the fetch unit with `Wants=`, which systemd ignores when it is not
installed. [Push the data](#push-data-or-results-to-a-client-server-with-cron)
before the scan. Have the administrator point `/var/lib/fleetrune/data` at the
inbox and check that `fleetrune` can read the files.

When the data stops arriving, `nightly.sh` says so after 7 days.

If you do not need a scan on the server itself,
[copies](scan-many-sites.md#sites-on-many-servers) are simpler: everything
then happens on your machine, with one mail for all servers.

### How this was tested

`nightly.sh` is run by the test suite with each case above, with sites on the same machine and for
a simulated week with copies by both scripts. The units, the override
and the alert have not been run on a real systemd, so read the log after the first run. Earlier
versions of the three units passed `systemd-analyze verify` (systemd 257, Debian 13). In a
container, a scan as the `fleetrune` user worked with an empty `/home` and one site mounted
read-only in it, which is what those settings set up.

## Read the results

On your own computer:

<!-- docs-check: skip (your own results) -->
```sh
today="$HOME/fleetrune/inventories/$(date +%F)"
fleetrune fleet summary "$today"
fleetrune fleet findings "$today" --min-severity=high,exploited
```

On a server the inventories are private to the `fleetrune` user. Read them as that user:

<!-- docs-check: skip (needs sudo and the scheduled scans) -->
```sh
sudo -u fleetrune /usr/local/bin/fleetrune fleet findings "/var/lib/fleetrune/inventories/$(date +%F)" --min-severity=high,exploited
```

Old inventory directories are not deleted; keep as many months as your contracts require.

### Bring results back from client servers

Collect the day's inventories on your own machine, in one directory per server.
Two servers can then use the same label. On each server have the administrator
give a dedicated login read access to the inventories and [restrict its key](collect.md#restrict-the-login-on-the-server)
to that directory with `rrsync -ro`. Use the login and key set in your SSH config.

<!-- docs-check: skip (real servers) -->
```sh
day=$(date +%F)
mkdir -p -m 700 "$HOME/fleetrune" "$HOME/fleetrune/collected" "$HOME/fleetrune/collected/$day"
for server in web1.example.com web2.example.com; do
  rsync -rt "reader@$server:./$day/" "$HOME/fleetrune/collected/$day/$server" ||
    echo "$server: NO RESULTS FOR $day" >&2
done
fleetrune fleet summary "$HOME/fleetrune/collected/$day"/*
```

## Next

- [Between nightly runs](vulnerability-data.md#between-nightly-runs), check saved inventories against a new advisory.
- [Accept a finding](accept-findings.md) you cannot fix: `accepted.json` in the same folder.
- [Export the results](export-data.md) to a spreadsheet or another tool.
- [Uninstall](../start/upgrade.md#uninstalling): removing the jobs, the key and the data.
