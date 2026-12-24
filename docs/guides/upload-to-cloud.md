---
title: "Upload to FleetRune Cloud"
description: "Send inventories you have approved to the hosted service: see first what would be sent, leave details out, and run it unattended."
weight: 150
---

# Upload to FleetRune Cloud

**FleetRune Cloud, the hosted service, is not publicly available yet.** This
page is for people who have been given access, and for everyone who wants to
check beforehand what would leave their machine. Nothing else in FleetRune
needs the service. Getting an account, setting up the workspace and what Cloud
does with the reports: [FleetRune Cloud](../cloud/_index.md).

`fleetrune-upload` is a separate program. It sends inventories you already have
from `fleetrune scan` or `fleetrune scan-all`, and it sends nothing until you
add `--send`. It never reads a site, and the scanner stays offline. Run it on a
machine of your agency, not on a client's server: the token does not belong
there.

Upload the original scan. Cloud does not yet store reports from
[`fleetrune rematch`](../reference/cli/rematch.md). The uploader refuses
them before sending, also in a preview or with `--print-body` (exit 1).
A rematch checks a saved list against new advisories without reading the
site again. Its `matched_at` and `matched_by` describe that comparison.
No report marked `rematched: true` is sent. Other reports in the directory
are handled as usual.

No release includes `fleetrune-upload` yet. Build all three programs from
the same commit on `next`. With Git and Go 1.26 or newer, start in a new folder.

<!-- docs-check: skip (clones from the network) -->
```sh
git clone --branch next https://github.com/fleetrune/fleetrune.git fleetrune-next
cd fleetrune-next
```

```sh
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"
```

<!-- docs-check: skip (installs into a system directory) -->
```sh
sudo install -m 0755 bin/fleetrune-upload /usr/local/bin/
```

## 1. Set up FleetRune Cloud

You need to be an admin of your workspace
([set up a workspace](../cloud/set-up.md) has the details). In this order:

1. **Clients**, *Add client*: one for each client.
2. **Collectors**, *Add collector*: one for the machine that will upload. Then open
   it and choose *Issue token*. The token is shown only once.
3. **Sites**, *Add site*: choose its client and the collector. A token can send only
   to the sites of its own collector.
4. Open the site. The **Site ID** is on its *Summary* tab, and under *Upload endpoint*
   on *Edit site*: 26 letters and digits. You need it in the next step. For many sites, choose
   *Export CSV* on the Sites page instead: it has the ID of every site in the list, in
   the column *Site ID*. [Below](#many-sites) is how to use it.

Put the token into a file that only you can read:

<!-- docs-check: skip (asks for a token) -->
```sh
mkdir -p -m 700 "$HOME/.config" "$HOME/.config/fleetrune"
# In bash or zsh: paste the token and press Enter. It is not shown
read -rs TOKEN
(umask 077; printf '%s\n' "$TOKEN" > "$HOME/.config/fleetrune/cloud-token"); unset TOKEN
```

## 2. Make two lists

They look alike, so give them different names:

| File | Read by | One line |
| --- | --- | --- |
| `sites.txt` | `fleetrune scan-all --sites-file=` | `LABEL DIR`: which directory to scan |
| `upload-list.txt` | `fleetrune-upload --sites=` | `REPORT.json SITE-ID LABEL`: which report goes where |

**Give every site a label of its own in `sites.txt`**, such as `bakery` and
`florist`. Labels of your own never change, and you decide what name the service
gets. Without one, `scan-all` [makes the label from the
path](../reference/cli/scan-all.md#labels-and-file-names): `/home/bakery/public_html`
becomes `bakery-public_html`, with the name of the client or the account in it, and it
can change when you add a site.

The samples have fixed dates. Use the long age limits for these examples only.

```sh
mkdir -p -m 700 "$HOME/fleetrune-demo"
printf '%s\t%s\n' bakery testdata/sites/standard florist testdata/sites/bedrock > "$HOME/fleetrune-demo/sites.txt"
fleetrune scan-all --out="$HOME/fleetrune-demo/reports" --sites-file="$HOME/fleetrune-demo/sites.txt" \
  --include-composer=if-present --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d
fleetrune-upload "$HOME/fleetrune-demo/reports" --sites-template > "$HOME/fleetrune-demo/upload-list.txt"
```

The last command writes the second list for you to fill in. The program never
guesses which site a report belongs to. Replace each `SITE-ID` with the site's id,
or with `skip` for a report that must stay with you. The columns are separated by
tabs:

<!-- docs-check: skip (filled-in upload list) -->
```text
bakery.json	01jfz3k8r2x9q4m7v6c5b1n0ta	bakery
florist.json	01jfz3k8r2x9q4m7v6c5b1n0tb	florist
```

The third column is the label in the report. If the file later holds a report with
another label, it is not sent, so a mixed-up file does not end up under the wrong
client. Keep both lists in version control and review changes to them. A label that
later belongs to another site is the one mix-up that the program cannot see: do not
give an old label to a new site.

**Reports made by FleetRune 0.1** can have labels with numbers, `wordpress` and
`wordpress-2`, that follow the order of the list: after you add or remove a site, they
mean other sites. `fleetrune-upload` holds such reports back. Scan again with 0.2 or
newer. It also holds back reports that share a label.

### Many sites

You do not have to copy each ID. When a site has the same name in the service as its
label in `sites.txt`, the export from the Sites page fills in the list. This is such a
file, shortened, for the two sites above:

```sh
printf '%s\r\n' '"Site","Site ID","Client"' '"bakery","01jfz3k8r2x9q4m7v6c5b1n0ta","Bakery Ltd"' \
  '"florist","01jfz3k8r2x9q4m7v6c5b1n0tb","Florist, Inc."' > "$HOME/fleetrune-demo/fleetrune-sites.csv"
```

Put the IDs into the list that `--sites-template` makes:

```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --sites-template > "$HOME/fleetrune-demo/template.txt"
awk -F '\t' -v OFS='\t' '
  NR == FNR { split($0, cell, /","/); name = substr(cell[1], 2); count[name]++; id[name] = cell[2]; next }
  $2 == "SITE-ID" && count[$3] == 1 { $2 = id[$3] }
  { print }' "$HOME/fleetrune-demo/fleetrune-sites.csv" "$HOME/fleetrune-demo/template.txt" > "$HOME/fleetrune-demo/upload-list.txt"
```

```console
$ grep -v '^#' "$HOME/fleetrune-demo/upload-list.txt"
bakery.json	01jfz3k8r2x9q4m7v6c5b1n0ta	bakery
florist.json	01jfz3k8r2x9q4m7v6c5b1n0tb	florist
```

A site keeps `SITE-ID` when the export has no site of exactly that name, or has two, such
as a shop and its staging copy. A preview warns for each `SITE-ID`. Fill those in by hand before
`--send`. One placeholder stops the whole upload. The export has only the sites that the page shows, so clear its
filters first. Then read the list once: a name that stands for another site in the
service sends a report to the wrong client.

## 3. Look at what would be sent

A preview opens no connection and needs no address. Try it with the
template as it is. The excerpts leave out some lines, including byte
counts that vary by build.

<!-- docs-check: exit 1 (no decision on Composer packages) -->
```console
$ fleetrune-upload "$HOME/fleetrune-demo/reports" --sites="$HOME/fleetrune-demo/template.txt"
Preview. Nothing has been sent.

Use --details to review each report before sending.
Address: no address given (--url=URL)
bakery.json -> no site id · label: bakery (sent with the report) · Warning: replace SITE-ID with the site id or skip before sending.
[...]
0 reports ready to be sent, 1 awaiting site ids, 1 not ready.
Next: fill in the sites file and preview again.
```

The short preview keeps the label, warnings and any reason a report
cannot be sent. Use `--details` to check the contents, including private
names and reasons. Leave that flag off when you send.

Now use the filled-in list from the example above. Give the address
to check it too.

<!-- docs-check: exit 1 (no decision on Composer packages) -->
```console
$ fleetrune-upload --details "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/upload-list.txt"
Preview. Nothing has been sent.

Address: https://cloud.example.com

bakery.json -> site 01jfz3k8r2x9q4m7v6c5b1n0ta
  label: bakery (sent with the report)
[...]

florist.json -> site 01jfz3k8r2x9q4m7v6c5b1n0tb
  WOULD NOT BE SENT: has a list of Composer packages, and nobody has decided whether to send it
    Add --include-composer or --remove-composer.
  label: florist (sent with the report)
  scanned 2026-12-16 21:51 UTC by fleetrune 0.6.0-dev, complete
  WordPress 6.6.2 (bedrock layout), 6 plugins, 1 theme
  11 Composer packages
  1 finding from the advisory source wordfence
[...]
Labels are sent. If you gave a site none, scan-all made it from directory names
(bakery-public_html), so it can be the name of a client or an account.
--remove-label leaves it out.

1 report ready to be sent, 1 not ready.
To send, replace --details with --send.
```

The preview needs no token and opens no connection. To read every byte that
would be sent for one report, use `--print-body`:

```sh
fleetrune-upload "$HOME/fleetrune-demo/reports/florist.json" --remove-label --remove-composer --print-body
```

## 4. Leave things out

The uploader always removes the [client group](scan-many-sites.md#group-sites-by-client)
field. A site label can still name the client. Check it in the preview.

| Flag | What the service gets |
| --- | --- |
| `--remove-label` | no label (`null`). Your upload list still checks the label in the file |
| `--remove-composer` | nothing that names a Composer package: not the list, the [findings about packages](check-composer-packages.md), the packages that could not be checked, or the package names in findings about plugins and themes. After removal the Composer check says "skipped, not enabled", and in format 1.2 `composer_development_left_out` is `false`, as if you had scanned without `--include-composer` |

Everything else in the report is sent as the scanner wrote it, and your file is
not changed. If `composer.lock` could not be read completely, the report still says so and
stays partial.

With `--remove-composer` the service does not learn that there were findings about
packages, or that some packages could not be checked. The full preview says how many, and
names the second kind:

```sh
preview=$(mktemp -d)
fleetrune scan testdata/sites/bedrock --include-composer --format=json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d \
  --advisories=testdata/advisories/sample-composer-advisories.json \
  --exploited=testdata/advisories/sample-exploited.json > "$preview/shop.json"
```

```console
$ fleetrune-upload --details "$preview/shop.json" --site=01jfz3k8r2x9q4m7v6c5b1n0tb --url=https://cloud.example.com --remove-composer
[...]
  Composer packages: removed; the report does not claim to have checked them
  2 findings about Composer packages: removed; the service will not know of them
  1 Composer package that could not be checked: removed; the service will not know of them: acme/private-toolkit dev-main
  your report is partial; without what is removed it is sent as complete
  the report still shows that a list was left out, but not what was in it
  1 finding from the advisory source wordfence
```

**Complete does not mean that the packages are fine.** A report is partial when a check
had a problem, and a check that was skipped is not a problem. So follow up the
packages in your own report: the service cannot remind you.
[What the service can still see](../reference/cli/fleetrune-upload.md#what---remove-composer-leaves-behind)
depends on the report.

A finding that both datasets had stays, without the package's name. It keeps its
severity, which can be the one from the package's advisory. The report then names the source of that
advisory, such as `osv-packagist`. It also keeps the number of plugins and themes that
`composer.lock` names and the scan did not find, without their names: they were not checked,
and the service should know. The preview mentions both. With `--include-composer`
the preview counts the findings that name packages, and all of it is sent.

**Plugins, themes and the findings about them cannot be left out**, not even custom or unknown
ones. The report format has no way to say "something was removed here". A report
without a plugin would look like a site without it, its findings would be gone
too, and the site would look safer than it is. Renaming a plugin would break the
vulnerability check in the same way. If a site has a plugin whose name must not
leave your machine, mark its report `skip`.

### Accepted findings

A report of a scan with [`--accepted`](accept-findings.md) also holds the **reasons
you wrote**, word for word. They can say how a site is protected. A report that has any
is not sent until you choose:

| Flag | What the service gets |
| --- | --- |
| `--include-reasons` | the reasons as you wrote them |
| `--remove-reasons` | no reason (`null` in the report). It still gets which findings are accepted, until when, and whether that covers known exploited vulnerabilities |

This also holds for an acceptance that has expired, or that is
[suspended](known-exploited.md#accepted-findings) because the vulnerability is known to be exploited: the
report keeps its reason. The full preview shows each reason once.

Give the sample entries 90 days from today in a temporary copy.

```sh
accepted=$(mktemp -d)/accepted.json
jq '.accepted[].expires = (now + 90 * 86400 | strftime("%Y-%m-%d"))' examples/accepted.json > "$accepted"
```

```sh
fleetrune scan testdata/sites/standard --label=bakery --format=json \
  --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" \
  --releases=testdata/advisories/sample-releases.json --max-release-age=3650d > "$preview/bakery.json"
```

<!-- docs-check: exit 1 (no decision on reasons) -->
```console
$ fleetrune-upload --details "$preview/bakery.json" --site=01jfz3k8r2x9q4m7v6c5b1n0ta --url=https://cloud.example.com
[...]
bakery.json -> site 01jfz3k8r2x9q4m7v6c5b1n0ta
  WOULD NOT BE SENT: has reasons of accepted findings, and nobody has decided whether to send them
    Add --include-reasons or --remove-reasons.
[...]
  5 findings from the advisory source wordfence, 2 of them accepted
  6 finding records in the report, one per matching entry file and advisory
[...]
  these reasons from your accepted file are in the report:
[...]
    The settings page is blocked at the web server. Reviewed by the web team. (1 finding, accepted until [...])
```

`--include-reasons` in a nightly job also covers the reasons you write later.

### Known exploited vulnerabilities

After a scan with [`--exploited`](known-exploited.md) the report says which findings are on
the public list, and when the list was released. Those are public facts, so there is
nothing to decide. The full preview names the CVE numbers.

```console
$ fleetrune-upload --details "$preview/shop.json" --site=01jfz3k8r2x9q4m7v6c5b1n0tb --url=https://cloud.example.com --remove-composer
[...]
  1 finding marked as known to be exploited, by the public list cisa-kev of 2026-12-14: CVE-2026-90009
```

### Available updates

After a [scan with `--releases`](find-updates.md), the full preview counts each
entry with `state` set to `update_available`. Core counts once even when
there is also an update on the installed branch.

```console
$ fleetrune-upload --details "$preview/bakery.json" --site=01jfz3k8r2x9q4m7v6c5b1n0ta --url=https://cloud.example.com --remove-reasons
[...]
  updates: 2 available (core 1, plugins 1, themes 0); release data from 2026-12-15 ([...] old)
```

The age is at scan time. The preview adds `(stale)` if the data was too
old then. Newer releases may be missing. The report still goes through.

The service gets `release_data` with the release file name, generation
time, age, stale mark and directory counts. Choose a neutral file name.
The file itself stays here. Each component's `release` holds the comparison
state, the latest public version and its WordPress and PHP requirements
when known. Core can also have `branch_latest`. A skipped source has a
reason. A plugin can have a note about several possible main files.
Removing a Composer package removes its `release` with it.

The versions and requirements come from the public directories. They add
no site details beyond the component list already sent. The report gives
no update address or installed PHP version.

### Optional Composer check

When `--include-composer=if-present` finds no lockfile, the preview says
`composer: no composer.lock (optional)`. The Composer check goes through
as `skipped` with reason `optional_not_found`. There is no package list to
decide about. As with `not_enabled`, `--remove-composer` leaves the check
unchanged.

### Core files

After a scan with [`--core-checksums`](core-checksums.md) the report holds the comparison of the
core files with your checksum file: the counts, one digest of the list of paths, and the paths of
the files that differ, are missing, were too large or were not read, and of unexpected exclusions.
Each path is one that your checksum file lists, relative to the core directory: under `wp-admin/`
or `wp-includes/`, or one of the named files at the core root, such as `wp-login.php`. No other path
is valid in the report, so none can be sent: nothing under `wp-content/`, and no server path. The
report holds no file contents and no checksums. With the checksum files of WordPress.org these
are public names, and the service learns which of them differ or are missing on the site. A
checksum file that you made yourself can list other names under `wp-admin/` and `wp-includes/`,
and they are sent when they differ, are missing or were not compared. When the checksum file is
for another release, the report holds that release number instead.

No option leaves the comparison out: a site with changed core files would look like one that
was not checked. To keep it here, scan without `--core-checksums`, or mark the report `skip`.
The full preview sums it up in one line.

<!-- docs-check: skip (illustrative counts for a full core tree with unreadable files) -->
```text
  core files: compared 228, 1 different, 0 missing, 1 not compared (outside the read rules), 2 too large, 3 not read
```

The last three counts appear only when they are not zero.

When nothing was compared, it says why, such as
`core files: not compared: the checksum file is for WordPress 6.6.2`.

### Report formats

FleetRune Cloud accepts the original scans of current scanner releases, in the
format that the uploader sends. The uploader reads original scans through [1.4](../reference/inventory-schema.md#what-14-adds).
It refuses component scans because Cloud has no site for them.

With several WordPress datasets, the uploader sends one `advisories`
object with source `combined`, the oldest download and feed dates, the
total record count and each distinct notice. Any stale file makes it
stale. It keeps records to check by hand, findings, their sources and
the highest ratings. Extra WordPress entries in `also_reported` stay
local. The rating source can be absent when 1.2 cannot represent it.
Keep the original inventory for the separate dates and advisory IDs.

A Composer branch checked by hand stays in the inventory. With
`--include-composer` the uploader sends the records without the
`checked_by_hand` mark or its `until` date. The advisory check becomes partial again.
With `--remove-composer` it leaves out the packages and their records.

A client ID needs 1.3. A [saved WP-CLI list](scan-a-snapshot.md#plugin-and-theme-activation)
or saved plugin coverage needs 1.4. The uploader removes `client`,
`wp_cli` and `plugin_coverage` and sets every plugin and theme's
`active` to `null`. It sends 1.2, the oldest format that holds the six
checks and update advice. The full preview counts active, inactive and
unknown entries. Activation is not sent yet. The export and its path stay
local. Check `--print-body` in private.

Earlier formats keep their version. No `--remove-` flag changes it.
Upload only the original scan. The uploader refuses a
[rematch](../reference/cli/rematch.md).

The full preview counts advisories to check by hand. The report sends their
IDs, severity, affected versions and fixes. `--remove-composer` removes
those about Composer packages.

Each finding of 1.2 has `update_advice`:
the version that the scan named, the highest fix when that is a later one, and a word on whether
the version is known to be free of vulnerabilities. Nothing else, so there is nothing to decide.
The full preview counts the components that have it, and says why the report has format 1.2:

```console
$ fleetrune-upload --details "$preview/bakery.json" --site=01jfz3k8r2x9q4m7v6c5b1n0ta --url=https://cloud.example.com --remove-reasons
[...]
  1 advisory to check by hand: IDs, severity, affected versions and listed fixes
  versions to update to, as listed in the report, for 5 components: version numbers and whether each is known to be free of vulnerabilities, nothing else
[...]
  report format 1.2, because it lists advisories to check by hand
```

After `--no-composer-dev` the full preview says so below the Composer packages:

```sh
fleetrune scan testdata/sites/bedrock --include-composer --no-composer-dev --format=json > "$preview/runtime.json"
```

```console
$ fleetrune-upload --details "$preview/runtime.json" --site=01jfz3k8r2x9q4m7v6c5b1n0tb --url=https://cloud.example.com --include-composer
[...]
  development packages of composer.lock: left out by the scan (--no-composer-dev)
```

`--remove-composer` takes the advice about a package away with its findings, and a finding about a
plugin or theme keeps its own. It also sets `composer_development_left_out` to `false`, as in a
scan without `--include-composer`, unless the check of `composer.lock` had a problem: that check
stays, and so does what the field says about it. The report keeps format 1.2, also when the only
thing that needed it was about a package. A newer format than this version of `fleetrune-upload`
knows, such as 1.5, is not sent: it says that the report has a newer format than it can describe.

If the service answers `the service refused the report as invalid`, the lines below it say
why, and nothing of that report was stored. Only a reason about the format has to do with
these options.

## 5. Send

<!-- docs-check: skip (needs a token and sends) -->
```sh
fleetrune-upload "$HOME/fleetrune-demo/reports" --url=https://cloud.example.com \
  --sites="$HOME/fleetrune-demo/upload-list.txt" --remove-composer \
  --token-file="$HOME/.config/fleetrune/cloud-token" --send
```

Instead of `--token-file`, the token can be in the environment variable
`FLEETRUNE_CLOUD_TOKEN`. There is no flag for the token itself.

Each report gets one line with what happened, and the run ends with a summary. A
report that fails does not stop the others, with these exceptions, after which the
rest would fail too or go astray:

- the token, the certificate or a redirect is refused;
- something answers that is not FleetRune Cloud, such as a web page or a 404 of
  another server. That one report and the token went to that address: if you do not
  know it, revoke the token;
- the service fails for three reports in a row, or asks you to wait longer than two
  minutes.

Sending a report again is safe. The service recognises the same bytes and keeps
one copy, so after an interrupted run you run the same command again. Use the
same flags: with other ones the bytes differ, and the service answers that it
already has a scan from that time.

| Exit code of `fleetrune-upload` | What to do |
| --- | --- |
| 0 | nothing |
| 1 | read the output: at least one report needs you |
| 2 | fix the command or the list; nothing was sent |
| 3 | replace the token |
| 4 | read the message: run it again later, or correct the address |

## 6. Run it every night

[upload-nightly.sh](../../examples/upload-nightly.sh) runs
[nightly.sh](schedule.md) and then sends the results that it has just reported. Nothing is
scanned twice, so the service gets what you got: with your accepted findings, the marks of
exploited ones and the Composer packages that you choose to send.

You need the [folder](../start/install.md#one-folder-for-everything) `~/fleetrune` as for
`nightly.sh`. Copy `upload-nightly.sh`, `nightly.sh` and `check-sites.sh` from
`examples/` in the same clone of `next` to `~/fleetrune/scripts/`.
Make `~/fleetrune/upload-list.txt` from the results of a day.

<!-- docs-check: skip (your own results) -->
```sh
fleetrune-upload "$HOME/fleetrune/inventories/$(date +%F)" --sites-template > "$HOME/fleetrune/upload-list.txt"
```

Run it once by hand without `--send`. It checks all sites and shows what would be sent:

<!-- docs-check: skip (needs your own sites and data) -->
```sh
"$HOME/fleetrune/scripts/upload-nightly.sh" "$HOME/fleetrune" --url=https://cloud.example.com \
  --remove-composer --remove-reasons
```

Then put it into `crontab -e` **in place of the line for `nightly.sh`**, on one line. The
[line that fetches the data](schedule.md#with-cron-on-your-own-computer) stays:

<!-- docs-check: skip (crontab entry) -->
```text
30 6 * * *  "$HOME/fleetrune/scripts/upload-nightly.sh" "$HOME/fleetrune" --url=https://cloud.example.com --remove-composer --remove-reasons --token-file="$HOME/.config/fleetrune/cloud-token" --send
```

You get the same mail as from `nightly.sh`, and also one when something was not sent. When
nothing is new and all was sent, it prints nothing. `last-upload.txt` in the folder has what
the last upload said.

| Exit code | Meaning |
| --- | --- |
| 0, 3, 4, 5, 6 | everything on the list was sent. The number is [that of nightly.sh](schedule.md) |
| 1 | a site on the list was not sent, or a result is not on the list. The output says which, and why |
| 2 | nothing was sent: the check could not run or could not be compared, or the options or the list are missing |

What happens on a bad night:

- **A site could not be copied or scanned.** Its old result is not sent in its place. The others
  are sent, the output names the site, and the service keeps its last report with the date.
  Any [rematch after a failed copy](schedule.md#when-a-copy-fails) stays on your machine.
- **The data is old.** The results are sent, and they say so themselves.
- **The check could not run, or no site could be checked.** Nothing is sent, also when there
  are results from earlier the same day.
- **Another `nightly.sh` is running.** This one waits for it, then checks the sites itself.
- **The service does not answer.** The next night sends the results of that night. To try again
  at once, run the script again.

**Do not send a second scan with fewer options**, for example one without `accepted.json`.
The service says "not compared" about what such a report did not check, never "fixed". Nor can
it know whether you still accept a finding: it can show the finding as open, or as accepted
until the date that you gave earlier.

With several [levels](schedule.md), use `upload-nightly.sh` for one of them and `nightly.sh` for the
others. The [systemd unit](schedule.md#with-systemd-on-a-server) for the scan has no network on
purpose, and the token does not belong on a client's server:
[bring the results to your machine](schedule.md#bring-results-back-from-client-servers) and send
each server's directory of the day with `fleetrune-upload`.

**In a script of your own, never send from a directory that you use again every night.** The
report of a site that you renamed or took off the list is still there and is sent again. The
service says "already there", and the upload looks successful although nobody has scanned the
site. In a new directory the report is missing, and the upload says so with exit code 1.

`--send` on the command line is the only switch: no variable or file turns sending
on.

What you approved does not grow by itself. These wait for you, and the exit code
is 1:

- a report that is not in the list, such as a new site;
- a report with another label than in the list, or with a label that the list does
  not name;
- a report with Composer packages, when the command has neither
  `--include-composer` nor `--remove-composer`;
- a report with reasons of accepted findings, when the command has neither
  `--include-reasons` nor `--remove-reasons`. So when you make your first `accepted.json`,
  such reports wait until you have decided;
- a report in a format newer than this version of the program can show you.

A new plugin on a site you have approved is sent with the next report. That is
the point of the upload, but know it before you turn it on.

Two texts are not held back. With `--site`, for one report, there is no list that
says which label you expect, so a label that you add to the scan later is sent: add
`--remove-label` if that matters. And findings carry the titles and links of the
vulnerability data you scan with. If you write such a file yourself, its texts are
sent too.

In CI, store the token as a protected secret, pass it to this step only, and do
not run the step for pull requests from others.

## If something goes wrong

Find the words after the report name. For `not sent`, fix the problem
and preview again. For `not confirmed`, check the service before you
retry. Keep reports, tokens and service replies out of tickets.

### Command and destination

| Message | What to do |
| --- | --- |
| `a report or a directory of reports is required` / `give one report or one directory` | Give one inventory JSON file or the folder that holds the files. |
| `unknown flag or bad value` / `--url needs a value (--url=VALUE)` | Check `fleetrune-upload --help`. Give each value with its flag. |
| `--send needs --url=URL, the address of the service` / `--url must be an https address without a path, such as https://cloud.example.com` | Copy the service address. Leave off the path, query and fragment. Plain HTTP works only on this computer. |
| `--send needs --sites=FILE, which says which report belongs to which site` / `--site is for one report; a directory needs --sites=FILE` | For a folder, [make the upload list](#2-make-two-lists) and fill in the IDs. |
| `--send needs --site=ID, the site this report belongs to` / `--site must be the site id from FleetRune Cloud (26 letters and digits)` / `choose --site or --sites, not both` | For one file give the site's ID with `--site`. Check the label yourself. |
| `--details is for the preview only` / `--send, --print-body and --sites-template cannot be combined` | Preview with `--details` first. Print a body, make a template or send in separate runs. |
| `--print-body needs one report, not a directory` / `--sites-template needs a directory of reports` | Give one file for the body and a folder for the list. |
| `the combined WordPress data exceeds the limits of inventory 1.2` | The files together have over 500,000 records or their notices exceed 8,192 characters. Keep the report local. Do not cut a notice. |
| `choose --include-composer or --remove-composer, not both` / `choose --include-reasons or --remove-reasons, not both` | Make one choice for packages and one for reasons. Check the preview. |
| `plugins, themes and the findings about them cannot be left out` | Mark the whole report `skip` if these details must stay private. |

### Token

| Message | What to do |
| --- | --- |
| `no token: FLEETRUNE_CLOUD_TOKEN is not set and there is no --token-file` / `there are both FLEETRUNE_CLOUD_TOKEN and --token-file; use one of them` | Give the sending job one token source. For a preview leave out `--send`. |
| `there is a token on the command line, where other users and the shell history can see it` / `the token is never accepted as a flag` | Replace an exposed token. Give `--token-file` the path to the new one. |
| `does not hold a FleetRune Cloud token (frc_, 8 characters, _ and 40 characters)` / `the service did not accept the token` | Check the destination and copy a current collector token again. |
| `--token-file is not a readable regular file (a symbolic link is not followed)` / `belongs to another user` / `can be read or changed by other users` | Use a private file owned by the sending user with mode 0600. |
| `--token-file cannot be checked for safe permissions on this operating system` | Use `FLEETRUNE_CLOUD_TOKEN` in the sending job's private environment. |

### Files and labels

| Message | What to do |
| --- | --- |
| `not found or not readable` / `the directory could not be read` / `not a valid report` | Check the job's permissions. Run `fleetrune validate FILE` on the original inventory. |
| `there are no reports (*.json) in the directory` / `there are no usable reports (*.json) in the directory` | Give the dated folder itself. Check for readable inventories ending in lower-case `.json` and read any refusals above the message. |
| `more than 5,000 reports in the directory` | Split the folder and the list into smaller groups. |
| `--sites: names no site` / `invalid or invisible characters` | Save a UTF-8 list with one report per line. Use tabs between columns. |
| `a file with this name cannot be in a sites file; rename it` / `the first column must be the name of a report, such as acme.json, without a directory` | Use a simple name ending in `.json`. Copy the name into the first column. |
| `the second column must be the site id from FleetRune Cloud (26 letters and digits), or skip` / `no site id` | Replace every `SITE-ID` before sending. Mark reports to leave out with `skip`. |
| `the same report as line ...` / `the same site id as line ...` / `the same label as line ...` | Check both rows. Use each report, ID and label once. Letter case alone cannot distinguish files. |
| `not in the sites file` / `in the sites file, but not in the directory` | Compare the list with this run. Check the spelling and case of the file name and look for a failed scan. |
| `the sites file names no label for it, so a mixed-up file would not be noticed` / `has another label than the sites file says` | Verify the site first. Put its exact label after the ID. |
| `the report has no label, so a mixed-up file would not be noticed; scan with a label` | This warning allows sending. Give the site a label and scan again to check the mapping. |
| `another report has the same label, so it is not certain which site this is` | Give each site a distinct label in the scan list and scan again. |
| `has a list of Composer packages, and nobody has decided whether to send it` / `has reasons of accepted findings, and nobody has decided whether to send them` / `has a list of Composer packages and reasons of accepted findings, and nobody has decided whether to send them` | [Choose what to leave out](#4-leave-things-out) for each kind of data. |
| `a component scan has no site in FleetRune Cloud: upload a WordPress site scan instead` | Scan the installed site. Keep repository results local. |
| `the report has a newer format than this version of fleetrune-upload can describe` | Use an uploader that knows this format. Keep the original file. |
| `the details could not be removed` / `the report holds control or invisible characters that could change this terminal` | Keep the file private. Check the source of the inventory. Report a reproducible failure with made-up data. |
| `not sent: the file changed while the program was running` | The uploader could not read the same body again. Wait until the scan finishes and preview the finished files again. |
| `could not write the output` | Check free space and the receiving end of the pipe. Sending may have stopped part way through. |

### Replies and connection errors

| Message | What to do |
| --- | --- |
| `the service redirected to another address, which is never followed` / `the certificate of the service could not be verified` | Check the address, clock and certificate chain before trying again. |
| `the proxy asks for a login` / `the service could not be reached` | Check the sending job's network and proxy settings. |
| `the connection to the service was lost` / `the service did not answer in time` / `interrupted` / `the answer does not confirm that the report was stored` | Check which reports arrived. You can repeat the same command with the same files. |
| `the service asked to send less often` / `the service reported an error of its own` | Wait before retrying. Follow the delay in the message if given. |
| `the service refused the report as too large` | Check the service limit. Review what can be left out or keep this report local. |

| Message says | Reason |
| --- | --- |
| `this report was rematched locally on ...` | use the original inventory from `scan` or `scan-all`. The dates in the message identify the comparison and collection |
| `the service has no such site for this token` | the id is wrong, or the site is not assigned to this token's collector. The service does not say which |
| `the service already has a report of this site that is as new or newer` | you sent an older report, or the same scan with other flags. Scan again |
| `the service refused the report as invalid` | the service's reasons follow, marked as its words. If they are about the format (`schema_version`): [report formats](#report-formats). If they are about the date (`collected_at`): check the clock of the computer that made the scan, and scan again |
| `the answer is not one that FleetRune Cloud gives` | `--url` is wrong, or a proxy, login page or web server in front of the service answers |
| `has a label that scan-all may have numbered` | reports of `shop` and `shop-2` are only sent if both are there and made by FleetRune 0.2 or newer. Scan both again, or give them other labels |
| `not confirmed` | there was no clear answer, so the service may have stored the report. Run the same command again |

### Stopped early

| Message | What to do |
| --- | --- |
| `every other report would be refused too` | Check the token before sending the rest. |
| `the other reports would go to the same address` / `every other report would end the same way` | Check the address, proxy and certificate. Read the first failure above the counts. |
| `the limit counts for every report` / `the service does not seem to work now` | Wait before sending the remaining files. Check the delay in the service reply. |

All flags, limits and rules: [fleetrune-upload](../reference/cli/fleetrune-upload.md).
What a report can reveal:
[what can still be sensitive](../security/data-collection.md#what-can-still-be-sensitive).
