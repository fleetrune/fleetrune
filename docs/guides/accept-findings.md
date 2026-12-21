---
title: "Accept findings you cannot fix"
description: "Record a finding as reviewed and accepted, with a reason and an end date, so it stops failing a pipeline but stays in every report."
weight: 80
---

# Accept findings you cannot fix

Some findings stay after every update. No fixed version exists, or the
vulnerable feature is switched off, or the advisory is about another plugin with
the same folder name. With `--fail-on` such a finding fails every run, and
people learn to ignore the result.

Write the decision down instead. `--accepted=FILE` takes a list of findings that
somebody has reviewed, each with a reason and an end date. An accepted finding:

- stays in every report, in a section of its own, with the reason and the date;
- is not counted as open, and does not count for `--fail-on`;
- counts again from the day after its end date, or when the vulnerability is
  [known to be exploited](#known-exploited-vulnerabilities).

Needs FleetRune 0.2 or newer. For 0.1 there is a
[filter for CI](../start/upgrade.md#lists-for-accepted-gatejq).

## Record a decision

On Linux and macOS, use [`fleetrune accept`](../reference/cli/accept.md).
Start with a saved inventory. Here the sample scan exits 1
because one plugin has no version. The sample data has fixed dates.
Use the long age limit only for the sample.

```sh
fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --format=json > "$HOME/fleetrune-acme.json"
mkdir -m 700 "$HOME/decisions"
file="$HOME/decisions/accepted.json"
id=00000000-0000-4000-8000-000000000010
end=$(date -u +%F)
fleetrune accept --file="$file" --from-report="$HOME/fleetrune-acme.json" --advisory="$id" \
  --reason="The web server blocks the settings page." --expires="$end" --by="Web team"
fleetrune accept --file="$file" --list
fleetrune validate "$file"
```

This creates a file with one entry for `agency-tools` on `acme`. It
covers both plugin files through today in UTC. The reason ends with "Reviewed by Web team."
Leave out `--by` to omit that sentence. The whole line goes into reports.

Use the same file for the next scan. To withdraw this decision, give
`--remove` with the same inventory and advisory ID.

```sh
fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$file"
fleetrune accept --file="$file" --remove --from-report="$HOME/fleetrune-acme.json" --advisory="$id"
```

For either action you can replace `--from-report` with
`--site=acme --type=plugin --slug=agency-tools`. If the advisory matches
several components in the report, add `--type` and `--slug` to choose one.
When adding without a report, give the [local data](#known-exploited-vulnerabilities)
to check for exploitation.

Use `--all-sites` only if the decision applies everywhere you use this file.
With `--remove` it selects an entry without labels. Removing one label
keeps any others. Review the reason before renewing an expired entry.
Remove it first, then add a new one. The last day can be today in UTC
or up to 12 months ahead.

## Find the advisory ID

An entry names one advisory for one component. You need three values from the
finding: `advisory_id`, `component_type` and `slug`. Take them from a saved
inventory:

```console
$ jq -r '.findings[] | [.severity, .component_type, .slug, .advisory_id] | @tsv' "$HOME/fleetrune-acme.json" | sort -u
critical	plugin	acme-premium	00000000-0000-4000-8000-000000000011
high	plugin	agency-tools	00000000-0000-4000-8000-000000000010
low	theme	agency-base	00000000-0000-4000-8000-000000000012
medium	core	wordpress	00000000-0000-4000-8000-000000000009
medium	core	wordpress	00000000-0000-4000-8000-000000000015
```

Without `jq`: the ID is part of the link under each finding in a text or Markdown
report. In a Wordfence link it is the part between `/id/` and the question mark.
When the link does not contain the ID, the report prints it next to the finding.
The CVE number is not the ID: one CVE can have several advisories, and some
advisories have no CVE.

## Write the file

You can also write the file by hand or with `jq`. This works on Windows
and with releases that have no `accept` command.

[examples/accepted.json](../../examples/accepted.json) lists two of the advisories
above. The dates are examples. Below we set new dates in a copy.

```json
{
  "format": "fleetrune-accepted",
  "version": "1.0",
  "accepted": [
    {
      "advisory_id": "00000000-0000-4000-8000-000000000010",
      "component_type": "plugin",
      "slug": "agency-tools",
      "reason": "The settings page is blocked at the web server. Reviewed by the web team.",
      "expires": "2027-06-30"
    },
    {
      "advisory_id": "00000000-0000-4000-8000-000000000011",
      "component_type": "plugin",
      "slug": "acme-premium",
      "reason": "Our licensed copy has the vendor's patch under the old version number.",
      "expires": "2027-03-31"
    }
  ]
}
```

- **`reason`** says why, for whoever reads it in half a year. It is one line of
  at most 500 characters, and it is printed in reports. Clients may read it
  ([more](#what-clients-see)).
- **`expires`** is the last day the entry counts, in UTC. It can be at most 12
  months ahead, so every decision is looked at again at least once a year.
- **`labels`** is optional. With `"labels": ["acme"]` an entry counts only for a site
  scanned with `--label=acme`. The spelling must be the same, also in upper and
  lower case. Without `labels` an entry counts for every site you scan with the file.

A finding about a [Composer package](check-composer-packages.md) has
`"component_type": "composer"` and the package name as `slug`, such as
`vlucas/phpdotenv`. When one finding comes from both datasets, an entry for the plugin or
for the package covers it. Such an entry matches only in a scan with `--include-composer` and the
Composer dataset; in any other scan the "matched nothing" warning below says that the packages were
not checked.

For [several WordPress files](../reference/matching.md#several-wordpress-datasets),
use the finding's ID or an ID in `also_reported`. For a decision without
a report, repeat `--advisories` to check the ID in every file.

Every rule is in the [file reference](../reference/accepted-file.md).

### Start with jq

Let `jq` start the file from the inventory. This prepares an entry for 90 days.
The reason is empty, and FleetRune refuses the file until you have written one:

```sh
jq '{format: "fleetrune-accepted", version: "1.0", accepted: ([.findings[]
  | select(.slug == "agency-tools")
  | {advisory_id, component_type, slug, reason: "",
     expires: (now + 90 * 86400 | strftime("%Y-%m-%d"))}] | unique)}' "$HOME/fleetrune-acme.json" > "$HOME/fleetrune-accepted.json"
```

Check the file before you use it:

<!-- docs-check: exit 4 (the reason is still empty) -->
```console
$ fleetrune validate "$HOME/fleetrune-accepted.json"
fleetrune: error: fleetrune-accepted.json: invalid: entry 1 (plugin agency-tools): reason: must be [...]
```

When it is right, the line says how many entries are current, expire within 30 days or
have expired. Give the sample entries 90 days from today in a temporary copy.

```sh
accepted=$(mktemp -d)/accepted.json
jq '.accepted[].expires = (now + 90 * 86400 | strftime("%Y-%m-%d"))' examples/accepted.json > "$accepted"
```

```console
$ fleetrune validate "$accepted"
accepted.json: valid accepted file (2 entries: 2 current)
```

Keep the file outside every site, for example in `~/fleetrune/`. FleetRune refuses
a file inside the directory it scans: whoever can write to a site could then
accept its findings.

## Scan with it

```console
$ fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" --fail-on=high
[...]
VULNERABILITIES
  3 possible known vulnerabilities in 2 components: 2 medium, 1 low; 2 accepted (1 critical, 1
  high).
[...]
ACCEPTED FINDINGS (2)
  Reviewed and accepted in the file given with --accepted. These findings are not counted above and
  never trigger --fail-on, but the affected code is still installed.

  critical*     acme-premium (plugin) 3.1.0 · fixed in 3.2.0
                Unauthenticated Remote Code Execution
                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000011?source=api-prod
                accepted until [...]: Our licensed copy has the vendor's patch under the old
                version number.
[...]
fleetrune: --fail-on=high: none open at or above high; 2 accepted and not counted
```

The two entries cover two findings. The headline and `--fail-on` message
count the advisory on `agency-tools` once. The inventory JSON keeps a record
for each of the two plugin files. An entry names a type and a slug, so it
covers every installed component that has both. Several entry files in one
plugin folder are one plugin and give no warning. When the slug matches
separate installations, such as a plugin in two places, the scan warns and
lists them: check that your reason is true for each.

The exit code is 1 here, not 5: the scan is partial because of a plugin without a
version. Accepting changes nothing about that. A component that
[could not be checked](../reference/matching.md#severity-confidence-and-undetermined)
has no finding to accept.

### Checked by hand, and the scan stays partial

For a Composer branch, see [checking a branch by hand](check-composer-packages.md#check-a-branch-by-hand).

Here that plugin is `cache-control`, a must-use plugin without a `Version:` header, and the data has an
advisory for a plugin with that slug. When you have checked it by hand and found nothing to do, the
scan still cannot know that. There is no entry for it, and no flag that leaves one component out: every
scan of the site ends with 1, and the report says "could not be checked" each time. What that does:

- **The CI templates** pass the job with a warning, "Passed, but the scan is partial", on every run.
  A finding that counts for `FAIL_ON` still fails it.
- **`nightly.sh`** names the site as partly checked on its first run, and after that only when less
  is checked than the time before.
- **`fleet findings --fail-on`** ends with 1 for the site, and `fleet diff --fail-on` only when the gap is new.

To make the scan complete, change the file, not the check:

- **It is your own code** and only shares the name of a public plugin: give the file a name of its own,
  such as `acme-cache-control.php`. No advisory then matches it.
- **It is the public plugin**, copied into `mu-plugins`: put its own header back, with the
  `Version:` of the release that it is, so that it is compared like any other.
- Otherwise live with exit code 1, and keep a note of what you checked and when, outside FleetRune.
  Check again when the data has a new advisory for that slug.

Both changes were tried on a copy of the sample site: the scan then ends with 0.

One file can serve all your sites. `scan-all` checks that it is outside every one
of them. Give each site that you name in `labels` a label of its own in the sites
file; two sites with that label stop the run:

<!-- docs-check: skip (real site list and dataset) -->
```sh
fleetrune scan-all --out="$HOME/fleetrune/inventories/$(date +%F)" --sites-file="$HOME/fleetrune/sites.txt" \
  --advisories="$HOME/fleetrune/data/wordfence.json" --accepted="$HOME/fleetrune/accepted.json" --fail-on=medium
```

With Wordfence data, `--fail-on=medium` is of use only with an accepted file:
CVE-2017-14990 (medium) is in every WordPress version and
[has no fix](../reference/matching.md#findings-without-a-fix). Accept it once,
without labels: [a command writes the entry](shared-hosting.md#the-finding-that-every-site-has).

## Known exploited vulnerabilities

In FleetRune 0.6.0 and later, `accept --from-report` stops before writing
if the finding is marked as exploited (exit 2). Check the affected
version and the reason again. Use a report made with `--exploited`.

Without a report, give the same files you use for the scan. This
example stops before writing. The advisory for `agency-tools` has a
CVE on the sample list. The edit checks the supplied files regardless
of age. Use fresh files for your own decisions.

```sh
data=testdata/advisories
```

<!-- docs-check: exit 2 (known exploitation) -->
```sh
fleetrune accept --file="$file" --site=acme --type=plugin --slug=agency-tools \
  --advisory=00000000-0000-4000-8000-000000000010 \
  --advisories="$data/sample-advisories.json" \
  --exploited="$data/sample-exploited.json" \
  --reason="The web server blocks the settings page." --expires="$end"
```

Use a Composer dataset for a package. You can give both datasets.
FleetRune checks all CVEs of the matching records. It reads only the
files you name. If it cannot check exploitation, it prints a note and
can still save the decision. Repeat the scan with current data and
`--exploited`, then use `--from-report` to check the finding before
accepting it. A missing CVE on the list cannot rule out attacks.

If you still accept the risk, add `--accept-exploited` to the command
that records the decision. It writes `"accept_exploited": true`.
The same flag works when you give the component yourself. It covers
later exploitation too. Leave it out when removing a decision.

With `--exploited=FILE`, a scan knows which vulnerabilities attackers are
[known to use](known-exploited.md). An entry does not cover such a finding: it counts, also
when the vulnerability got on that list after you wrote the entry. The report and a warning
say so:

```console
$ fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" --exploited=testdata/advisories/sample-exploited.json --format=json > /dev/null
[...]
fleetrune: warning: acme: an accepted finding is known to be exploited, so it counts: plugin agency-tools, 00000000-0000-4000-8000-000000000010 (CVE-2026-90010)
```

To change an existing decision, remove it and record it again with
`--accept-exploited` after review. Keep the same scope. You can also set
`"accept_exploited": true` in the file. Without `--exploited` nothing changes.

## When an entry expires or is no longer needed

- **Ends soon.** `fleet summary` names the acceptances that end within 30 days.
  [nightly.sh](schedule.md#when-a-mail-comes) says nothing until one has ended.
- **Expired.** The finding counts again, `--fail-on` fails again, and the report
  says when the acceptance expired. Look at the finding again: a fix may exist by
  now. To go on accepting it, change the reason and the date.
- **Matched nothing.** After a plugin was updated or removed, its entry has
  nothing left to do. A warning on stderr names it, so you can delete it.
  `scan-all` warns only when no site of the run needed the entry.

  ```console
  $ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" --format=json > /dev/null
  [...]
  fleetrune: warning: accepted file: matched nothing: entry 1 (plugin agency-tools, 00000000-0000-4000-8000-000000000010), entry 2 (plugin acme-premium, 00000000-0000-4000-8000-000000000011)
  ```

  An entry about a Composer package that no scan of the run could check is not a reason to
  delete it. The warning says why instead:

  ```sh
  jq '.accepted = [.accepted[0] + {component_type:"composer", slug:"vlucas/phpdotenv", advisory_id:"GHSA-0000-0000-0001"}]' "$accepted" > "$HOME/fleetrune-composer.json"
  ```

  ```console
  $ fleetrune scan testdata/sites/bedrock --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$HOME/fleetrune-composer.json" --format=json > /dev/null
  fleetrune: warning: accepted file: matched nothing: entry 1 (composer vlucas/phpdotenv, GHSA-0000-0000-0001; Composer packages were not checked: scan with --include-composer and a Composer dataset)
  ```

- **Update the component later.** An entry does not name a version. It counts for
  every version the advisory applies to, so an update that does not fix the problem
  does not need a new entry.

An error in the file stops the scan with exit code 2. FleetRune never scans
without the file, because you would not notice that it was missing.

## Over the whole fleet

`fleet summary` and `fleet findings` show accepted findings apart from the open
ones. `fleet diff` says which findings were accepted between two scans, and which
acceptances expired, were withdrawn or were suspended because the vulnerability is now
known to be exploited.

`summary`, `find` and `findings` judge an acceptance by today's date, not by the
date of the scan. So an old inventory can show more open findings than the report
that was made with it.

## What clients see

Markdown reports and fleet views print the reason as you wrote it. Write it for
that reader: no names, no internal hosts, and no description of how the problem
could be used. The file itself names problems you have not fixed, so keep it as
private as the reports.

## Who may change the file

Whoever can change the file can stop a finding from failing a pipeline. They
cannot hide it: it stays in every report. Keep the file in version control and
review changes to it. In CI, [keep it where a pull request cannot change
it](ci.md#accept-a-finding-you-have-reviewed).

## Next

- [Work with an AI assistant](ai-assistant.md), which can draft an entry. The decision and the reason are yours.
- [File reference](../reference/accepted-file.md): every field and rule.
- [Run it in CI](ci.md#accept-a-finding-you-have-reviewed).
- [How to read a report](../start/read-a-report.md#accepted-findings), for
  the people who receive it.
