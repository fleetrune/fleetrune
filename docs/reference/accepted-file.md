---
title: "Accepted file"
description: "The format of the file for --accepted: fields, limits, how entries match findings, and what each mistake leads to."
weight: 85
---

# Accepted file

The file you edit with [`fleetrune accept`](cli/accept.md) or by hand for `fleetrune scan --accepted` and `scan-all --accepted`. How
to use it is in [accept findings you cannot fix](../guides/accept-findings.md); this
page has the rules. The JSON Schema (Draft 2020-12) is
[schemas/accepted-v1.json](../../schemas/accepted-v1.json), also built into the
program:

```sh
fleetrune schema accepted > "$HOME/fleetrune-accepted-v1.json"
```

Many editors check a JSON file against such a schema while you type. Do not add a
`$schema` field for it: FleetRune refuses fields it does not know.

## Fields

<!-- BEGIN GENERATED: schema-fields accepted -->

Findings somebody has reviewed and accepted, for fleetrune scan and scan-all `--accepted`. Edit the file with fleetrune accept or by hand. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `format` | string | yes | always `fleetrune-accepted` |  |
| `version` | string | yes | always `1.0` |  |
| `accepted` | array of object | yes | at most 5000 items | One entry per accepted finding. |

Fields of `accepted[]`. One advisory for one component. All fields except labels and accept\_exploited are required; there are no wildcards. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `accepted[].advisory_id` | string | yes | 1 to 200 characters; pattern `^[!-)+-~]+$` | advisory\_id of the finding, copied exactly. Not the CVE number. Wildcards are not supported. |
| `accepted[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `accepted[].slug` | string | yes | 1 to 200 characters; pattern `^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$` | slug of the finding, copied exactly, including upper and lower case. wordpress for core, vendor/package for a Composer package. |
| `accepted[].reason` | string | yes | 1 to 500 characters; a long pattern, see the schema file | Why the finding is accepted. One line. It appears in reports, also those for clients. |
| `accepted[].expires` | string | yes | exactly 10 characters; format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The last day the entry counts, in UTC. At most 12 months ahead. |
| `accepted[].labels` | array of string | no | 1 to 5000 items; each item: 1 to 100 characters, a long pattern, see the schema file | Limits the entry to sites with one of these labels (`--label`, or the label in scan-all). Left out: every site scanned with this file. |
| `accepted[].accept_exploited` | boolean | no |  | true: the entry also covers the finding when the vulnerability is known to be exploited (`--exploited`). Left out or false: it does not, and such a finding counts. |

<!-- END GENERATED -->

## How an entry matches

An entry covers a finding when all of these are true:

1. `advisory_id`, `component_type` and `slug` are exactly those of the finding. A finding
   that [several datasets report](matching.md#several-wordpress-datasets)
   can also be named by any entry in `also_reported`, including a Composer package.
2. The entry has no `labels`, or one of them is exactly the `--label` of the scan.
   Letter case and spaces count. For a site from `scan-all`, it is the label shown
   in the status line: the one in `--sites-file`, else one
   [made from the directory's path](cli/scan-all.md#labels-and-file-names), such as
   `bakery-public_html`. The order of the sites does not change it, but a second
   site with the same directory name does, and if the first site leaves the list, the
   second one can get its old label. Give a site that you name in `labels` a label of
   its own. When an entry accepts a finding through a label that `scan-all` made, a
   warning names the label.
3. The day of the scan, in UTC, is not after `expires`.
4. The finding is not marked as known to be exploited, or the entry has
   `"accept_exploited": true`. Only a scan with
   [`--exploited`](../guides/known-exploited.md#accepted-findings) marks findings.

On `next`, [`accept --accept-exploited`](cli/accept.md#choosing-the-entry) writes this field.

The installed version, severity and entry file play no part. An entry
for a plugin covers all its main files in one folder without a warning.
A separate installation with the same slug, such as a must-use plugin,
gets a warning. A Composer entry can also cover several versions of a
package or several WordPress files. A warning lists them so you can
check that the reason holds for each. You cannot accept them separately.

Give the sample entries 90 days from today in a temporary copy.
One decision for `agency-tools` marks both files in the inventory.

```sh
accepted=$(mktemp -d)/accepted.json
jq '.accepted[].expires = (now + 90 * 86400 | strftime("%Y-%m-%d"))' examples/accepted.json > "$accepted"
```

```console
$ fleetrune scan testdata/sites/standard --label=acme --advisories=testdata/advisories/sample-advisories.json --max-advisory-age=3650d --accepted="$accepted" --format=json 2>/dev/null | jq -r '.findings[] | select(.slug == "agency-tools" and .accepted != null) | .entry_id'
agency-tools/agency-tools-cli.php
agency-tools/agency-tools.php
```

When only the third point fails, the finding counts and is marked as having an
expired acceptance. When only the fourth fails, it counts and is marked as having a suspended
one. Informational notices can be accepted too. They never count
for `--fail-on`, accepted or not.

| Situation | What happens |
| --- | --- |
| The file is missing, not readable, not a regular file, over 1 MiB or over 5,000 entries | exit 2, no scan |
| The file is inside a directory to be scanned, also through a link or another spelling | exit 2, no scan |
| Broken JSON, an unknown field, the same field twice, a missing or `null` field | exit 2, no scan; the message names the entry |
| `expires` is more than 12 months ahead, or not a date | exit 2, no scan |
| `*` in `slug` or `advisory_id` | exit 2, no scan: there are no wildcards |
| Two entries for the same advisory and component that could both apply to one site (neither has labels, only one has, or they share a label) | exit 2, no scan; the message names both |
| `reason` is empty, or has only spaces or characters that cannot be seen | exit 2, no scan |
| `scan-all`: an entry names a label that you gave to more than one site | exit 2, no scan |
| An entry has expired | valid, without effect; the report and a warning say so |
| A finding is known to be exploited and its entry has no `accept_exploited` | valid, without effect; the report and a warning say so |
| An entry has `labels`, the scan has no `--label` | valid, not used; a warning says so |
| An entry covers findings of more than one installed component of a site | valid; a warning lists them |
| `scan-all`: an entry with `labels` accepts a finding of a site whose label `scan-all` made from the path | valid; one warning per run names those labels. Set them in `--sites-file` |
| An entry matched no finding | valid; a warning on stderr. After `scan-all`, only when it matched on no site |
| `--accepted` without `--advisories` | exit 2: there would be no findings to accept |

Entries are numbered from 1 in messages.

[`fleetrune validate FILE`](cli/validate-and-schema.md#fleetrune-validate) checks the
file without a scan and counts the entries that are current, expire within 30 days
or have expired. It cannot check where the file is, or that an entry matches a
finding.

An empty list (`"accepted": []`) is valid. The location rules are those of the
dataset: the file may be named through symbolic links, and the place of the file
at the end of them is what counts.

## What it changes in the output

With `--accepted`, the JSON has `schema_version` 1.1, and each finding has
`accepted`, `expired_acceptance` and `suspended_acceptance`
([inventory schema](inventory-schema.md#accepted-findings)). Without it there are no
such fields; `--exploited` and a Composer dataset also make it 1.1, and otherwise it is 1.0.

One entry can cover several findings. Every number in a report, a warning or a fleet
view counts findings, not entries; also `expired_acceptances` in the JSON and CSV of
the fleet views. Only `validate` on the accepted file itself counts entries.

It never changes a check's status, the list of components that could not be
checked, the facts about the dataset, or any exit code except 5.

## The same from the program

<!-- BEGIN GENERATED: help accepted -->

```text {class=flow}
Accepted findings

Some findings cannot be fixed: no fixed version exists, or the vulnerable
feature is not used. Record that decision in an accepted file:

  fleetrune scan ./example.com --advisories="$HOME/fleetrune/data/wordfence.json" \
    --accepted="$HOME/fleetrune/accepted.json" --fail-on=high

An accepted finding is never hidden. Every report lists it, with your reason
and the expiry date, in a section of its own, and the JSON marks it. It is not
counted as open and does not count for --fail-on.

To add, list or remove an entry, see 'fleetrune help accept'.

The file (schema: fleetrune schema accepted):

  {
    "format": "fleetrune-accepted",
    "version": "1.0",
    "accepted": [
      {
        "advisory_id": "00000000-0000-4000-8000-000000000001",
        "component_type": "plugin",
        "slug": "example-forms",
        "reason": "Uploads are switched off. Reviewed by the web team.",
        "expires": "2027-06-30"
      }
    ]
  }

  advisory_id     the finding's advisory ID, not its CVE number
  component_type  core, plugin, theme or composer
  slug            the component's folder name; wordpress for core; the package
                  name, such as acme/library, for composer
  reason          one line, at most 500 characters. It is printed in reports, also
                  in Markdown ones that clients may read
  expires         the last day the entry counts (UTC), at most 12 months ahead
  labels          optional list, such as ["acme", "bakery"]: only for sites
                  scanned with one of these labels. Without it the entry counts
                  for every site scanned with the file
  accept_exploited
                  optional: set by accept --accept-exploited. True accepts the finding although it
                  is known to be exploited. Without it such a finding counts (see 'fleetrune
                  help exploited')

Every field except the last two is required. An entry covers one advisory for one
component, in every installed version the advisory applies to. Components with
the same type and slug share it, such as a plugin folder and a must-use plugin
of the same name. A warning lists separate installations. A plugin decision
covers all entry files in one folder without a warning. A Composer decision
can still warn about several files it covers. There are no wildcards.

To check the file without a scan: fleetrune validate accepted.json

Finding the advisory ID: the text and Markdown reports link to it (in a
Wordfence link it is the part after /id/), and print it when the link does not
hold it. Or list what to copy from a saved inventory:

  jq '.findings | map({advisory_id, component_type, slug, title}) | unique' example.com.json

What happens when
  - the entry has expired: it has no effect. The finding counts again, and the
    report says when the acceptance expired. To renew it, review the finding
    and set a new date.
  - the vulnerability is, or later becomes, known to be exploited, and the scan
    has the --exploited list: the finding counts again, unless the entry says
    accept_exploited.
  - an entry matches nothing: a warning on stderr names it. Remove it when the
    finding was fixed.
  - an entry has labels and the scan has no --label: the entry is not used,
    the finding counts, and a warning says so.
  - two entries could apply to the same finding on one site, or a field is
    missing, unknown or wrong: the file is refused (exit code 2) and nothing
    is scanned. The same goes for a file that cannot be read, is larger than
    1 MiB or has more than 5,000 entries.

Keep the file outside every site directory. A scan refuses a file inside the
directory it scans, because a site could then accept its own findings. The
file is used only when you name it with --accepted; it is never searched for.

Accepting changes no check, no exit code other than 5, and nothing about
components that could not be checked. For a finding that several datasets
report, use the finding's advisory ID or any ID in also_reported. Use the
component type and slug that go with that ID.
```

<!-- END GENERATED -->
