---
title: "Brief and answer"
description: "The two formats for work with an AI assistant: what fleet brief writes and leaves out, what an answer looks like, and every rule of check-answer."
weight: 88
---

# Brief and answer

`fleetrune fleet brief` writes a brief: the findings of saved inventories without the names of
sites. `fleetrune fleet check-answer` reads a brief and the answer to it. How to use both is in
[work with an AI assistant](../guides/ai-assistant.md), the commands are in
[fleet](cli/fleet.md#brief). Both formats are version 1.0. The JSON Schemas are
[schemas/brief-v1.json](../../schemas/brief-v1.json) and
[schemas/answer-v1.json](../../schemas/answer-v1.json), also built into the program:

```sh
fleetrune schema brief > "$HOME/fleetrune-brief-v1.json"
fleetrune schema answer > "$HOME/fleetrune-answer-v1.json"
```

## How a brief is made

The program copies a fixed list of fields from each inventory, and each passes a rule of its own.
A field that is not on the list is left out, also one that a later version of FleetRune adds to
the inventory: a test (`TestEveryInventoryFieldIsDecided`) fails until somebody has decided about it.

| Value | Rule |
| --- | --- |
| Site | `site-01`, `site-02` and so on, in the order of a checksum of each inventory. Another set of inventories, or a new scan, gives other numbers |
| Component | Named only when it has a finding, with the name in the vulnerability data: lower case, at most 100 ordinary characters, else `(name left out)`. A Composer package of your own has no public advisory, so it is only counted |
| Version | Numbers, and usual words such as `beta` or `rc1`. Anything else is cut to the numbers it starts with and marked with `*` |
| Advisory ID, CVE number | Only in their usual form |
| Link | One pattern for each source, and only for the pages of Wordfence, GitHub and OSV |
| Severity, status, reason code | Only the words that FleetRune itself uses, else `other` |
| Dates | The day, without the time |
| Accepted finding | Whether, and until when. Never the reason |
| `attribution` | Copied as it is in the vulnerability data, because the licence requires that. It is the only free text |

A plugin with several main files counts once for each site, so the totals can be lower than
those of `fleet summary`, which counts a finding for each file.

`brief_id` is a checksum of the content. `check-answer` refuses a brief that was changed after
it was made, and `--names-for` and `--names-from` refuse inventories that do not make this brief. They make it
again and compare, so use the same files and the same version of FleetRune.

## What was not checked

`coverage.warnings` has one entry for each kind of gap, with the number of sites and their
IDs. An answer has to repeat each with its number.

| ID | Meaning |
| --- | --- |
| `inventories_not_read` | Files or folders that could not be read. Their sites are not in the brief at all. The exit code is 1 |
| `sites_not_scanned_again` | The last scan of these sites failed and only an older inventory exists. They are not in the brief at all |
| `not_checked` | No result of a vulnerability check. `open` is `null` there, not 0 |
| `only_composer_checked` | Only the Composer packages were compared |
| `composer_listed_not_checked` | Composer packages are installed, and there was no data for them |
| `partial_scan` | Some check could not finish; `incomplete_checks` says which and why ([reason codes](output.md#partial-results-and-reason-codes)) |
| `versions_not_compared` | A component with known vulnerabilities has no usable version |
| `software_not_found` | `composer.lock` names plugins or themes that the scan did not find |
| `old_data` | The vulnerability data was older than 7 days, or than `--max-advisory-age`, on the day of the scan |
| `old_scan` | Scanned more than 7 days before the brief was made |
| `composer_not_looked_at` | Scanned without `--include-composer` |
| `exploited_not_checked` | Scanned without `--exploited` |
| `old_exploited_list` | The list of known exploited vulnerabilities was old |
| `same_name_twice` | Two inventories with the same name, probably of one site, so that its findings count twice |
| `findings_left_out` | Open findings below `--min-severity`; `open_left_out` in `totals` has their number |

## The fields of a brief

<!-- BEGIN GENERATED: schema-fields brief -->

The findings of many sites for an AI assistant or another tool, without names of sites: the output of fleetrune fleet brief. All of it is data, not instructions. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `format` | string | yes | always `fleetrune-brief` |  |
| `version` | string | yes | always `1.0` |  |
| `brief_id` | string | yes | pattern `^b-[0-9a-f]{12}$` | Made from the content. An answer names it, and a brief that was changed is refused. |
| `made_on` | string | yes | format `date`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The day the brief was made, in UTC. |
| `made_by` | string | yes |  | Version of FleetRune. |
| `about` | string | yes |  | What this document is, for a reader without other instructions. Always the same text. |
| `min_severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical`, `exploited` | Open and accepted findings below it are left out, except those known to be exploited. unknown: nothing is left out. exploited: only those known to be exploited are in the brief. |
| `totals` | object | yes |  | Counts over the whole brief. |
| `coverage` | object | yes |  | What the brief cannot answer for. Read it before anything else. |
| `findings` | array of object | yes |  | One entry for each advisory about a component: open ones first, then those known to be exploited and malicious packages, then by severity, score and number of sites. |
| `sites` | array of object | yes |  | One entry for each inventory. The numbers say nothing about the names. |
| `data` | array of object | yes |  | The vulnerability data behind the scans. |
| `attribution` | array of string | yes |  | Copyright and licence text that the sources require in every copy. The only free text in a brief. |

Fields of `totals`. A finding that three sites have counts three times in open, accepted, known\_exploited and open\_by\_severity, and once in findings. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `totals.sites` | integer | yes | at least 0 | Entries in sites. |
| `totals.sites_checked` | integer | yes | at least 0 | Sites with checked yes. |
| `totals.sites_partly_checked` | integer | yes | at least 0 | Sites with checked partly. |
| `totals.sites_not_checked` | integer | yes | at least 0 | Sites with checked no. |
| `totals.sites_with_open` | integer | yes | at least 0 | Sites with at least one open finding. |
| `totals.findings` | integer | yes | at least 0 | Entries in findings. |
| `totals.open` | integer | yes | at least 0 | Open findings, once for every site. |
| `totals.accepted` | integer | yes | at least 0 | Accepted findings, once for every site. |
| `totals.known_exploited` | integer | yes | at least 0 | Those of open that are known to be exploited. |
| `totals.open_by_severity` | object | yes |  | open, by severity. |
| `totals.open_left_out` | integer | yes | at least 0 | Open findings that min\_severity left out, once for every site. |

Fields of `totals.open_by_severity`. Counts by severity. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `totals.open_by_severity.critical` | integer | yes | at least 0 | Critical. |
| `totals.open_by_severity.high` | integer | yes | at least 0 | High. |
| `totals.open_by_severity.medium` | integer | yes | at least 0 | Medium. |
| `totals.open_by_severity.low` | integer | yes | at least 0 | Low. |
| `totals.open_by_severity.unknown` | integer | yes | at least 0 | Informational notices, without a rating. |

Fields of `coverage`. Gaps in the brief. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `coverage.warnings` | array of object | yes |  | Each kind of gap that this brief has. Empty: every site was checked, with current data. |
| `coverage.incomplete_checks` | array of object | yes |  | Checks of the scans that could not finish, with the same cause in one entry. |

Fields of `coverage.warnings[]`. One kind of gap. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `coverage.warnings[].id` | string | yes | one of `inventories_not_read`, `sites_not_scanned_again`, `not_checked`, `only_composer_checked`, `composer_listed_not_checked`, `partial_scan`, `versions_not_compared`, `software_not_found`, `old_data`, `old_scan`, `composer_not_looked_at`, `exploited_not_checked`, `old_exploited_list`, `same_name_twice`, `findings_left_out` | Which kind. |
| `coverage.warnings[].count` | integer | yes | at least 1 | Number of sites. For inventories\_not\_read it is files and folders. |
| `coverage.warnings[].text` | string | yes |  | What it means. The same text in every brief. |
| `coverage.warnings[].sites` | array of string | yes | each item: pattern `^site-[0-9]{2,5}$` | The sites. Empty when they are not in the brief. |

Fields of `coverage.incomplete_checks[]`. One check with the same result on these sites. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `coverage.incomplete_checks[].check` | string | yes | one of `core`, `plugins`, `themes`, `composer`, `advisories`, `other` | Which check. |
| `coverage.incomplete_checks[].status` | string | yes | one of `partial`, `failed`, `other` | partial: the list may miss items. failed: there is no list. |
| `coverage.incomplete_checks[].reasons` | array of string | yes |  | Reason codes, as in an inventory. |
| `coverage.incomplete_checks[].sites` | array of string | yes | each item: pattern `^site-[0-9]{2,5}$` | The sites. |

Fields of `findings[]`. One advisory about one component. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].id` | string | yes | pattern `^f-[0-9a-f]{8}([0-9a-f]{8})?$` | The same for this component and advisory in every brief. |
| `findings[].component_type` | string | yes | one of `core`, `plugin`, `theme`, `composer`, `other` | What it is about. |
| `findings[].slug` | string | yes |  | Name of the component in the vulnerability data, in lower case; wordpress for core, vendor/package for a Composer package. |
| `findings[].advisory_id` | string | yes, nullable |  | The source's identifier; null when it has an unusual form. |
| `findings[].cve` | string | yes, nullable | pattern `^CVE-[0-9]{4}-[0-9]{4,12}$` | CVE number, when there is one. |
| `findings[].other_cves` | array of string | no | each item: pattern `^CVE-[0-9]{4}-[0-9]{4,12}$` | More CVE numbers of the same vulnerability. |
| `findings[].severity` | string | yes | one of `critical`, `high`, `medium`, `low`, `unknown` | The highest that a site reports. unknown: an informational notice. |
| `findings[].cvss` | number | yes, nullable | 0 to 10 | CVSS base score; null when there is none. |
| `findings[].exploited` | string | yes | one of `yes`, `not_listed`, `unknown` | yes: on the list of known exploited vulnerabilities. not\_listed: compared with the list on every one of these sites, and not on it. unknown: not compared on every site, or without a CVE number. |
| `findings[].exploited_since` | string | no | pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}$` | The day it came onto the list. |
| `findings[].ransomware` | boolean | no |  | true: the list says that ransomware campaigns use it. |
| `findings[].malicious` | boolean | no |  | true: the package is itself malware. Remove it, do not update it. |
| `findings[].link_left_out` | boolean | no |  | true: the page of the advisory is not at the link\_template in data. |
| `findings[].installed` | array of object | yes | at least 1 item | The installed versions, open ones first. |

Fields of `findings[].installed[]`. One installed version and the sites that have it. The finding is open there, unless accepted\_until is set. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `findings[].installed[].version` | string | yes |  | Installed version. A \* stands for text that was left out: 2.1.0\* for 2.1.0-acme. |
| `findings[].installed[].fixed_version` | string | yes, nullable |  | Lowest version that fixes this finding; null when the advisory lists none. |
| `findings[].installed[].update_to` | string | no |  | Version that fixes all findings of the component that have a fix. Left out when the inventory does not say it: then take the highest fixed\_version of the component. |
| `findings[].installed[].branch_fix` | boolean | no |  | true: fixed\_version is a fix for its own branch only. |
| `findings[].installed[].low_confidence` | boolean | no |  | true: the plugin has its own update source and may be another product with the same name. |
| `findings[].installed[].update_with_composer` | boolean | no |  | true: Composer installed this plugin or theme, so it is updated there. |
| `findings[].installed[].development_package` | boolean | no |  | true: a Composer package for development, which should not be on a live site. |
| `findings[].installed[].accepted_until` | string | no |  | Accepted: the last day, in UTC. unknown when the date is not valid. |
| `findings[].installed[].acceptance_expired` | string | no |  | It was accepted until this day and counts again. |
| `findings[].installed[].acceptance_suspended` | boolean | no |  | true: it was accepted, but is now known to be exploited and counts again. |
| `findings[].installed[].sites` | array of string | yes | at least 1 item; each item: pattern `^site-[0-9]{2,5}$` | The sites. |

Fields of `sites[]`. One inventory. Components without a finding are only counted. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `sites[].id` | string | yes | pattern `^site-[0-9]{2,5}$` | Number of the site in this brief. Another brief can give it another number. |
| `sites[].scanned` | string | yes |  | The day of the scan, in UTC. |
| `sites[].checked` | string | yes | one of `yes`, `partly`, `no` | yes: everything the scan lists was compared with vulnerability data that was current then. partly: something was not, see coverage. no: nothing was. |
| `sites[].wordpress` | string | yes, nullable |  | Version of WordPress; null when unknown. |
| `sites[].plugins` | integer | yes, nullable | at least 0 | Number of plugins; null when the list could not be read. |
| `sites[].themes` | integer | yes, nullable | at least 0 | Number of themes; null when the list could not be read. |
| `sites[].composer_packages` | integer | yes, nullable | at least 0 | Number of Composer packages; null when the scan has no list. |
| `sites[].open` | integer | yes, nullable | at least 0 | Open findings in this brief; null when the site was not checked. |
| `sites[].accepted` | integer | yes, nullable | at least 0 | Accepted findings in this brief; null when the site was not checked. |
| `sites[].not_compared` | integer | no | at least 0 | Components with known vulnerabilities whose version could not be compared. Left out when 0. |
| `sites[].not_found` | integer | no | at least 0 | Plugins and themes that composer.lock names and the scan did not find. Left out when 0. |

Fields of `data[]`. One source of vulnerability data. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `data[].covers` | string | yes | one of `wordpress`, `composer`, `exploited` | wordpress: core, plugins and themes. composer: Composer packages. exploited: the list of known exploited vulnerabilities. |
| `data[].source` | string | yes |  | Name of the source. |
| `data[].oldest` | string | yes |  | Download day of the oldest copy that a scan used. |
| `data[].newest` | string | yes |  | Download day of the newest copy that a scan used. |
| `data[].sites` | integer | yes | at least 0 | Number of sites that were compared with it. |
| `data[].link_template` | string | yes, nullable |  | Address of an advisory's page, with {advisory\_id} for the identifier; null when there is none. |

<!-- END GENERATED -->

## The fields of an answer

<!-- BEGIN GENERATED: schema-fields answer -->

What an AI assistant or another tool writes about a brief, for fleetrune fleet check-answer. It names findings and sites by ID only: FleetRune adds names, versions and links from the brief. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `format` | string | yes | always `fleetrune-answer` |  |
| `version` | string | yes | always `1.0` |  |
| `brief_id` | string | yes | pattern `^b-[0-9a-f]{12}$` | brief\_id of the brief that this answer is about. |
| `totals` | object | yes |  | Copied from totals of the brief. |
| `summary` | string | yes | 1 to 4000 characters | The most important things in a few sentences. |
| `batches` | array of object | yes | at most 1000 items | Work that belongs together, the most urgent first. Every open finding is in exactly one batch for each site where it is open. Accepted findings are in none. Empty when nothing is open. |
| `coverage` | array of object | yes |  | Every warning of the brief's coverage, none left out. |

Fields of `totals`. Five numbers of the brief. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `totals.sites` | integer | yes | at least 0 | totals.sites |
| `totals.findings` | integer | yes | at least 0 | totals.findings |
| `totals.open` | integer | yes | at least 0 | totals.open |
| `totals.accepted` | integer | yes | at least 0 | totals.accepted |
| `totals.known_exploited` | integer | yes | at least 0 | totals.known\_exploited |

Fields of `batches[]`. One piece of work. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `batches[].title` | string | yes | 1 to 120 characters | A short heading. |
| `batches[].action` | string | yes | one of `update`, `remove`, `replace`, `investigate`, `accept`, `wait` | What to do. update needs a listed fix for every finding on every site of the batch. |
| `batches[].findings` | array of string | yes | at least 1 item; each item: pattern `^f-[0-9a-f]{8}([0-9a-f]{8})?$` | IDs of findings. |
| `batches[].sites` | array of string | no | at least 1 item; each item: pattern `^site-[0-9]{2,5}$` | IDs of sites. Left out: all sites where the findings are open. |
| `batches[].site_count` | integer | yes | at least 1 | Number of different sites where the findings are open, within sites when that is given. |
| `batches[].text` | string | yes | 1 to 2000 characters | Why, and what to watch for. Versions exactly as in the brief, no other number with a point, no web addresses. |

Fields of `coverage[]`. A warning of the brief. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `coverage[].id` | string | yes |  | id of the warning. |
| `coverage[].count` | integer | yes | at least 1 | count of the warning. |

<!-- END GENERATED -->

## What check-answer checks

The answer has to be valid JSON in UTF-8 of at most 1 MiB, with exactly the fields above. Unknown
fields and fields given twice are refused. Then:

- `brief_id` and the five numbers in `totals` are those of the brief.
- Every finding and site in a batch exists, and none is listed twice.
- Every open finding is in a batch, for each of its sites, and not in two. Findings that are
  accepted on all their sites are in none.
- `site_count` is the number of different sites where the findings of the batch are open.
- `update` is used only where a fixed version is listed, and not for a package that is itself malware.
- `coverage` has every warning of the brief with its number, and no other.
- Every CVE number, advisory ID, site and finding named in a text is in the brief, and in the
  text of a batch it belongs to that batch. The same goes for every number with a point in it: it has
  to be a version or a score from there.
- No text has a web address. FleetRune adds the links of the advisories itself.

Not checked: whether the order is sensible, whether `accept` is justified, whether a sentence
without numbers is true, and what the assistant says outside the file. A wrong whole number, such as
"on 12 sites" in a text, is not noticed either; the work list shows the right one next to it.

Problems are listed with the number of the batch, all in one run, and the exit code is 4.

## Text from the assistant

`summary`, `title` and `text` are shown in the work list as untrusted text: without control
characters and invisible characters, and in Markdown with everything escaped, so that they cannot
change the terminal, add links or look like another part of the document. Versions, severities,
links, sites and the part "Not checked" come from the brief, not from the answer.

## The same from the program

<!-- BEGIN GENERATED: help brief -->

```text {class=flow}
Usage: fleetrune fleet brief FILES-OR-DIRS... [flags]
       fleetrune fleet brief FILES-OR-DIRS... --names-for=BRIEF
       fleetrune fleet check-answer BRIEF ANSWER [flags]

For working with an AI assistant, or another tool outside your computer, without
giving it the names of your clients. FleetRune itself has no AI in it and sends
nothing anywhere: you decide who gets the brief.

fleet brief prints the findings of saved inventories in a small document:
  - Sites are site-01, site-02 and so on, in an order that says nothing about
    their names. No label, file name, path or reason of an accepted finding.
  - Only components with a finding are named, by the name in the public
    vulnerability data. The others are counted.
  - The same finding on many sites is one entry. Those known to be exploited
    come first, then the worst.
  - The part coverage says what was not checked, and on which sites.
  --format=json|markdown   json (default) is what check-answer reads
  --min-severity=LEVEL     a smaller brief; the levels are those of fleet
                           findings. What is left out is counted in the brief
  --names-for=BRIEF        prints which site is which in a brief you made, from
                           the same inventories. Keep that list to yourself

fleet check-answer compares what the assistant wrote with the brief: every ID
exists, every open finding is in a batch for each of its sites and only once, the
counts are right, no coverage warning is left out, and the texts name no CVE
number or version that the brief does not have. It cannot tell whether the
advice is good. "-" in place of ANSWER reads it from standard input.
  --work-list              prints the answer as a list of work, with versions,
                           fixes and links from the brief
  --names-from=FILE-OR-DIR the same with the real names of the sites, from the
                           inventories the brief was made from. May be repeated.
                           Keep this output to yourself
  --format=text|markdown   for the work list

Neither command prints a name of a site or an inventory, also not in an error,
unless you ask with --names-for or --names-from. These two work only in a
terminal, so that an assistant which runs them does not get the names. Other
commands do print names.

Example:
  fleetrune fleet brief "$HOME/fleetrune/inventories/2026-12-15" > brief.json
  # give brief.json to the assistant, which writes answer.json
  fleetrune fleet check-answer brief.json answer.json
  fleetrune fleet check-answer brief.json answer.json \
    --names-from="$HOME/fleetrune/inventories/2026-12-15"

The format of the answer: fleetrune schema answer. A skill that tells Claude Code
and Codex how to do this: https://docs.fleetrune.com/guides/ai-assistant/
```

<!-- END GENERATED -->
