---
title: "Advisory dataset"
description: "The dataset file that scans read: format, how the Wordfence feed and the OSV export are converted, and what was checked against the real data."
weight: 80
---

# Advisory dataset

The file that `fleetrune-advisories` writes and `fleetrune scan --advisories`
reads. It is plain JSON with a published schema, so you can check it, and you
can produce it [from another source](../contributing/adding-a-source.md). To get one, see
[get vulnerability data](../guides/vulnerability-data.md) and
[check Composer packages](../guides/check-composer-packages.md). The list for `--exploited` is
[another file](exploited-list.md).

For a [local plugin advisory](../guides/premium-and-custom-plugins.md#keep-a-local-advisory-file),
use the same schema and reader. On `next`, [check several WordPress files](matching.md#several-wordpress-datasets)
in one scan. Give each a distinct `source` and keep its own dates and notice.

## The dataset format

`fetched_at` is the download time. For a local conversion, set it with
[`--fetched-at`](cli/fleetrune-advisories.md#convert). Otherwise it comes
from the input file's modification time, at most the time of conversion.
The dataset stores the time alone. Keep a record of how you got it.

Format `fleetrune-advisories`. Version `1.0` is about WordPress core, plugins and themes, and
version `1.1` [can be about Composer packages](#datasets-about-composer-packages) instead. One JSON object; the reader
streams it and refuses files over 256 MiB or 500,000 records. Unknown
fields anywhere make it invalid. So does an empty list of records: every site would look as if
nothing were known against it.

An annotated record from `testdata/advisories/sample-advisories.json` (JSON
has no comments; the `//` lines are explanation):

<!-- docs-check: skip (annotated input record) -->
```text
{
  "format": "fleetrune-advisories",      // constant
  "version": "1.0",                      // readers accept 1.x
  "source": "wordfence",                 // [a-z][a-z0-9_-]{0,63}; shown in reports
  "feed_updated_at": "2026-12-14T06:00:00Z",  // newest record change in the feed, or null
  "fetched_at": "2026-12-15T00:00:00Z",  // when it was downloaded; staleness uses both times
  "attribution": "Vulnerability data: Wordfence Intelligence. Copyright 2012-2026 Defiant Inc. ...",
                                         // up to 8,192 characters; copied into every report
  "records": [
    {
      "id": "00000000-0000-4000-8000-000000000001",  // source's advisory ID, printable ASCII, <= 200
      "type": "plugin",                  // core | plugin | theme
      "slug": "acme-forms",              // plugin/theme folder name; "wordpress" for core
      "title": "Acme Forms <= 2.3.1 - Unauthenticated Stored Cross-Site Scripting via form label",
                                         // <= 300 characters, no control characters
      "cve": "CVE-2026-90001",           // or null
      "cvss": 6.1,                       // 0-10 or null
      "severity": "medium",              // unknown (informational notice) | low | medium | high | critical
      "affected": [                      // 1 to 1,024 ranges; matched if the version is in any
        {"from": "", "from_inclusive": false,       // "" = open bound (any version)
         "to": "2.3.1", "to_inclusive": true}
      ],
      "fixed_versions": ["2.3.2"],       // every patched version, ascending, at most 1,024; [] if none
                                         // not used for matching; see How matching works
      "reference": "https://www.wordfence.com/threat-intel/vulnerabilities/id/...?source=api-prod"
                                         // https URL or ""; the only link reports print
    }
  ]
}
```

A range with both bounds empty covers every version. A dataset written by an
earlier 0.1 pre-release build (with `fixed_version` instead of
`fixed_versions`) is refused as invalid; recreate it with `fetch` or `convert`.

### Datasets about Composer packages

They have version `1.1`, which adds these fields, all required there and none allowed in 1.0:

- `covers`, in the header before `records`: `composer`, or `wordpress` for what 1.0 is about.
  A dataset covers one of them, so a scan always knows what was checked and what was not.
- `type` is `composer`, and `slug` the package name in lower case.
- `other_cves`: more CVE numbers of the same advisory.
- `affected_versions`: single versions, next to the ranges in `affected`.
- `incomplete`: `true` when the source said more than the format can hold. A version that
  such a record does not call affected is undetermined, never safe.
- `malicious`: `true` when the package itself is malware.

Versions are compared [as Composer does](matching.md#composer-packages). FleetRune 0.1 refuses
version 1.1. `fleetrune-advisories` still writes Wordfence datasets as 1.0.

[`fleetrune-advisories inspect FILE`](cli/fleetrune-advisories.md#inspect) validates a file with the same
reader the scanner uses.

## Fields

Every field is required; `null` is allowed where the table says so. The tables
are made from [schemas/advisories-v1.json](../../schemas/advisories-v1.json), which
`fleetrune schema advisories` prints.

<!-- BEGIN GENERATED: schema-fields advisories -->

Normalized vulnerability advisories written by fleetrune-advisories and read, as a stream, by the offline scanner. A dataset covers either WordPress (core, plugins and themes) or Composer packages. Version 1.0 files are about WordPress and lack the fields marked "Since 1.1"; version 1.1 files have all of them. Header fields come before "records", and "records" is the last member. Field limits and grammars are the inventory's (schemas/inventory-v1.json), so every value the reader accepts can be copied into an inventory; free-text lengths are counted in Unicode code points in both the reader and this schema. Readers also remove control and bidi characters from title and attribution and replace a reference that is not a valid https URL by ""; files written by fleetrune-advisories already satisfy this schema. A file over 256 MiB (policy.MaxAdvisoryBytes) is refused regardless of content. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `format` | string | yes | always `fleetrune-advisories` |  |
| `version` | string | yes | pattern `^1\.[0-9]{1,6}$` | Format version. Readers accept major version 1 only. |
| `covers` | string | no | one of `wordpress`, `composer` | Since 1.1. What the records are about: "wordpress" is core, plugins and themes, "composer" is Composer packages. A 1.0 file covers "wordpress". |
| `source` | string | yes | at most 64 characters; pattern `^[a-z][a-z0-9_-]{0,63}$` | Feed the records came from, e.g. "wordfence". |
| `feed_updated_at` | string | yes, nullable | at most 64 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | Newest update time reported by the feed (RFC 3339, UTC with a literal Z); null when the feed reports none. |
| `fetched_at` | string | yes | at most 64 characters; format `date-time`; pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` | When the feed was downloaded (RFC 3339, UTC with a literal Z). The scanner marks the dataset stale from this time. |
| `attribution` | string | yes | 1 to 8192 characters; pattern `^[^\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$` | Copyright notices and licence text the source requires every copy and report to carry. |
| `records` | array of object | yes | 1 to 500000 items |  |

The fields covers, records\[\].other\_cves, records\[\].affected\_versions, records\[\].incomplete and records\[\].malicious belong to version 1.1: required there, not allowed in 1.0, where every record has at least one range.

A dataset that covers composer has only records of type composer, any other only records of the types core, plugin and theme.

Fields of `records[]`. One advisory for one piece of software. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `records[].id` | string | yes | at most 200 characters; pattern `^[!-~]{1,200}$` | Advisory identifier assigned by the source. |
| `records[].type` | string | yes | one of `core`, `plugin`, `theme`, `composer` |  |
| `records[].slug` | string | yes | at most 200 characters | "wordpress" for core, a folder name for a plugin or theme, vendor/package in lower case for a Composer package. |
| `records[].title` | string | yes | at most 300 characters; pattern `^[^\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]*$` |  |
| `records[].cve` | string | yes, nullable | at most 32 characters; pattern `^CVE-[0-9]{4}-[0-9]{4,}$` |  |
| `records[].other_cves` | array of string | no | at most 32 items; each item: at most 32 characters, pattern `^CVE-[0-9]{4}-[0-9]{4,}$` | Since 1.1. Further CVE numbers of the same vulnerability; \[\] when there is at most one. |
| `records[].cvss` | number | yes, nullable | 0 to 10 |  |
| `records[].severity` | string | yes | one of `unknown`, `low`, `medium`, `high`, `critical` |  |
| `records[].affected` | array of object | yes | at most 1024 items | Ranges of affected versions, each matched on its own. \[\] is possible since 1.1, when affected\_versions has entries or incomplete is true. For Composer packages a lower bound without a suffix includes the pre-releases of that version, as Composer reads \>=. |
| `records[].affected_versions` | array of string | no | at most 2048 items; each item: 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Since 1.1. Single affected versions that no range covers. |
| `records[].incomplete` | boolean | no |  | Since 1.1. true when the source names affected versions that could not be written here. An installed version that does not match is then reported as undetermined, not as unaffected. |
| `records[].malicious` | boolean | no |  | Since 1.1. true when the software itself is malware: the advice is to remove it, not to update it. |
| `records[].fixed_versions` | array of string | yes | at most 1024 items; each item: 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | Every patched version the source lists, ascending without duplicates; \[\] when none is listed. Software with several maintained branches has one fix per branch. A finding reports the lowest one above the installed version. |
| `records[].reference` | string | yes | at most 2048 characters; a long pattern, see the schema file | https URL of the source's advisory page, or "". Same grammar as the inventory's finding reference: RFC 3986 characters only, a host name, no userinfo. |

When `records[].type` is `core`, `records[].slug` is `wordpress`.

The slug of a composer record is a package name in lower case, vendor/package; any other slug is one path segment.

A record without a range lists affected\_versions, or is incomplete.

Fields of `records[].affected[]`. One affected version range. A range with both bounds empty covers every version. No other fields are allowed.

| Field | Type | Required | Limits | Description |
| --- | --- | --- | --- | --- |
| `records[].affected[].from` | string | yes | `""`, or 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | A range bound; "" means unbounded. |
| `records[].affected[].from_inclusive` | boolean | yes |  |  |
| `records[].affected[].to` | string | yes | `""`, or 1 to 64 characters, pattern `^[A-Za-z0-9.+_~-]*[0-9][A-Za-z0-9.+_~-]*$` | A range bound; "" means unbounded. |
| `records[].affected[].to_inclusive` | boolean | yes |  |  |

<!-- END GENERATED -->

## How the Wordfence feed is converted

The rules, from `internal/feed/wordfence.go`:

- One dataset record per (advisory, software type, slug). The same software
  listed twice in one advisory is merged.
- A software entry is **skipped** (counted in the "software entries skipped"
  message) when its type is not core/plugin/theme, its slug is outside the
  identifier grammar, any version bound is outside the version grammar (one
  bad range drops the whole entry rather than under-reporting), it has no
  ranges, or the advisory ID is not printable ASCII.
- `fixed_versions` keeps **every** valid entry of `patched_versions` when
  `patched` is true, sorted [by release](matching.md#two-spellings-of-one-release), duplicates removed
  (software with several maintained branches, such as WordPress core and
  Jetpack, lists one fix per branch). The limit is 1,024 per record, ten
  times the most seen in the real feed. Should a record exceed it, the lowest
  are left out and `fetch` and `convert` say so on stderr.
- HTML entities in titles are decoded once (`&amp;` becomes `&`), then
  control and formatting characters are removed and the title is cut to 300
  characters.
- Severity: from `cvss.rating`; without a usable rating, from the CVSS v3
  score (9.0+ critical, 7.0+ high, 4.0+ medium, above 0 low); otherwise
  `unknown`. Rating `None` gives `unknown`.
- Advisories marked `informational` are **kept**, not filtered. In the
  sample feed one appears as severity `unknown` with CVSS 0. Reports call
  these "informational notices": they are listed last and are not counted
  as vulnerabilities.

## How the OSV export is converted

The export for Packagist is a ZIP file with one JSON record per advisory. The rules, from
`internal/feed/osv.go`:

- Only records whose ID starts with `GHSA-` (GitHub Advisory Database) or `MAL-` (malicious
  packages) are used. The others, such as Drupal's, do not concern WordPress sites and have
  other licences.
- Withdrawn records are left out and counted in the message.
- One dataset record per advisory and package. Packages of other ecosystems in the same
  advisory, such as npm, are ignored. Names become lower case.
- Every range stays a range of its own, also when an advisory lists the package several times.
  `introduced`, `fixed` and `last_affected` are read; a range without an end has no upper bound.
- Single versions are kept when no range covers them. A wildcard such as `1.2.*` becomes a range.
- A range or version that cannot be read makes the record `incomplete`. It is never dropped
  silently.
- Severity: the database's own label (`MODERATE` is medium), otherwise from the CVSS v3 vector,
  otherwise `unknown`. A malicious package without a label is `critical`. CVSS v4 vectors are
  not scored.
- The reference is the advisory's page on github.com, or on osv.dev for a malicious package.
- A record that is not valid JSON, an ID that occurs twice, or an export without one usable
  record is refused as a whole, and the previous dataset stays.

## What is documented and what is assumed

This section is about the Wordfence feed. The OSV format is
[published](https://ossf.github.io/osv-schema/), and what was seen in the real export is
[below](#tested-against-the-real-osv-export).

From Wordfence's documentation "V3: Accessing and Consuming the Vulnerability
Data Feed" (read through the Internet Archive copy of 9 December 2026,
because wordfence.com answers scripted requests with a JavaScript
challenge) and the v2 page (archive copy of 13 July 2026), whose record
format is identical:

| Verified from documentation | |
| --- | --- |
| Endpoint | `GET .../api/intelligence/v3/vulnerabilities/production`, no parameters, complete feed per request |
| Authentication | `Authorization: Bearer <API key>` |
| Rate limiting | HTTP 429; no other status codes documented |
| Body | one JSON object keyed by advisory UUID; each value has `id`, `title`, `software[]`, `informational`, `description`, `references[]`, `cwe`, `cvss {vector, score, rating}` or null, `cve` or null, `cve_link`, `researchers[]`, `published`, `updated`, `copyrights` or null |
| `software[]` | `type` (core, plugin, theme), `name`, `slug`, `affected_versions` (object of ranges with `from_version`, `from_inclusive`, `to_version`, `to_inclusive`), `patched`, `patched_versions[]`, `remediation` |
| `"*"` bound | means any version (open bound); `"1.*"` is literal |
| Attribution | the notice in each record asks for a hyperlink to the record and Defiant's copyright and licence in any copy; MITRE's notice for CVE data |

| Not documented | What FleetRune does |
| --- | --- |
| Core slug | forced to `wordpress` for type `core` |
| Feed timestamp | none documented; `feed_updated_at` = newest `updated` (else `published`) of any record |
| Compression | gzip may be used; Go's HTTP client negotiates and decompresses |
| `Retry-After` on 429 | shown if present and sane |
| Size | over 100 MB uncompressed expected, the raw size was not recorded; capped at 1 GiB. The dataset made from it is 24 MB |
| Reference URL | the first reference on `www.wordfence.com` under `/threat-intel/vulnerabilities/`, `http` upgraded to `https`; others ignored |

## Tested against the live feed

The fetcher is developed against a local stand-in server with fixtures in the
documented format, and the live API is never called by the test suite. On
15 December 2026 the project's owner fetched the real feed once, and the
result was checked:

- The dataset has 49,954 records (46,096 for plugins, 3,423 for themes, 435
  for WordPress core) and is 24 MB. 12,117 records list no fixed version.
- Six sites assembled from real WordPress, plugin and theme releases, and one
  generated site with 3,000 plugins and 500 themes, were scanned with it. An
  independent matcher written in PHP, using PHP's own `version_compare()`,
  agreed on all 11,044 findings. Both had the same fault, fixed since: they took WordPress `6.9` for an
  older version than the `6.9.0` of the advisories ([two spellings](matching.md#two-spellings-of-one-release)). Time and memory with this dataset are in
  [Performance](performance.md).
- It showed three mistakes that are fixed now: a limit of 64 fixed versions
  per record cut three Jetpack records (they have up to 102 affected
  ranges), so an old Jetpack could be told a later fix than its own
  branch's; HTML entities such as `&amp;` were left in 32 titles; and the
  text report of a neglected site was unusably long.

What this does not show: it was one fetch of one day's feed, and the sites
were built from real releases, not taken from clients. Agreement between two
matchers says nothing about advisories that are missing or wrong in the feed.
If the feed's types or structure change, `fetch` fails with exit 5 (`the feed
content is not in the format of this source`) rather than writing a wrong
dataset; a change in meaning (for example another slug convention) would not
be detected.

## Tested against the real OSV export

The test suite uses made-up records in the OSV format and never downloads the export. On
17 December 2026 the project's owner downloaded the real one, 11.6 MB, and it was converted:

- It had 7,645 records: 6,712 from GitHub, 1 malicious package and 932 from Drupal. 139 of
  GitHub's were withdrawn. The dataset has 7,376 records, because one advisory can name several
  packages. It is 3.8 MB, and converting took 1 second and 53 MB of memory.
- 6 records are `incomplete`. 1,053 list no fixed version.
- A separate program in Python read the original records and compared 138,482 combinations of a
  package and a version with the result of `fleetrune scan`. One was different: a version with
  build metadata (`+build`). That is fixed and has a test.
- For five widely used packages (Guzzle, PHPMailer, Twig, Dompdf and Symfony HttpFoundation),
  the versions just below and at real fixes were checked by hand against the records.
- On the same day `fleetrune-advisories fetch` downloaded the export and CISA's list itself, in
  about 2 seconds: 7,378 records and 1,850 exploited vulnerabilities. A second program, which
  uses Composer's own library (`composer/semver`), then compared 108,572 packages with a version
  with the result of the version that became 0.2.0. No vulnerability was missed. All differences
  were of three kinds: pre-releases of the first affected version, which FleetRune reports
  ([why](matching.md#composer-packages)); versions that a record lists as affected and also names as
  the fix; and one version written in two ways (`2019.3.0` and `2019.03.0`).

What this does not show: advisories that are missing or wrong in the database, and changes to
the export after that day.
